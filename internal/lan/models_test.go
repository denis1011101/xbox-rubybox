package lan

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

type fakeActivator struct {
	mu          sync.Mutex
	activePath  string
	failOnName  string
	unloadCount int
}

func (f *fakeActivator) ActivateModel(path, name string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failOnName != "" && name == f.failOnName {
		return "", errors.New("simulated corrupt GGUF")
	}
	if fi, err := os.Stat(path); err == nil && fi.Size() < 1024 {
		return "", errors.New("simulated corrupt short GGUF")
	}
	f.activePath = path
	return "Loaded " + name, nil
}

func (f *fakeActivator) UnloadModel() {
	f.mu.Lock()
	f.activePath = ""
	f.unloadCount++
	f.mu.Unlock()
}

func writeFakeGGUF(t *testing.T, dir, name string, payloadSize int) string {
	t.Helper()
	p := filepath.Join(dir, name)
	buf := make([]byte, payloadSize)
	copy(buf, []byte("GGUF"))
	for i := 4; i < len(buf); i++ {
		buf[i] = byte(i % 251)
	}
	if err := os.WriteFile(p, buf, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestValidateModelName(t *testing.T) {
	for _, okName := range []string{"model.gguf", "Qwen2.5-Coder-0.5B_Q4_K_M.gguf", "test.GGUF"} {
		if _, err := ValidateModelName(okName); err != nil {
			t.Errorf("ValidateModelName(%q) unexpected error: %v", okName, err)
		}
	}
	for _, badName := range []string{"", "../evil.gguf", "a/b.gguf", `a\b.gguf`, ".hidden.gguf", "model.bin", "model.gguf.bak"} {
		if _, err := ValidateModelName(badName); err == nil {
			t.Errorf("ValidateModelName(%q) expected error", badName)
		}
	}
}

func TestModelUploadSwitchRollbackAndDelete(t *testing.T) {
	stateDir := t.TempDir()
	cert, key, err := LoadOrCreateIdentity(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	ts, err := NewTrustStore(stateDir, cert.Certificate[0], key[16:])
	if err != nil {
		t.Fatal(err)
	}
	ms, err := NewModelStore(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	st := NewStateStore()
	st.AttachTrust(ts)
	st.SetNeedsModel()
	act := &fakeActivator{}

	gen := func(ctx context.Context, task string, onDelta func(string, int) error) (StreamStats, error) {
		act.mu.Lock()
		hasModel := act.activePath != ""
		act.mu.Unlock()
		if !hasModel {
			return StreamStats{}, ErrNoModel
		}
		_ = onDelta("def ok; 1; end", 4)
		return StreamStats{Tokens: 4, ElapsedMS: 20, TokPerSec: 200}, nil
	}

	s := httptest.NewUnstartedServer(NewHandlerWithModels(ts, st, ms, act, gen))
	s.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}
	s.StartTLS()
	defer s.Close()
	st.SetReady(s.Listener.Addr().String(), key)

	auth := AuthConfig{Address: s.Listener.Addr().String(), Key: key}

	// Before upload: streaming returns ErrNoModel, legacy POST /ruby returns 503.
	if _, err := AskStream(t.Context(), auth, "test", nil); !errors.Is(err, ErrNoModel) {
		t.Fatalf("want ErrNoModel before upload, got %v", err)
	}
	if _, err := Ask(t.Context(), auth.Address, key, "test"); err == nil || !strings.Contains(err.Error(), "503") {
		t.Fatalf("want 503 before upload, got %v", err)
	}

	// Non-GGUF file rejected cleanly before upload.
	srcDir := t.TempDir()
	badFile := filepath.Join(srcDir, "fake.gguf")
	_ = os.WriteFile(badFile, bytes.Repeat([]byte("NOTG"), 64), 0o600)
	if _, err := UploadModel(t.Context(), auth, badFile, "fake.gguf", true, nil); !errors.Is(err, ErrInvalidModel) {
		t.Fatalf("want ErrInvalidModel for non-GGUF, got %v", err)
	}

	// Upload valid model 1 and activate.
	m1 := writeFakeGGUF(t, srcDir, "qwen-a.gguf", 128*1024)
	var progressCalled bool
	info1, err := UploadModel(t.Context(), auth, m1, "qwen-a.gguf", true, func(sent, total int64) {
		if sent > 0 && total == 128*1024 {
			progressCalled = true
		}
	})
	if err != nil {
		t.Fatalf("UploadModel m1: %v", err)
	}
	if !progressCalled || !info1.Active || len(info1.SHA256) != 64 {
		t.Fatalf("unexpected info1: %+v progress=%v", info1, progressCalled)
	}
	if statusAfterPush, err := FetchStatus(t.Context(), auth); err != nil || statusAfterPush.Busy || statusAfterPush.State != "idle" {
		t.Fatalf("status after upload should be idle & not busy, got %+v (%v)", statusAfterPush, err)
	}

	// Replace active model under the EXACT SAME filename with a corrupt 128-byte GGUF:
	// original 128 KiB file must stay untouched and be restored into RAM, busy must be false!
	corruptSameName := writeFakeGGUF(t, srcDir, "corrupt-same.gguf", 128)
	if _, err := UploadModel(t.Context(), auth, corruptSameName, "qwen-a.gguf", true, nil); err == nil || !strings.Contains(err.Error(), "возвращена модель qwen-a.gguf") {
		t.Fatalf("expected same-name rollback error, got %v", err)
	}
	p1, storedInfo1, err := ms.PathFor("qwen-a.gguf")
	if err != nil {
		t.Fatalf("original qwen-a.gguf lost after failed same-name upload: %v", err)
	}
	if storedInfo1.SizeBytes != 128*1024 || storedInfo1.SHA256 != info1.SHA256 {
		t.Fatalf("original qwen-a.gguf overwritten! size=%d sha=%s want size=%d sha=%s", storedInfo1.SizeBytes, storedInfo1.SHA256, 128*1024, info1.SHA256)
	}
	if act.activePath != p1 {
		t.Fatalf("activePath=%q want restored %q", act.activePath, p1)
	}
	if statusAfterRollback, err := FetchStatus(t.Context(), auth); err != nil || statusAfterRollback.Busy || statusAfterRollback.State != "idle" || !statusAfterRollback.ModelLoaded {
		t.Fatalf("status after failed same-name upload: %+v (%v)", statusAfterRollback, err)
	}

	// A deferred upload must never silently replace the file used on restart.
	for _, alias := range []string{"qwen-a.gguf", "QWEN-A.GGUF"} {
		if _, err := UploadModel(t.Context(), auth, corruptSameName, alias, false, nil); err == nil || !strings.Contains(err.Error(), "409") {
			t.Fatalf("deferred replacement of %s: want 409, got %v", alias, err)
		}
	}
	if fi, err := os.Stat(p1); err != nil || fi.Size() != info1.SizeBytes {
		t.Fatalf("deferred upload changed active file: %v, %v", fi, err)
	}

	// A directory at the destination makes rename fail after successful loading.
	if err := os.Mkdir(filepath.Join(ms.modelsDir(), "blocked.gguf"), 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := UploadModel(t.Context(), auth, m1, "blocked.gguf", true, nil); err == nil || !strings.Contains(err.Error(), "500") {
		t.Fatalf("expected commit failure, got %v", err)
	}
	status := st.Snapshot()
	if act.activePath != p1 || ms.ActiveName() != info1.Name || status.ActiveModelFile != info1.Name || status.Busy || !status.ModelLoaded {
		t.Fatalf("failed commit did not restore original model: path=%q, model=%q, state=%q", act.activePath, status.ActiveModelFile, status.State)
	}

	// Generation now works!
	var code strings.Builder
	if _, err := AskStream(t.Context(), auth, "test", func(d string) error { code.WriteString(d); return nil }); err != nil || code.String() != "def ok; 1; end" {
		t.Fatalf("generation after upload failed: %q, %v", code.String(), err)
	}

	// Upload model 2 without activating.
	m2 := writeFakeGGUF(t, srcDir, "qwen-b.gguf", 64*1024)
	info2, err := UploadModel(t.Context(), auth, m2, "qwen-b.gguf", false, nil)
	if err != nil {
		t.Fatalf("UploadModel m2: %v", err)
	}
	if info2.Active {
		t.Fatal("m2 should not be active when activate=false")
	}

	// List shows both models with qwen-a active.
	list, err := ListModels(t.Context(), auth)
	if err != nil || !list.Available || list.Active != "qwen-a.gguf" || len(list.Models) != 2 {
		t.Fatalf("unexpected model list: %+v, %v", list, err)
	}

	// Failed activation rolls back to qwen-a.gguf!
	act.mu.Lock()
	act.failOnName = "qwen-b.gguf"
	act.mu.Unlock()
	if _, err := SelectModel(t.Context(), auth, "qwen-b.gguf"); err == nil || !strings.Contains(err.Error(), "возвращена модель qwen-a.gguf") {
		t.Fatalf("expected rollback error, got %v", err)
	}
	if ms.ActiveName() != "qwen-a.gguf" {
		t.Fatalf("active after rollback = %q, want qwen-a.gguf", ms.ActiveName())
	}

	// Successful switch to qwen-b.gguf.
	act.mu.Lock()
	act.failOnName = ""
	act.mu.Unlock()
	sel, err := SelectModel(t.Context(), auth, "qwen-b.gguf")
	if err != nil || !sel.Active || ms.ActiveName() != "qwen-b.gguf" {
		t.Fatalf("SelectModel failed: %+v, %v", sel, err)
	}

	// Verify persistence across ModelStore reload (simulating UWP app update!).
	msReloaded, err := NewModelStore(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	path, name, found := msReloaded.ResolveInitial("")
	if !found || name != "qwen-b.gguf" || !strings.HasSuffix(path, "qwen-b.gguf") {
		t.Fatalf("ResolveInitial after reload: found=%v name=%q path=%q", found, name, path)
	}

	// Server-side SHA-256 mismatch check.
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodPut, "https://"+auth.Address+"/models/badsha.gguf", bytes.NewReader(append([]byte("GGUF"), make([]byte, 128)...)))
	req.Header.Set("Authorization", "Bearer "+key[16:])
	req.Header.Set("X-Model-SHA256", strings.Repeat("0", 64))
	_, _, verify, _ := auth.validated()
	resp, err := newPinnedClient(verify, 10*1e9).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on SHA-256 mismatch, got %d", resp.StatusCode)
	}
	if statusAfterBadSHA, err := FetchStatus(t.Context(), auth); err != nil || statusAfterBadSHA.Busy {
		t.Fatalf("busy remained true after failed SHA upload: %+v (%v)", statusAfterBadSHA, err)
	}

	// Delete active model unloads it and sets needs_model.
	if err := DeleteModel(t.Context(), auth, "qwen-b.gguf"); err != nil {
		t.Fatalf("DeleteModel: %v", err)
	}
	if st.Snapshot().State != "needs_model" || act.unloadCount == 0 {
		t.Fatalf("expected needs_model and unload after deleting active model: state=%q unloads=%d", st.Snapshot().State, act.unloadCount)
	}
}
