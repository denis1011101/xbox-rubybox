package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"rubybox/internal/lan"
)

func startMockXbox(t *testing.T, gen lan.StreamGenerate) (host, port string, ts *lan.TrustStore, key string) {
	t.Helper()
	cert, key, err := lan.LoadOrCreateIdentity(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ts, err = lan.NewTrustStore(t.TempDir(), cert.Certificate[0], key[16:])
	if err != nil {
		t.Fatal(err)
	}
	st := lan.NewStateStore()
	st.AttachTrust(ts)
	s := httptest.NewUnstartedServer(lan.NewHandler(ts, st, gen))
	s.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}
	s.StartTLS()
	st.SetReady(s.Listener.Addr().String(), key)
	t.Cleanup(s.Close)

	host, port, err = net.SplitHostPort(s.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	return host, port, ts, key
}

func TestXboxCLIPairStatusStreamStdinAndRevoke(t *testing.T) {
	t.Setenv("RUBYBOX_KEY", "")
	host, port, ts, _ := startMockXbox(t, func(ctx context.Context, task string, onDelta func(string, int) error) (lan.StreamStats, error) {
		if strings.Contains(task, "квадрат") {
			_ = onDelta("def square(n)\n", 3)
			_ = onDelta("  n * n\nend", 5)
			return lan.StreamStats{Tokens: 8, ElapsedMS: 200, TokPerSec: 40}, nil
		}
		_ = onDelta("puts :ok", 2)
		return lan.StreamStats{Tokens: 2, ElapsedMS: 100, TokPerSec: 20}, nil
	})

	cfgPath := filepath.Join(t.TempDir(), "config.json")

	// Auto-approve the pairing request on simulated Xbox as soon as it appears.
	go func() {
		for range 40 {
			if p := ts.PendingSnapshot(); p != nil {
				_, _ = ts.ApprovePairing(p.ID)
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
	}()

	var out, errBuf bytes.Buffer
	code := run([]string{"--config", cfgPath, "--port", port, "pair", host, "--name", "test-fish"}, os.Stdin, &out, &errBuf, false, false)
	if code != 0 {
		t.Fatalf("pair exit=%d stderr=%s", code, errBuf.String())
	}
	if strings.Contains(errBuf.String(), lan.DeviceTokenPfx) {
		t.Fatal("pair output leaked device token")
	}

	// xbox status --json
	out.Reset()
	errBuf.Reset()
	code = run([]string{"--config", cfgPath, "status", "--json"}, os.Stdin, &out, &errBuf, false, false)
	if code != 0 {
		t.Fatalf("status exit=%d stderr=%s", code, errBuf.String())
	}
	var st lan.StatusResponse
	if err := json.Unmarshal(out.Bytes(), &st); err != nil {
		t.Fatalf("invalid status json: %v (%s)", err, out.String())
	}
	if st.TrustedDevices != 1 {
		t.Fatalf("trusted=%d want 1", st.TrustedDevices)
	}

	// xbox 'задача' -> pure Ruby code in stdout (redirect-safe!)
	out.Reset()
	errBuf.Reset()
	code = run([]string{"--config", cfgPath, "Напиши метод square(n) — квадрат"}, os.Stdin, &out, &errBuf, false, true)
	if code != 0 {
		t.Fatalf("ask exit=%d stderr=%s", code, errBuf.String())
	}
	if out.String() != "def square(n)\n  n * n\nend\n" {
		t.Fatalf("stdout not pure Ruby code: %q", out.String())
	}
	if !strings.Contains(errBuf.String(), "RubyBox:") {
		t.Fatalf("expected telemetry on TTY stderr, got %q", errBuf.String())
	}

	// stdin pipe mode -> pure Ruby code in stdout
	tmpIn, err := os.CreateTemp(t.TempDir(), "task-*")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = tmpIn.WriteString("Напиши puts :ok")
	_, _ = tmpIn.Seek(0, 0)
	out.Reset()
	errBuf.Reset()
	code = run([]string{"--config", cfgPath}, tmpIn, &out, &errBuf, false, false)
	_ = tmpIn.Close()
	if code != 0 {
		t.Fatalf("stdin exit=%d stderr=%s", code, errBuf.String())
	}
	if out.String() != "puts :ok\n" {
		t.Fatalf("stdin stdout=%q want %q", out.String(), "puts :ok\n")
	}

	// xbox devices
	out.Reset()
	errBuf.Reset()
	code = run([]string{"--config", cfgPath, "devices"}, os.Stdin, &out, &errBuf, false, false)
	if code != 0 || !strings.Contains(out.String(), "test-fish") {
		t.Fatalf("devices exit=%d out=%q err=%q", code, out.String(), errBuf.String())
	}

	// xbox revoke removes trust on Xbox and deletes local config
	out.Reset()
	errBuf.Reset()
	code = run([]string{"--config", cfgPath, "revoke"}, os.Stdin, &out, &errBuf, false, false)
	if code != 0 {
		t.Fatalf("revoke exit=%d stderr=%s", code, errBuf.String())
	}
	if _, err := os.Stat(cfgPath); !os.IsNotExist(err) {
		t.Fatalf("expected local config deleted after revoke, err=%v", err)
	}
	if ts.TrustedCount() != 0 {
		t.Fatalf("expected 0 trusted devices on Xbox after revoke, got %d", ts.TrustedCount())
	}
}

func TestXboxCLIModelPushListUseRm(t *testing.T) {
	t.Setenv("RUBYBOX_KEY", "")
	stateDir := t.TempDir()
	cert, key, err := lan.LoadOrCreateIdentity(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	ts, err := lan.NewTrustStore(stateDir, cert.Certificate[0], key[16:])
	if err != nil {
		t.Fatal(err)
	}
	ms, err := lan.NewModelStore(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	st := lan.NewStateStore()
	st.AttachTrust(ts)
	st.SetNeedsModel()
	s := httptest.NewUnstartedServer(lan.NewHandlerWithModels(ts, st, ms, nil, func(ctx context.Context, task string, onDelta func(string, int) error) (lan.StreamStats, error) {
		return lan.StreamStats{}, lan.ErrNoModel
	}))
	s.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}
	s.StartTLS()
	defer s.Close()
	st.SetReady(s.Listener.Addr().String(), key)

	host, port, _ := net.SplitHostPort(s.Listener.Addr().String())
	cfgPath := filepath.Join(t.TempDir(), "config.json")

	// Pair first
	go func() {
		for range 40 {
			if p := ts.PendingSnapshot(); p != nil {
				_, _ = ts.ApprovePairing(p.ID)
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
	}()
	var out, errBuf bytes.Buffer
	if code := run([]string{"--config", cfgPath, "--port", port, "pair", host}, os.Stdin, &out, &errBuf, false, false); code != 0 {
		t.Fatalf("pair failed: %d %s", code, errBuf.String())
	}

	// Create two tiny valid GGUF files
	srcDir := t.TempDir()
	mkGGUF := func(name string) string {
		p := filepath.Join(srcDir, name)
		data := append([]byte("GGUF"), bytes.Repeat([]byte{0x11}, 2048)...)
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	f1 := mkGGUF("qwen1.gguf")
	f2 := mkGGUF("qwen2.gguf")

	// xbox model push
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"--config", cfgPath, "model", "push", f1}, os.Stdin, &out, &errBuf, false, false); code != 0 {
		t.Fatalf("model push f1 exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "qwen1.gguf") {
		t.Fatalf("unexpected push output: %q", out.String())
	}

	// push second with --no-activate
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"--config", cfgPath, "model", "push", f2, "--no-activate"}, os.Stdin, &out, &errBuf, false, false); code != 0 {
		t.Fatalf("model push f2 exit=%d stderr=%s", code, errBuf.String())
	}

	// xbox models --json
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"--config", cfgPath, "models", "--json"}, os.Stdin, &out, &errBuf, false, false); code != 0 {
		t.Fatalf("models list exit=%d stderr=%s", code, errBuf.String())
	}
	var list lan.ModelListResponse
	if err := json.Unmarshal(out.Bytes(), &list); err != nil || len(list.Models) != 2 || list.Active != "qwen1.gguf" {
		t.Fatalf("unexpected models json: %+v (%v)", list, err)
	}

	// xbox model use qwen2.gguf
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"--config", cfgPath, "model", "use", "qwen2.gguf"}, os.Stdin, &out, &errBuf, false, false); code != 0 {
		t.Fatalf("model use exit=%d stderr=%s", code, errBuf.String())
	}
	if ms.ActiveName() != "qwen2.gguf" {
		t.Fatalf("active=%q want qwen2.gguf", ms.ActiveName())
	}

	// xbox model rm qwen1.gguf
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"--config", cfgPath, "model", "rm", "qwen1.gguf"}, os.Stdin, &out, &errBuf, false, false); code != 0 {
		t.Fatalf("model rm exit=%d stderr=%s", code, errBuf.String())
	}
	if list2, _ := ms.List(); len(list2.Models) != 1 {
		t.Fatalf("expected 1 model remaining, got %d", len(list2.Models))
	}
}

func TestXboxCLIDoubleDashPreservesDeployAsPrompt(t *testing.T) {
	t.Setenv("RUBYBOX_KEY", "")
	host, port, ts, _ := startMockXbox(t, func(ctx context.Context, task string, onDelta func(string, int) error) (lan.StreamStats, error) {
		if task != "deploy helper in ruby" {
			t.Errorf("unexpected task %q", task)
		}
		_ = onDelta("def deploy; :ok; end", 5)
		return lan.StreamStats{Tokens: 5, ElapsedMS: 50, TokPerSec: 100}, nil
	})
	cfgPath := filepath.Join(t.TempDir(), "config.json")
	go func() {
		for range 40 {
			if p := ts.PendingSnapshot(); p != nil {
				_, _ = ts.ApprovePairing(p.ID)
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
	}()
	var out, errBuf bytes.Buffer
	if code := run([]string{"--config", cfgPath, "--port", port, "pair", host}, os.Stdin, &out, &errBuf, false, false); code != 0 {
		t.Fatalf("pair failed: %d %s", code, errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"--config", cfgPath, "--", "deploy helper in ruby"}, os.Stdin, &out, &errBuf, false, false); code != 0 {
		t.Fatalf("xbox -- 'deploy ...' failed: %d %s", code, errBuf.String())
	}
	if out.String() != "def deploy; :ok; end\n" {
		t.Fatalf("unexpected stdout: %q", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"deploy", "--help"}, os.Stdin, &out, &errBuf, false, false); code != 0 || !strings.Contains(out.String(), "xbox deploy setup") {
		t.Fatalf("deploy --help failed: %d out=%q err=%q", code, out.String(), errBuf.String())
	}
}
