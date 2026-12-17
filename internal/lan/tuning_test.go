package lan

import (
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type testTuner struct{ fakeActivator }

func (*testTuner) Configure(s InferenceSettings) error {
	if s.Threads == 5 {
		return errors.New("simulated failure")
	}
	return nil
}

func TestTuneAPI(t *testing.T) {
	dir := t.TempDir()
	cert, key, err := LoadOrCreateIdentity(dir)
	if err != nil {
		t.Fatal(err)
	}
	trust, err := NewTrustStore(dir, cert.Certificate[0], key[16:])
	if err != nil {
		t.Fatal(err)
	}
	store, err := NewModelStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	state := NewStateStore()
	entered, release := make(chan struct{}), make(chan struct{})
	gen := func(ctx context.Context, _ string, cb func(string, int) error) (StreamStats, error) {
		close(entered)
		select {
		case <-release:
		case <-ctx.Done():
		}
		return StreamStats{}, nil
	}
	handler := NewHandlerWithModels(trust, state, store, &testTuner{}, gen)
	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}
	srv.StartTLS()
	defer srv.Close()
	state.SetReady(srv.Listener.Addr().String(), key)
	auth := AuthConfig{Address: srv.Listener.Addr().String(), Key: key}
	call := func(path, method, body string, n int64, authOK bool) int {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.RemoteAddr = "127.0.0.1:1234"
		if authOK {
			r.Header.Set("Authorization", "Bearer "+key[16:])
		}
		if n != 0 {
			r.ContentLength = n
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w.Code
	}
	if call("/tune", "POST", `{"threads":4}`, 0, false) != 401 {
		t.Fatal("unauthenticated update")
	}
	for _, bad := range []string{`{}`, `{"threads":0}`, `{"context":8192}`, `{"threads":7}`, `{"threads":4,"typo":1}`, `{"threads":4}{}`} {
		if call("/tune", "POST", bad, 0, true) != 400 {
			t.Fatalf("accepted %q", bad)
		}
	}
	if state.Status().MaxModelMiB != 850 || call("/models/big.gguf", "PUT", "", AppModelBytes+1, true) != 413 {
		t.Fatal("app upload limit")
	}
	if call("/tune", "POST", `{"context":4096}`, 0, true) != 422 {
		t.Fatal("app context limit")
	}
	state.UpdateMemoryUsage(610<<20, 5120<<20)
	if state.Status().MaxModelMiB != 3072 || call("/models/big.gguf", "PUT", "", MaxModelBytes+1, true) != 413 {
		t.Fatal("game upload limit")
	}
	if call("/models/big.gguf", "PUT", "bad!", AppModelBytes+1, true) != 400 {
		t.Fatal("game should reach GGUF validation")
	}
	n, c := 4, 4096
	if _, err := Tune(t.Context(), auth, SettingsPatch{Threads: &n}); err != nil {
		t.Fatal(err)
	}
	got, err := Tune(t.Context(), auth, SettingsPatch{Context: &c})
	if err != nil || got != (InferenceSettings{4, 4096}) {
		t.Fatalf("patch: %+v %v", got, err)
	}
	if call("/tune", "POST", `{"threads":5}`, 0, true) != 422 || state.Status().InferenceSettings != got || state.Status().Busy {
		t.Fatal("rollback")
	}
	finished := make(chan int, 1)
	go func() { finished <- call("/ruby", "POST", "example", 0, true) }()
	select {
	case <-entered:
	case code := <-finished:
		t.Fatalf("unexpected status %d", code)
	}
	status := call("/tune", "POST", `{"threads":1}`, 0, true)
	close(release)
	<-finished
	if status != http.StatusTooManyRequests || state.Status().InferenceSettings != got {
		t.Fatal("tuning interrupted generation")
	}
}

func TestSettingsFallback(t *testing.T) {
	d := t.TempDir()
	if err := os.WriteFile(filepath.Join(d, "inference.json"), []byte(`{"threads":99,"context":0}`), 0600); err != nil {
		t.Fatal(err)
	}
	if s, err := LoadInferenceSettings(d); err == nil || s != DefaultInferenceSettings() {
		t.Fatal(s, err)
	}
}
