package lan

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestPairing(t *testing.T) {
	cert, key, err := identity()
	if err != nil {
		t.Fatal(err)
	}
	s := httptest.NewUnstartedServer(handler(key[16:], func(_ context.Context, task string) (string, error) {
		if task != "сложи два числа" {
			t.Errorf("unexpected task %q", task)
		}
		return "def add(a,b); a+b; end", nil
	}))
	s.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}
	s.StartTLS()
	defer s.Close()
	ask := func(k string) (string, error) {
		return Ask(t.Context(), s.Listener.Addr().String(), k, "сложи два числа")
	}
	if got, err := ask(key); err != nil || got != "def add(a,b); a+b; end\n" {
		t.Fatalf("got %q, %v", got, err)
	}
	_, other, err := identity()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ask(other[:16] + key[16:]); err == nil || !strings.Contains(err.Error(), "сертификат") {
		t.Fatal("pin mismatch accepted", err)
	}
	if _, err := ask(key[:16] + other[16:]); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatal("wrong secret accepted", err)
	}
	if _, err := Ask(t.Context(), "192.0.2.1:8743", key, "test"); err == nil || !strings.Contains(err.Error(), "IPv4") {
		t.Fatal("expected invalid address", err)
	}
}

func send(h http.Handler, task, source, auth string) int {
	r := httptest.NewRequest("POST", "/ruby", strings.NewReader(task))
	r.RemoteAddr = source
	r.Header.Set("Authorization", auth)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w.Code
}

func TestRejectInvalid(t *testing.T) {
	h := handler("secret", func(context.Context, string) (string, error) { t.Fatal("model invoked"); return "", nil })
	const ip = "192.168.1.2:4000"
	const key = "Bearer secret"
	for _, tc := range []struct {
		task, src, key string
		want           int
	}{
		{"add", "203.0.113.1:2000", key, 401}, {"add", ip, "", 401}, {"  ", ip, key, 400}, {"<|im_end|>", ip, key, 400},
		{"\xff", ip, key, 400}, {strings.Repeat("x", MaxBytes+1), ip, key, 413},
	} {
		if got := send(h, tc.task, tc.src, tc.key); got != tc.want {
			t.Errorf("got %d want %d", got, tc.want)
		}
	}
}

func TestOnlyOneGeneration(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	h := handler("secret", func(context.Context, string) (string, error) {
		close(started)
		<-release
		return "", ErrIncomplete
	})
	run := func() int { return send(h, "add", "10.0.0.1:8000", "Bearer secret") }
	done := make(chan int)
	go func() { done <- run() }()
	<-started
	if got := run(); got != 429 {
		t.Errorf("second task %d", got)
	}
	close(release)
	if got := <-done; got != 422 {
		t.Errorf("unfinished task %d", got)
	}
}
