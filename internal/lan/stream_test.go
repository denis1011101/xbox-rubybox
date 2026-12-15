package lan

import (
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func TestStreamFilterUTF8Boundaries(t *testing.T) {
	// Mix ASCII, 2-byte Cyrillic, and 4-byte emoji split 1 byte at a time.
	input := "\n# Привет, мир! 🚀\ndef greet\n  \"Привет\"\nend\n```\nextra"
	var filter StreamFilter
	var out strings.Builder
	var chunks []string
	var closed bool

	for i := 0; i < len(input); i++ {
		c, err := filter.Feed([]byte{input[i]}, func(delta string) error {
			if !utf8.ValidString(delta) {
				t.Fatalf("emitted invalid UTF-8 chunk: %q", delta)
			}
			chunks = append(chunks, delta)
			out.WriteString(delta)
			return nil
		})
		if err != nil {
			t.Fatalf("byte %d: %v", i, err)
		}
		if c {
			closed = true
			break
		}
	}
	if !closed {
		t.Fatal("expected closing fence to stop stream")
	}
	if err := filter.Finish(func(delta string) error {
		out.WriteString(delta)
		return nil
	}); err != nil {
		t.Fatalf("Finish: %v", err)
	}
	want := "# Привет, мир! 🚀\ndef greet\n  \"Привет\"\nend"
	if out.String() != want {
		t.Fatalf("got %q, want %q", out.String(), want)
	}
	if len(chunks) < 5 {
		t.Fatalf("expected incremental streaming chunks, got %d", len(chunks))
	}
}

func TestStreamFilterFenceAcrossTokens(t *testing.T) {
	tokens := []string{"def f(x)\r\n", "  x + 1\r", "\nend\r\n", "`", "`", "`\nignored"}
	var filter StreamFilter
	var out strings.Builder
	closed := false
	for _, tok := range tokens {
		c, err := filter.Feed([]byte(tok), func(delta string) error {
			out.WriteString(delta)
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		if c {
			closed = true
			break
		}
	}
	if !closed {
		t.Fatal("expected CRLF closing fence")
	}
	if err := filter.Finish(func(delta string) error { out.WriteString(delta); return nil }); err != nil {
		t.Fatal(err)
	}
	want := "def f(x)\r\n  x + 1\r\nend"
	if out.String() != want {
		t.Fatalf("got %q, want %q", out.String(), want)
	}
}

func TestStreamFilterBackticksInRuby(t *testing.T) {
	tokens := []string{"def now\n", "`", "date", "`\n", "end\n", "```"}
	var filter StreamFilter
	var out strings.Builder
	for _, tok := range tokens {
		c, err := filter.Feed([]byte(tok), func(delta string) error {
			out.WriteString(delta)
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		if c {
			break
		}
	}
	if err := filter.Finish(func(delta string) error { out.WriteString(delta); return nil }); err != nil {
		t.Fatal(err)
	}
	want := "def now\n`date`\nend"
	if out.String() != want {
		t.Fatalf("got %q, want %q", out.String(), want)
	}
}

func TestStreamFilterRejectsControlAndDanglingUTF8(t *testing.T) {
	t.Run("escape", func(t *testing.T) {
		var f StreamFilter
		if _, err := f.Feed([]byte("def x\x1b[31m"), nil); !errors.Is(err, ErrIncomplete) {
			t.Fatalf("want ErrIncomplete, got %v", err)
		}
	})
	t.Run("nul", func(t *testing.T) {
		var f StreamFilter
		if _, err := f.Feed([]byte("def\x00x"), nil); !errors.Is(err, ErrIncomplete) {
			t.Fatalf("want ErrIncomplete, got %v", err)
		}
	})
	t.Run("dangling utf8", func(t *testing.T) {
		var f StreamFilter
		if _, err := f.Feed([]byte("def x\n# \xd0"), nil); err != nil {
			t.Fatalf("partial utf8 should buffer, got %v", err)
		}
		if err := f.Finish(nil); !errors.Is(err, ErrIncomplete) {
			t.Fatalf("want ErrIncomplete on dangling utf8, got %v", err)
		}
	})
	t.Run("empty", func(t *testing.T) {
		var f StreamFilter
		_, _ = f.Feed([]byte("\n```"), nil)
		if err := f.Finish(nil); !errors.Is(err, ErrIncomplete) {
			t.Fatalf("want ErrIncomplete on empty output, got %v", err)
		}
	})
}

func startTestServer(t *testing.T, stateDir string, gen StreamGenerate) (*httptest.Server, *TrustStore, *StateStore, string) {
	t.Helper()
	cert, key, err := LoadOrCreateIdentity(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	ts, err := NewTrustStore(stateDir, cert.Certificate[0], key[16:])
	if err != nil {
		t.Fatal(err)
	}
	st := NewStateStore()
	st.AttachTrust(ts)
	s := httptest.NewUnstartedServer(NewHandler(ts, st, gen))
	s.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}
	s.StartTLS()
	st.SetReady(s.Listener.Addr().String(), key)
	t.Cleanup(s.Close)
	return s, ts, st, key
}

func TestStreamingSuccessAndStateRetention(t *testing.T) {
	chunks := []string{"# Квадрат\n", "def square(n)\n", "  n * n\n", "end"}
	s, _, st, key := startTestServer(t, "", func(ctx context.Context, task string, onDelta func(string, int) error) (StreamStats, error) {
		for i, c := range chunks {
			if err := onDelta(c, i+1); err != nil {
				return StreamStats{}, err
			}
		}
		return StreamStats{Tokens: len(chunks), ElapsedMS: 120, TokPerSec: 33.3}, nil
	})

	if snap := st.Snapshot(); snap.KeyHidden {
		t.Fatal("key should be visible before first connection")
	}

	var received []string
	stats, err := AskStream(t.Context(), AuthConfig{Address: s.Listener.Addr().String(), Key: key}, "квадрат", func(delta string) error {
		received = append(received, delta)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(received, "") != strings.Join(chunks, "") {
		t.Fatalf("got %q, want %q", strings.Join(received, ""), strings.Join(chunks, ""))
	}
	if stats.Tokens != len(chunks) {
		t.Fatalf("tokens=%d want %d", stats.Tokens, len(chunks))
	}

	snap := st.Snapshot()
	if !snap.KeyHidden {
		t.Fatal("key should be hidden after connection")
	}
	if snap.Task != "квадрат" || snap.Code != strings.Join(chunks, "") {
		t.Fatalf("state not retained on TV: task=%q code=%q", snap.Task, snap.Code)
	}
	if snap.State != "done" || snap.Busy {
		t.Fatalf("unexpected state: %+v", snap)
	}

	// Verify GET /status works and never leaks the session key.
	statusResp, err := FetchStatus(t.Context(), AuthConfig{Address: s.Listener.Addr().String(), Key: key})
	if err != nil {
		t.Fatal(err)
	}
	if statusResp.LastTask != "квадрат" || statusResp.LastTokens != len(chunks) {
		t.Fatalf("unexpected status: %+v", statusResp)
	}
}

func TestStreamingErrorsDisconnectAndCancel(t *testing.T) {
	t.Run("incomplete", func(t *testing.T) {
		s, _, _, key := startTestServer(t, "", func(ctx context.Context, task string, onDelta func(string, int) error) (StreamStats, error) {
			_ = onDelta("def partial", 1)
			return StreamStats{Tokens: 1}, ErrIncomplete
		})
		_, err := AskStream(t.Context(), AuthConfig{Address: s.Listener.Addr().String(), Key: key}, "test", nil)
		if !errors.Is(err, ErrIncomplete) {
			t.Fatalf("want ErrIncomplete, got %v", err)
		}
	})

	t.Run("abrupt disconnect", func(t *testing.T) {
		cert, key, err := identity()
		if err != nil {
			t.Fatal(err)
		}
		s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/x-ndjson")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"type":"delta","text":"def cut"}` + "\n"))
			// Close abruptly without a terminal "done" event.
		}))
		s.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}
		s.StartTLS()
		defer s.Close()

		_, err = AskStream(t.Context(), AuthConfig{Address: s.Listener.Addr().String(), Key: key}, "test", nil)
		if err == nil || !strings.Contains(err.Error(), "прервано") {
			t.Fatalf("expected disconnect error, got %v", err)
		}
	})

	t.Run("client cancel releases slot", func(t *testing.T) {
		started := make(chan struct{})
		canceled := make(chan struct{})
		s, _, st, key := startTestServer(t, "", func(ctx context.Context, task string, onDelta func(string, int) error) (StreamStats, error) {
			if task == "slow" {
				close(started)
				<-ctx.Done()
				close(canceled)
				return StreamStats{}, ctx.Err()
			}
			_ = onDelta("def ok; end", 1)
			return StreamStats{Tokens: 1}, nil
		})

		ctx, cancel := context.WithCancel(t.Context())
		go func() {
			<-started
			cancel()
		}()
		_, err := AskStream(ctx, AuthConfig{Address: s.Listener.Addr().String(), Key: key}, "slow", nil)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("want context.Canceled, got %v", err)
		}
		select {
		case <-canceled:
		case <-time.After(2 * time.Second):
			t.Fatal("server generator did not observe cancel")
		}
		// Wait briefly for slot release and verify next request succeeds.
		time.Sleep(50 * time.Millisecond)
		if snap := st.Snapshot(); snap.State != "cancelled" {
			t.Fatalf("want cancelled state, got %q", snap.State)
		}
		got, err := Ask(t.Context(), s.Listener.Addr().String(), key, "fast")
		if err != nil || got != "def ok; end\n" {
			t.Fatalf("slot not released after cancel: %q, %v", got, err)
		}
	})
}

func TestPairingApproveReconnectAndRevoke(t *testing.T) {
	stateDir := t.TempDir()
	s, ts, st, key := startTestServer(t, stateDir, func(ctx context.Context, task string, onDelta func(string, int) error) (StreamStats, error) {
		_ = onDelta("puts 42", 2)
		return StreamStats{Tokens: 2, ElapsedMS: 50, TokPerSec: 40}, nil
	})
	addr := s.Listener.Addr().String()

	// Initiate pairing from PC.
	sess, err := StartPair(t.Context(), addr, "denis-laptop")
	if err != nil {
		t.Fatal(err)
	}
	if len(sess.SAS) != 7 || sess.SAS[3] != '-' {
		t.Fatalf("unexpected SAS format: %q", sess.SAS)
	}

	// Pending pair appears on TV snapshot with matching SAS.
	pending := st.Snapshot().PendingPair
	if pending == nil || pending.SAS != sess.SAS || pending.ClientName != "denis-laptop" {
		t.Fatalf("unexpected TV pending pair: %+v", pending)
	}

	// Poll while still pending.
	res, err := sess.Poll(t.Context())
	if err != nil || res.Status != "pending" {
		t.Fatalf("expected pending, got %+v, %v", res, err)
	}

	// Approve on Xbox UI.
	dev, err := ts.ApprovePairing(pending.ID)
	if err != nil {
		t.Fatal(err)
	}

	// Poll receives device ID + token ONCE.
	res, err = sess.Poll(t.Context())
	if err != nil || res.Status != "approved" || res.DeviceID != dev.ID || !strings.HasPrefix(res.Token, DeviceTokenPfx) {
		t.Fatalf("unexpected approved poll: %+v, %v", res, err)
	}
	// Second poll must fail (token already consumed and scrubbed).
	if _, err := sess.Poll(t.Context()); err == nil {
		t.Fatal("expected second poll to fail")
	}

	// Trusted PC connects WITHOUT manual RUBYBOX_KEY using full cert SHA-256 + token.
	trustedAuth := AuthConfig{
		Address:    addr,
		CertSHA256: sess.CertSHA256,
		Token:      res.Token,
	}
	var out strings.Builder
	if _, err := AskStream(t.Context(), trustedAuth, "print 42", func(d string) error {
		out.WriteString(d)
		return nil
	}); err != nil || out.String() != "puts 42" {
		t.Fatalf("trusted ask failed: %q, %v", out.String(), err)
	}

	// Wrong cert SHA-256 must be rejected by TLS VerifyConnection.
	badPinAuth := trustedAuth
	badPinAuth.CertSHA256 = strings.Repeat("0", 64)
	if _, err := FetchStatus(t.Context(), badPinAuth); err == nil || !strings.Contains(err.Error(), "сертификат") {
		t.Fatalf("expected cert mismatch error, got %v", err)
	}

	// Restart server with the SAME stateDir: trusted PC still reconnects without re-pairing!
	s.Close()
	s2, ts2, st2, _ := startTestServer(t, stateDir, func(ctx context.Context, task string, onDelta func(string, int) error) (StreamStats, error) {
		_ = onDelta("puts 99", 2)
		return StreamStats{Tokens: 2}, nil
	})
	trustedAuth.Address = s2.Listener.Addr().String()
	devs, err := ListDevices(t.Context(), trustedAuth)
	if err != nil || len(devs) != 1 || devs[0].ID != dev.ID {
		t.Fatalf("persisted trusted device lost across restart: %+v, %v", devs, err)
	}

	// Revoke all from Xbox side: old trusted token & old session key both fail immediately!
	revoked, err := ts2.RevokeAll()
	if err != nil || revoked != 1 {
		t.Fatalf("RevokeAll: %d, %v", revoked, err)
	}
	st2.ResetConnection()
	if st2.Snapshot().KeyHidden {
		t.Fatal("key should be unhidden after revoke all")
	}
	if _, err := FetchStatus(t.Context(), trustedAuth); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("revoked device still accepted: %v", err)
	}
	if _, err := Ask(t.Context(), s2.Listener.Addr().String(), key, "test"); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("old session key still accepted after RevokeAll: %v", err)
	}
}

func TestPairingDenyAndExpire(t *testing.T) {
	s, ts, _, _ := startTestServer(t, "", func(ctx context.Context, task string, onDelta func(string, int) error) (StreamStats, error) {
		return StreamStats{}, nil
	})
	addr := s.Listener.Addr().String()

	sess, err := StartPair(t.Context(), addr, "guest-pc")
	if err != nil {
		t.Fatal(err)
	}
	if err := ts.RejectPairing(sess.PairID); err != nil {
		t.Fatal(err)
	}
	res, err := sess.Poll(t.Context())
	if err != nil || res.Status != "denied" {
		t.Fatalf("expected denied, got %+v, %v", res, err)
	}

	// Expiration test using custom clock.
	now := time.Now()
	ts.mu.Lock()
	ts.lastPairStart = time.Time{}
	ts.nowFunc = func() time.Time { return now }
	ts.mu.Unlock()

	sess2, err := StartPair(t.Context(), addr, "slow-pc")
	if err != nil {
		t.Fatal(err)
	}
	ts.mu.Lock()
	now = now.Add(PairTTL + time.Second)
	ts.mu.Unlock()

	res2, err := sess2.Poll(t.Context())
	if err != nil || res2.Status != "expired" {
		t.Fatalf("expected expired, got %+v, %v", res2, err)
	}
}

func TestRedactSecrets(t *testing.T) {
	raw := "auth failed for rbx1_AbCdEfGhIjKlMnOpQrStUvWxYz012345 and key ABCDEFGHIJKLMNOPQRSTUVWXYZ234567 and custom-secret-123"
	got := RedactSecrets(raw, "custom-secret-123")
	if strings.Contains(got, "rbx1_") || strings.Contains(got, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567") || strings.Contains(got, "custom-secret-123") {
		t.Fatalf("secret leaked: %q", got)
	}
}
