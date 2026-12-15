package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"rubybox/internal/agterm"
	"rubybox/internal/client"
	"rubybox/internal/lan"
)

func setupPairedMockXbox(t *testing.T, gen lan.StreamGenerate) (cfgPath, secretToken string) {
	t.Helper()
	cert, key, err := lan.LoadOrCreateIdentity(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ts, err := lan.NewTrustStore(t.TempDir(), cert.Certificate[0], key[16:])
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

	sess, err := lan.StartPair(t.Context(), s.Listener.Addr().String(), "agterm-box")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ts.ApprovePairing(sess.PairID); err != nil {
		t.Fatal(err)
	}
	res, err := sess.Poll(t.Context())
	if err != nil || res.Status != "approved" {
		t.Fatalf("pair failed: %+v, %v", res, err)
	}
	host, port, _ := net.SplitHostPort(s.Listener.Addr().String())
	cfgPath = filepath.Join(t.TempDir(), "config.json")
	if err := client.Save(cfgPath, &client.Config{
		Host:       host,
		Port:       port,
		CertSHA256: sess.CertSHA256,
		DeviceID:   res.DeviceID,
		DeviceName: "agterm-box",
		Token:      res.Token,
	}); err != nil {
		t.Fatal(err)
	}
	return cfgPath, res.Token
}

func TestXboxMailboxOneShotAndIndicators(t *testing.T) {
	t.Setenv("RUBYBOX_KEY", "")
	cfgPath, secretToken := setupPairedMockXbox(t, func(ctx context.Context, task string, onDelta func(string, int) error) (lan.StreamStats, error) {
		if task != "Напиши метод double(x)" {
			t.Errorf("unexpected task %q", task)
		}
		_ = onDelta("def double(x)\n  x * 2\nend", 7)
		return lan.StreamStats{Tokens: 7, ElapsedMS: 300, TokPerSec: 23.3}, nil
	})

	var mu sync.Mutex
	var statuses []string
	var sentBodies []string
	var acked []string
	readCount := 0

	ag := agterm.NewClient(agterm.Env{
		SessionID: "s1",
		PaneID:    "p-xbox",
		PaneRole:  "right",
		Socket:    "/tmp/mock.sock",
		AgtermCtl: "agtermctl",
	})
	ag.StateDir = t.TempDir()
	ag.Run = func(ctx context.Context, name string, args []string, stdin string) (agterm.CmdResult, error) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case len(args) >= 1 && args[0] == "tree":
			return agterm.CmdResult{Stdout: `{"id":"s1","surfaces":[{"kind":"left","paneID":"p-codex"},{"kind":"right","paneID":"p-xbox"}]}`}, nil
		case len(args) >= 3 && args[0] == "session" && args[1] == "status":
			statuses = append(statuses, args[2])
			return agterm.CmdResult{}, nil
		case len(args) >= 2 && args[0] == "msg" && args[1] == "read":
			readCount++
			if readCount == 1 {
				// Deliver a non-peer message, an ack, an echo, and ONE real task in one batch.
				msgs := []agterm.Message{
					{ID: "m1", From: "bus", Body: "non-peer alert"},
					{ID: "m2", From: "s1:p-codex", Body: agterm.PeerLabel + " READY"},
					{ID: "m3", From: "s1:p-codex", Body: agterm.FormatSuccessReply("def old; end", lan.StreamStats{})},
					{ID: "m4", From: "s1:p-codex", Body: agterm.PeerLabel + " ruby: Напиши метод double(x)\n\n" + agterm.ReplyLine},
				}
				raw, _ := json.Marshal(map[string]any{"result": map[string]any{"messages": msgs}})
				return agterm.CmdResult{Stdout: string(raw)}, nil
			}
			return agterm.CmdResult{ExitCode: 124}, nil
		case len(args) >= 2 && args[0] == "msg" && args[1] == "ack":
			acked = append(acked, args...)
			return agterm.CmdResult{}, nil
		case len(args) >= 2 && args[0] == "msg" && args[1] == "send":
			sentBodies = append(sentBodies, stdin)
			return agterm.CmdResult{Stdout: `{"ok":true}`}, nil
		}
		return agterm.CmdResult{}, nil
	}

	var stdout, stderr bytes.Buffer
	code := run([]string{"--config", cfgPath, "--once", "serve"}, &stdout, &stderr, ag)
	if code != 0 {
		t.Fatalf("serve exit=%d stderr=%s", code, stderr.String())
	}

	// Exactly ONE reply sent for the entire batch (ignored non-peer, READY, and echo).
	if len(sentBodies) != 1 {
		t.Fatalf("expected exactly 1 reply, got %d: %v", len(sentBodies), sentBodies)
	}
	reply := sentBodies[0]
	if !strings.Contains(reply, "def double(x)") || !strings.Contains(reply, agterm.ResponseTag) || !strings.Contains(reply, agterm.NoReplyFooter) {
		t.Fatalf("unexpected reply: %q", reply)
	}
	if strings.Contains(reply, agterm.ReplyLine) {
		t.Fatal("reply must not contain ReplyLine")
	}
	if strings.Contains(reply, secretToken) {
		t.Fatal("reply leaked device token")
	}
	if !slices.Contains(statuses, "active") || !slices.Contains(statuses, "completed") || !slices.Contains(statuses, "idle") {
		t.Fatalf("unexpected agterm indicator transitions: %v", statuses)
	}
	if !strings.Contains(stdout.String(), "def double(x)") {
		t.Fatalf("expected live streamed Ruby in terminal stdout, got %q", stdout.String())
	}
}

func TestXboxMailboxErrorRedactsSecrets(t *testing.T) {
	t.Setenv("RUBYBOX_KEY", "")
	cfgPath, secretToken := setupPairedMockXbox(t, func(ctx context.Context, task string, onDelta func(string, int) error) (lan.StreamStats, error) {
		return lan.StreamStats{}, errors.New("failure with leaked token " + "rbx1_FakeToken12345678901234567890")
	})

	var sentBodies []string
	ag := agterm.NewClient(agterm.Env{SessionID: "s1", PaneID: "p-xbox", AgtermCtl: "agtermctl"})
	ag.StateDir = t.TempDir()
	ag.Run = func(ctx context.Context, name string, args []string, stdin string) (agterm.CmdResult, error) {
		switch {
		case len(args) >= 1 && args[0] == "tree":
			return agterm.CmdResult{Stdout: `{"id":"s1","surfaces":[{"kind":"left","paneID":"p-neon"},{"kind":"right","paneID":"p-xbox"}]}`}, nil
		case len(args) >= 2 && args[0] == "msg" && args[1] == "read":
			msgs := []agterm.Message{{ID: "m1", Body: agterm.PeerLabel + " broken task"}}
			raw, _ := json.Marshal(map[string]any{"result": map[string]any{"messages": msgs}})
			return agterm.CmdResult{Stdout: string(raw)}, nil
		case len(args) >= 2 && args[0] == "msg" && args[1] == "send":
			sentBodies = append(sentBodies, stdin)
			return agterm.CmdResult{Stdout: `{"ok":true}`}, nil
		}
		return agterm.CmdResult{}, nil
	}

	var stdout, stderr bytes.Buffer
	code := run([]string{"--config", cfgPath, "--once"}, &stdout, &stderr, ag)
	if code != 0 {
		t.Fatalf("exit=%d stderr=%s", code, stderr.String())
	}
	if len(sentBodies) != 1 {
		t.Fatalf("expected 1 error reply, got %d", len(sentBodies))
	}
	if !strings.Contains(sentBodies[0], agterm.ErrorTag) {
		t.Fatalf("expected error tag, got %q", sentBodies[0])
	}
	if strings.Contains(sentBodies[0], "rbx1_") || strings.Contains(sentBodies[0], secretToken) {
		t.Fatalf("secret leaked in error reply: %q", sentBodies[0])
	}
}

func TestXboxMailboxPerMessageAckPreservesQueuedTasks(t *testing.T) {
	t.Setenv("RUBYBOX_KEY", "")
	cfgPath, _ := setupPairedMockXbox(t, func(ctx context.Context, task string, onDelta func(string, int) error) (lan.StreamStats, error) {
		_ = onDelta("# "+task+"\ndef f; 1; end", 5)
		return lan.StreamStats{Tokens: 5, ElapsedMS: 100, TokPerSec: 50}, nil
	})

	var ackedIDs []string
	var sentBodies []string
	ag := agterm.NewClient(agterm.Env{SessionID: "s1", PaneID: "p-xbox", AgtermCtl: "agtermctl"})
	ag.StateDir = t.TempDir()
	ag.Run = func(ctx context.Context, name string, args []string, stdin string) (agterm.CmdResult, error) {
		switch {
		case len(args) >= 1 && args[0] == "tree":
			return agterm.CmdResult{Stdout: `{"id":"s1","surfaces":[{"kind":"left","paneID":"p-codex"},{"kind":"right","paneID":"p-xbox"}]}`}, nil
		case len(args) >= 2 && args[0] == "msg" && args[1] == "read":
			msgs := []agterm.Message{
				{ID: "task-1", Body: agterm.PeerLabel + " first task"},
				{ID: "task-2", Body: agterm.PeerLabel + " second task"},
			}
			raw, _ := json.Marshal(map[string]any{"result": map[string]any{"messages": msgs}})
			return agterm.CmdResult{Stdout: string(raw)}, nil
		case len(args) >= 2 && args[0] == "msg" && args[1] == "ack":
			// args: msg ack --as s1:p-xbox <id...>
			ackedIDs = append(ackedIDs, args[4:]...)
			return agterm.CmdResult{}, nil
		case len(args) >= 2 && args[0] == "msg" && args[1] == "send":
			sentBodies = append(sentBodies, stdin)
			return agterm.CmdResult{Stdout: `{"ok":true}`}, nil
		}
		return agterm.CmdResult{}, nil
	}

	var stdout, stderr bytes.Buffer
	code := run([]string{"--config", cfgPath, "--once"}, &stdout, &stderr, ag)
	if code != 0 {
		t.Fatalf("exit=%d stderr=%s", code, stderr.String())
	}
	if len(sentBodies) != 1 || !strings.Contains(sentBodies[0], "first task") {
		t.Fatalf("expected only first task reply, got %v", sentBodies)
	}
	if !slices.Equal(ackedIDs, []string{"task-1"}) {
		t.Fatalf("ackedIDs=%v want [task-1] (task-2 must stay queued!)", ackedIDs)
	}
}

func TestXboxMailboxRetryDeliveryWithoutRegenerating(t *testing.T) {
	t.Setenv("RUBYBOX_KEY", "")
	origDelay := deliveryRetryDelay
	deliveryRetryDelay = 5 * time.Millisecond
	t.Cleanup(func() { deliveryRetryDelay = origDelay })

	var xboxCalls int
	cfgPath, _ := setupPairedMockXbox(t, func(ctx context.Context, task string, onDelta func(string, int) error) (lan.StreamStats, error) {
		xboxCalls++
		_ = onDelta("def retry_ok; 42; end", 6)
		return lan.StreamStats{Tokens: 6, ElapsedMS: 100, TokPerSec: 60}, nil
	})

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	var mu sync.Mutex
	var reads, sendAttempts, successfulSends int
	var ackedIDs []string
	var deliveredBody string

	ag := agterm.NewClient(agterm.Env{SessionID: "s1", PaneID: "p-xbox", AgtermCtl: "agtermctl"})
	ag.StateDir = t.TempDir()
	ag.Run = func(c context.Context, name string, args []string, stdin string) (agterm.CmdResult, error) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case len(args) >= 1 && args[0] == "tree":
			return agterm.CmdResult{Stdout: `{"id":"s1","surfaces":[{"kind":"left","paneID":"p-codex"},{"kind":"right","paneID":"p-xbox"}]}`}, nil
		case len(args) >= 2 && args[0] == "msg" && args[1] == "read":
			reads++
			if len(ackedIDs) == 0 {
				msgs := []agterm.Message{{ID: "m-retry", Body: agterm.PeerLabel + " Напиши retry_ok"}}
				raw, _ := json.Marshal(map[string]any{"result": map[string]any{"messages": msgs}})
				return agterm.CmdResult{Stdout: string(raw)}, nil
			}
			cancel()
			return agterm.CmdResult{ExitCode: 124}, nil
		case len(args) >= 2 && args[0] == "msg" && args[1] == "send":
			sendAttempts++
			if sendAttempts == 1 {
				return agterm.CmdResult{ExitCode: 1, Stderr: "temporary socket error"}, nil
			}
			successfulSends++
			deliveredBody = stdin
			return agterm.CmdResult{Stdout: `{"ok":true}`}, nil
		case len(args) >= 2 && args[0] == "msg" && args[1] == "ack":
			ackedIDs = append(ackedIDs, args[4:]...)
			return agterm.CmdResult{}, nil
		}
		return agterm.CmdResult{}, nil
	}

	var stdout, stderr bytes.Buffer
	code := runServeWithContext(ctx, mailboxOptions{ConfigPath: cfgPath}, &stdout, &stderr, ag)
	if code != 0 {
		t.Fatalf("serve exit=%d stderr=%s", code, stderr.String())
	}
	if xboxCalls != 1 {
		t.Fatalf("xboxCalls=%d want 1 (must reuse cached reply without regenerating)", xboxCalls)
	}
	if sendAttempts != 2 || successfulSends != 1 {
		t.Fatalf("sendAttempts=%d successfulSends=%d want 2, 1", sendAttempts, successfulSends)
	}
	if !slices.Equal(ackedIDs, []string{"m-retry"}) {
		t.Fatalf("ackedIDs=%v want [m-retry]", ackedIDs)
	}
	if !strings.Contains(deliveredBody, "def retry_ok; 42; end") {
		t.Fatalf("unexpected delivered body: %q", deliveredBody)
	}
}

func TestXboxMailboxOnceReturnsNonZeroOnSendFailure(t *testing.T) {
	t.Setenv("RUBYBOX_KEY", "")
	cfgPath, _ := setupPairedMockXbox(t, func(ctx context.Context, task string, onDelta func(string, int) error) (lan.StreamStats, error) {
		_ = onDelta("def fail_send; 1; end", 5)
		return lan.StreamStats{Tokens: 5, ElapsedMS: 50, TokPerSec: 100}, nil
	})

	var acks int
	ag := agterm.NewClient(agterm.Env{SessionID: "s1", PaneID: "p-xbox", AgtermCtl: "agtermctl"})
	ag.StateDir = t.TempDir()
	ag.Run = func(c context.Context, name string, args []string, stdin string) (agterm.CmdResult, error) {
		switch {
		case len(args) >= 1 && args[0] == "tree":
			return agterm.CmdResult{Stdout: `{"id":"s1","surfaces":[{"kind":"left","paneID":"p-codex"},{"kind":"right","paneID":"p-xbox"}]}`}, nil
		case len(args) >= 2 && args[0] == "msg" && args[1] == "read":
			msgs := []agterm.Message{{ID: "m-fail", Body: agterm.PeerLabel + " test"}}
			raw, _ := json.Marshal(map[string]any{"result": map[string]any{"messages": msgs}})
			return agterm.CmdResult{Stdout: string(raw)}, nil
		case len(args) >= 2 && args[0] == "msg" && args[1] == "send":
			return agterm.CmdResult{ExitCode: 1, Stderr: "send failed"}, nil
		case len(args) >= 2 && args[0] == "msg" && args[1] == "ack":
			acks++
			return agterm.CmdResult{}, nil
		}
		return agterm.CmdResult{}, nil
	}

	var stdout, stderr bytes.Buffer
	code := run([]string{"--config", cfgPath, "--once"}, &stdout, &stderr, ag)
	if code == 0 {
		t.Fatal("expected non-zero exit code when --once fails to deliver reply")
	}
	if acks != 0 {
		t.Fatalf("acks=%d want 0 (message must remain queued on delivery failure)", acks)
	}
}
