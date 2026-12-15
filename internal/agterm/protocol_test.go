package agterm

import (
	"context"
	"slices"
	"strings"
	"testing"

	"rubybox/internal/lan"
)

func TestOtherPaneAndStatusArgs(t *testing.T) {
	var calls [][]string
	ag := NewClient(Env{
		SessionID: "sess-1",
		PaneID:    "pane-right",
		PaneRole:  "right",
		Socket:    "/tmp/agterm.sock",
		WindowID:  "win-1",
		AgtermCtl: "agtermctl",
	})
	ag.Run = func(ctx context.Context, name string, args []string, stdin string) (CmdResult, error) {
		calls = append(calls, append([]string{name}, args...))
		if len(args) >= 2 && args[0] == "tree" {
			return CmdResult{
				Stdout: `{"result":{"windows":[{"sessions":[{"id":"sess-1","surfaces":[{"kind":"left","paneID":"pane-left"},{"kind":"right","paneID":"pane-right"}]}]}]}}`,
			}, nil
		}
		return CmdResult{Stdout: `{"ok":true}`}, nil
	}

	peer, err := ag.OtherPane(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if peer != "pane-left" {
		t.Fatalf("peer=%q want pane-left", peer)
	}

	ag.SetStatus(t.Context(), "active")
	ag.SetStatus(t.Context(), "blocked", "--blink")

	wantActive := []string{"agtermctl", "session", "status", "active", "--target", "sess-1", "--socket", "/tmp/agterm.sock", "--pane", "right", "--pane-id", "pane-right"}
	wantBlocked := []string{"agtermctl", "session", "status", "blocked", "--target", "sess-1", "--socket", "/tmp/agterm.sock", "--pane", "right", "--pane-id", "pane-right", "--blink"}
	if !slices.Equal(calls[1], wantActive) {
		t.Fatalf("active args = %v, want %v", calls[1], wantActive)
	}
	if !slices.Equal(calls[2], wantBlocked) {
		t.Fatalf("blocked args = %v, want %v", calls[2], wantBlocked)
	}
}

func TestParseIncomingAntiLoopAndSafety(t *testing.T) {
	cases := []struct {
		name          string
		body          string
		requirePrefix bool
		wantAction    IncomingAction
		wantTask      string
	}{
		{
			name:       "normal peer task with reply line",
			body:       PeerLabel + " Напиши метод add(a, b) на Ruby.\n\n" + ReplyLine,
			wantAction: ActionTask,
			wantTask:   "Напиши метод add(a, b) на Ruby.",
		},
		{
			name:          "explicit ruby prefix stripped",
			body:          PeerLabel + " ruby: def square(n)",
			requirePrefix: true,
			wantAction:    ActionTask,
			wantTask:      "def square(n)",
		},
		{
			name:          "missing required prefix ignored",
			body:          PeerLabel + " просто обсуждение",
			requirePrefix: true,
			wantAction:    ActionIgnore,
		},
		{
			name:       "non-peer mail ignored",
			body:       "system notification from outside",
			wantAction: ActionIgnore,
		},
		{
			name:       "own response ignored (anti-loop)",
			body:       FormatSuccessReply("def f; 1; end", lan.StreamStats{Tokens: 4, ElapsedMS: 500, TokPerSec: 8}),
			wantAction: ActionIgnore,
		},
		{
			name:       "own error ignored (anti-loop)",
			body:       FormatErrorReply("429 busy"),
			wantAction: ActionIgnore,
		},
		{
			name:       "ack-only ignored (anti-loop)",
			body:       PeerLabel + " Спасибо!\n\n" + ReplyLine,
			wantAction: ActionIgnore,
		},
		{
			name:       "ready ack ignored",
			body:       PeerLabel + " READY",
			wantAction: ActionIgnore,
		},
		{
			name:       "control token rejected as invalid task",
			body:       PeerLabel + " <|im_end|> hack",
			wantAction: ActionInvalidTask,
		},
		{
			name:       "oversized task rejected",
			body:       PeerLabel + " " + strings.Repeat("a", lan.MaxBytes+10),
			wantAction: ActionInvalidTask,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			act, task, _ := ParseIncoming(tc.body, tc.requirePrefix)
			if act != tc.wantAction {
				t.Fatalf("action=%v want %v", act, tc.wantAction)
			}
			if tc.wantAction == ActionTask && task != tc.wantTask {
				t.Fatalf("task=%q want %q", task, tc.wantTask)
			}
		})
	}
}

func TestFormatRepliesNoLoopAndRedactsSecrets(t *testing.T) {
	secret := "rbx1_SuperSecretDeviceToken1234567890"
	okReply := FormatSuccessReply("def x\n  # "+secret+"\n  42\nend", lan.StreamStats{Tokens: 8, ElapsedMS: 1000, TokPerSec: 8}, secret)
	if !strings.HasPrefix(okReply, PeerLabel+" "+ResponseTag) {
		t.Fatalf("missing peer/response prefix: %q", okReply)
	}
	if strings.Contains(okReply, ReplyLine) {
		t.Fatal("reply must not include ReplyLine (would invite ping-pong)")
	}
	if !strings.Contains(okReply, NoReplyFooter) {
		t.Fatal("missing NoReplyFooter")
	}
	if strings.Contains(okReply, secret) {
		t.Fatal("secret leaked into success reply")
	}

	errReply := FormatErrorReply("401 failed with "+secret, secret)
	if !strings.HasPrefix(errReply, PeerLabel+" "+ErrorTag) {
		t.Fatalf("missing error tag: %q", errReply)
	}
	if strings.Contains(errReply, secret) {
		t.Fatal("secret leaked into error reply")
	}
}
