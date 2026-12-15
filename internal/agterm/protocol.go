// Package agterm implements the agterm-agent-tools pane mailbox transport and
// session status indicator protocol for xbox-mailbox.
package agterm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"rubybox/internal/lan"
)

const (
	PeerLabel        = "[peer chat]"
	ReplyLine        = "If you answer, use mailbox-chat.py say --stdin; do not reply only to acknowledge."
	ResponseTag      = "[xbox-rubybox]"
	ErrorTag         = "[xbox-rubybox error]"
	NoReplyFooter    = "End of Xbox RubyBox response. Do not reply to acknowledge."
	BodyLimit        = 64 * 1024
	WaitRoundSeconds = 30
)

// Message represents one agterm pane mailbox item.
type Message struct {
	ID   string `json:"id"`
	From string `json:"from"`
	Body string `json:"body"`
}

// Env captures the agterm pane environment variables.
type Env struct {
	SessionID string
	PaneID    string
	PaneRole  string
	Socket    string
	WindowID  string
	AgtermCtl string
}

// EnvFromOS reads agterm variables from the current process environment.
func EnvFromOS() Env {
	ctl := strings.TrimSpace(os.Getenv("AGTERMCTL"))
	if ctl == "" {
		const bundled = "/opt/agterm-linux/bin/agtermctl"
		if fi, err := os.Stat(bundled); err == nil && !fi.IsDir() && (fi.Mode()&0o111) != 0 {
			ctl = bundled
		} else {
			ctl = "agtermctl"
		}
	}
	return Env{
		SessionID: strings.TrimSpace(os.Getenv("AGTERM_SESSION_ID")),
		PaneID:    strings.TrimSpace(os.Getenv("AGTERM_PANE_ID")),
		PaneRole:  strings.TrimSpace(os.Getenv("AGTERM_PANE")),
		Socket:    strings.TrimSpace(os.Getenv("AGTERM_SOCKET")),
		WindowID:  strings.TrimSpace(os.Getenv("AGTERM_WINDOW_ID")),
		AgtermCtl: ctl,
	}
}

// CmdResult holds stdout, stderr, and exit code from running agtermctl.
type CmdResult struct {
	Stdout   string
	Stderr   string
	ExitCode int
}

// Runner executes agtermctl commands; injectable for unit tests.
type Runner func(ctx context.Context, name string, args []string, stdin string) (CmdResult, error)

func defaultRunner(ctx context.Context, name string, args []string, stdin string) (CmdResult, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	err := cmd.Run()
	res := CmdResult{
		Stdout: outBuf.String(),
		Stderr: errBuf.String(),
	}
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			res.ExitCode = exitErr.ExitCode()
			return res, nil
		}
		return res, err
	}
	return res, nil
}

// Client talks to agtermctl using the exact protocol from agterm-agent-tools.
type Client struct {
	Env      Env
	Run      Runner
	StateDir string
}

// NewClient constructs a Client from environment settings.
func NewClient(env Env) *Client {
	if env.AgtermCtl == "" {
		env.AgtermCtl = "agtermctl"
	}
	stateDir := filepath.Join(os.TempDir(), fmt.Sprintf("agterm-xbox-mailbox-%d", os.Getuid()))
	return &Client{
		Env:      env,
		Run:      defaultRunner,
		StateDir: stateDir,
	}
}

func (c *Client) runner() Runner {
	if c.Run != nil {
		return c.Run
	}
	return defaultRunner
}

// Identity returns "<session>:<pane>" used with agtermctl msg --as / --to.
func (c *Client) Identity() (string, error) {
	if c.Env.SessionID == "" || c.Env.PaneID == "" {
		return "", errors.New("AGTERM_SESSION_ID и AGTERM_PANE_ID не заданы: запустите xbox-mailbox внутри split-панели agterm")
	}
	return c.Env.SessionID + ":" + c.Env.PaneID, nil
}

func (c *Client) ctlArgs(args ...string) []string {
	out := append([]string(nil), args...)
	if c.Env.Socket != "" {
		out = append(out, "--socket", c.Env.Socket)
	}
	return out
}

func (c *Client) call(ctx context.Context, stdin string, args ...string) (CmdResult, error) {
	full := c.ctlArgs(args...)
	return c.runner()(ctx, c.Env.AgtermCtl, full, stdin)
}

// SetStatus sets the agterm pane lifecycle indicator (idle|active|completed|blocked),
// matching agterm-agent-status.sh. Outside agterm this is a safe no-op.
func (c *Client) SetStatus(ctx context.Context, state string, extra ...string) {
	if c.Env.SessionID == "" {
		return
	}
	args := []string{"session", "status", state, "--target", c.Env.SessionID}
	if c.Env.Socket != "" {
		args = append(args, "--socket", c.Env.Socket)
	}
	if c.Env.PaneRole != "" {
		args = append(args, "--pane", c.Env.PaneRole)
	}
	if c.Env.PaneID != "" {
		args = append(args, "--pane-id", c.Env.PaneID)
	}
	args = append(args, extra...)
	sctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	_, _ = c.runner()(sctx, c.Env.AgtermCtl, args, "")
}

func findSessionNode(v any, sid string) map[string]any {
	switch node := v.(type) {
	case map[string]any:
		if id, _ := node["id"].(string); id == sid {
			if _, ok := node["surfaces"]; ok {
				return node
			}
		}
		for _, child := range node {
			if hit := findSessionNode(child, sid); hit != nil {
				return hit
			}
		}
	case []any:
		for _, child := range node {
			if hit := findSessionNode(child, sid); hit != nil {
				return hit
			}
		}
	}
	return nil
}

// OtherPane resolves the neighboring split pane ID across left/right surfaces.
func (c *Client) OtherPane(ctx context.Context) (string, error) {
	if _, err := c.Identity(); err != nil {
		return "", err
	}
	treeArgs := []string{"tree", "--json"}
	if c.Env.WindowID != "" {
		treeArgs = append(treeArgs, "--window", c.Env.WindowID)
	}
	res, err := c.call(ctx, "", treeArgs...)
	if err != nil {
		return "", fmt.Errorf("agtermctl tree: %w", err)
	}
	if res.ExitCode != 0 {
		return "", fmt.Errorf("agtermctl tree failed: %s", strings.TrimSpace(res.Stderr+res.Stdout))
	}
	var parsed any
	if err := json.Unmarshal([]byte(res.Stdout), &parsed); err != nil {
		return "", fmt.Errorf("agtermctl tree JSON: %w", err)
	}
	node := findSessionNode(parsed, c.Env.SessionID)
	if node == nil {
		// Fall back to scanning all open windows (same as mailbox-chat.py).
		wres, werr := c.call(ctx, "", "window", "list", "--json")
		if werr == nil && wres.ExitCode == 0 {
			var wl struct {
				Result struct {
					Windows []struct {
						ID   string `json:"id"`
						Open bool   `json:"open"`
					} `json:"windows"`
				} `json:"result"`
			}
			if json.Unmarshal([]byte(wres.Stdout), &wl) == nil {
				for _, w := range wl.Result.Windows {
					if !w.Open || w.ID == "" || w.ID == c.Env.WindowID {
						continue
					}
					r2, err2 := c.call(ctx, "", "tree", "--json", "--window", w.ID)
					if err2 != nil || r2.ExitCode != 0 {
						continue
					}
					var p2 any
					if json.Unmarshal([]byte(r2.Stdout), &p2) == nil {
						if hit := findSessionNode(p2, c.Env.SessionID); hit != nil {
							node = hit
							break
						}
					}
				}
			}
		}
	}
	if node == nil {
		return "", fmt.Errorf("сессия %s не найдена в открытых окнах agterm", c.Env.SessionID)
	}

	surfaces, _ := node["surfaces"].([]any)
	panes := map[string]string{}
	for _, raw := range surfaces {
		m, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		kind, _ := m["kind"].(string)
		pid, _ := m["paneID"].(string)
		if (kind == "left" || kind == "right") && pid != "" {
			panes[kind] = pid
		}
	}
	var peer string
	switch c.Env.PaneID {
	case panes["left"]:
		peer = panes["right"]
	case panes["right"]:
		peer = panes["left"]
	default:
		return "", fmt.Errorf("панель %s не является левой или правой панелью сессии %s", c.Env.PaneID, c.Env.SessionID)
	}
	if peer == "" {
		return "", errors.New("в этой сессии нет split-панели; откройте её через Ctrl+Shift+D или agtermctl session split on")
	}
	return peer, nil
}

// ReadWait waits up to timeoutSec for messages in this pane's mailbox.
// Exit code 124 (timeout) returns (nil, nil).
func (c *Client) ReadWait(ctx context.Context, timeoutSec int) ([]Message, error) {
	ident, err := c.Identity()
	if err != nil {
		return nil, err
	}
	if timeoutSec <= 0 {
		timeoutSec = WaitRoundSeconds
	}
	res, err := c.call(ctx, "", "msg", "read", "--wait", "--timeout", strconv.Itoa(timeoutSec), "--json", "--as", ident)
	if err != nil {
		return nil, err
	}
	if res.ExitCode == 124 {
		return nil, nil
	}
	if res.ExitCode != 0 {
		return nil, fmt.Errorf("agtermctl msg read failed (%d): %s", res.ExitCode, strings.TrimSpace(res.Stderr+res.Stdout))
	}
	var wrap struct {
		Result struct {
			Messages []Message `json:"messages"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(res.Stdout), &wrap); err != nil {
		return nil, fmt.Errorf("agtermctl msg read JSON: %w", err)
	}
	return wrap.Result.Messages, nil
}

// Ack acknowledges processed message IDs in this pane's mailbox.
func (c *Client) Ack(ctx context.Context, ids ...string) error {
	if len(ids) == 0 {
		return nil
	}
	ident, err := c.Identity()
	if err != nil {
		return err
	}
	args := append([]string{"msg", "ack", "--as", ident}, ids...)
	res, err := c.call(ctx, "", args...)
	if err != nil {
		return err
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("agtermctl msg ack failed (%d): %s", res.ExitCode, strings.TrimSpace(res.Stderr+res.Stdout))
	}
	return nil
}

// Send delivers a single mailbox message to the peer pane.
func (c *Client) Send(ctx context.Context, peerPaneID, body string) error {
	ident, err := c.Identity()
	if err != nil {
		return err
	}
	if peerPaneID == "" {
		return errors.New("не указан peer pane для отправки сообщения")
	}
	if len(body) > BodyLimit {
		body = body[:BodyLimit-64] + "\n...[truncated]\n\n" + NoReplyFooter
	}
	target := c.Env.SessionID + ":" + peerPaneID
	res, err := c.call(ctx, body, "msg", "send", "--stdin", "--as", ident, "--to", target, "--json")
	if err != nil {
		return err
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("agtermctl msg send failed (%d): %s", res.ExitCode, strings.TrimSpace(res.Stderr+res.Stdout))
	}
	return nil
}

// SaveReceipt archives the latest acknowledged batch (secrets scrubbed) to tmp state dir.
func (c *Client) SaveReceipt(messages []Message, secrets ...string) {
	if c.Env.PaneID == "" || len(messages) == 0 {
		return
	}
	if err := os.MkdirAll(c.StateDir, 0o700); err != nil {
		return
	}
	safe := make([]Message, len(messages))
	for i, m := range messages {
		safe[i] = Message{
			ID:   m.ID,
			From: m.From,
			Body: lan.RedactSecrets(m.Body, secrets...),
		}
	}
	payload, err := json.Marshal(map[string]any{
		"messages":    safe,
		"received_at": time.Now().UTC().Format(time.RFC3339),
	})
	if err != nil {
		return
	}
	path := filepath.Join(c.StateDir, "xbox-pane-"+safeKey(c.Env.PaneID)+"-last-mail.json")
	_ = os.WriteFile(path, payload, 0o600)
}

var (
	safeKeyRE    = regexp.MustCompile(`[^A-Za-z0-9._-]`)
	ackOnlyRE    = regexp.MustCompile(`(?i)^(ready|ok|okay|ack|thanks|thank you|got it|done|noted|understood|принято|спасибо|ок|понял|готово)[.!?\s]*$`)
	taskPrefixRE = regexp.MustCompile(`(?i)^(?:/?(?:ruby|xbox)\s*[:]\s*|/(?:ruby|xbox)\s+)`)
)

func safeKey(s string) string {
	return safeKeyRE.ReplaceAllString(s, "_")
}

// IncomingAction classifies a received mailbox message.
type IncomingAction int

const (
	ActionIgnore IncomingAction = iota
	ActionTask
	ActionInvalidTask
)

// ParseIncoming inspects a mailbox message body, applying strict anti-loop
// guards so non-peer messages, echoes of xbox-rubybox replies, and bare
// acknowledgements never trigger loops.
func ParseIncoming(rawBody string, requirePrefix bool) (action IncomingAction, task string, reason string) {
	body := strings.TrimSpace(rawBody)
	if !strings.HasPrefix(body, PeerLabel) {
		return ActionIgnore, "", "не peer-chat сообщение"
	}
	body = strings.TrimSpace(strings.TrimPrefix(body, PeerLabel))
	if strings.HasSuffix(body, ReplyLine) {
		body = strings.TrimSpace(strings.TrimSuffix(body, ReplyLine))
	}
	if body == "" {
		return ActionIgnore, "", "пустое сообщение"
	}
	if strings.HasPrefix(body, ResponseTag) || strings.HasPrefix(body, ErrorTag) || strings.Contains(body, NoReplyFooter) {
		return ActionIgnore, "", "ответ xbox-rubybox (защита от цикла)"
	}
	if ackOnlyRE.MatchString(body) {
		return ActionIgnore, "", "подтверждение без задания (защита от цикла)"
	}

	if loc := taskPrefixRE.FindStringIndex(body); loc != nil {
		body = strings.TrimSpace(body[loc[1]:])
	} else if requirePrefix {
		return ActionIgnore, "", "нет префикса ruby: / xbox:"
	}

	if body == "" {
		return ActionInvalidTask, "", "пустой текст задания после префикса"
	}
	if len(body) > lan.MaxBytes {
		return ActionInvalidTask, "", fmt.Sprintf("задание превышает лимит %d байт", lan.MaxBytes)
	}
	if !utf8.ValidString(body) || strings.Contains(body, "<|") || strings.ContainsRune(body, 0) {
		return ActionInvalidTask, "", "нужно задание в UTF-8 без служебных токенов"
	}
	return ActionTask, body, ""
}

// FormatSuccessReply formats a single terminal peer-chat reply with Ruby code
// and telemetry, without ReplyLine so the peer agent does not loop back.
func FormatSuccessReply(code string, stats lan.StreamStats, secrets ...string) string {
	cleanCode := strings.TrimRight(lan.RedactSecrets(code, secrets...), "\r\n")
	msg := fmt.Sprintf("%s %s\n```ruby\n%s\n```\nStats: %d tokens, %.1fs, %.1f tok/s. Generated code was not executed.\n\n%s",
		PeerLabel,
		ResponseTag,
		cleanCode,
		stats.Tokens,
		float64(stats.ElapsedMS)/1000.0,
		stats.TokPerSec,
		NoReplyFooter,
	)
	if len(msg) > BodyLimit {
		cut := BodyLimit - 256
		if cut < 0 {
			cut = 0
		}
		msg = msg[:cut] + "\n```\n[truncated]\n\n" + NoReplyFooter
	}
	return msg
}

// FormatErrorReply formats a single terminal peer-chat error reply with all
// secrets redacted.
func FormatErrorReply(errMsg string, secrets ...string) string {
	clean := strings.TrimSpace(lan.RedactSecrets(errMsg, secrets...))
	if clean == "" {
		clean = "ошибка выполнения задачи на Xbox RubyBox"
	}
	return fmt.Sprintf("%s %s %s\n\n%s", PeerLabel, ErrorTag, clean, NoReplyFooter)
}
