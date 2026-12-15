// Command xbox-mailbox bridges an agterm split pane (neighboring Codex or
// Antigravity/Neon) with Xbox RubyBox using the agterm-agent-tools mailbox
// protocol and agterm pane status indicators.
//
// Each incoming peer task receives exactly one response or sanitized error.
// It never loops, never reads/uploads local workspace files automatically,
// never executes model output, and never leaks keys or tokens.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"rubybox/internal/agterm"
	"rubybox/internal/client"
	"rubybox/internal/lan"
)

type mailboxOptions struct {
	Host          string
	Port          string
	ConfigPath    string
	Once          bool
	RequirePrefix bool
	JSON          bool
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, `Использование:
  xbox-mailbox [serve] [флаги]   Слушать mailbox панели agterm и выполнять Ruby-задачи на Xbox
  xbox-mailbox status [--json]   Проверить agterm split-панель и доступность Xbox RubyBox

Флаги:
  --host <IP>         Переопределить IPv4-адрес Xbox
  --port <PORT>       Порт Xbox (по умолчанию 8743)
  --config <PATH>     Путь к config.json (или XBOX_RUBYBOX_CONFIG)
  --once              Обработать одно входящее задание и завершиться
  --require-prefix    Принимать только задания с префиксом ruby: или xbox:
  --json              Вывод статуса в JSON
  -h, --help          Показать справку

Работа с Codex и Neon в соседней панели agterm:
  1. Откройте agterm со split-панелью (Ctrl+Shift+D).
  2. В одной панели запустите codex-mailbox или agy-mailbox.
  3. В другой панели запустите xbox-mailbox.
  4. Агент отправляет конкретное Ruby-задание через mailbox-chat.py say --stdin
     и получает ровно один ответ или ошибку без циклов и автоотправки файлов.`)
}

func parseArgs(args []string) (cmd string, opts mailboxOptions, showHelp bool, err error) {
	cmd = "serve"
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-h" || a == "--help":
			showHelp = true
		case a == "--once":
			opts.Once = true
		case a == "--require-prefix":
			opts.RequirePrefix = true
		case a == "--json":
			opts.JSON = true
		case a == "--host":
			if i+1 >= len(args) {
				return "", opts, false, errors.New("--host требует IPv4-адрес")
			}
			i++
			opts.Host = args[i]
		case strings.HasPrefix(a, "--host="):
			opts.Host = strings.TrimPrefix(a, "--host=")
		case a == "--port":
			if i+1 >= len(args) {
				return "", opts, false, errors.New("--port требует номер порта")
			}
			i++
			opts.Port = args[i]
		case strings.HasPrefix(a, "--port="):
			opts.Port = strings.TrimPrefix(a, "--port=")
		case a == "--config":
			if i+1 >= len(args) {
				return "", opts, false, errors.New("--config требует путь")
			}
			i++
			opts.ConfigPath = args[i]
		case strings.HasPrefix(a, "--config="):
			opts.ConfigPath = strings.TrimPrefix(a, "--config=")
		case a == "serve" || a == "status" || a == "help":
			cmd = a
		default:
			return "", opts, false, fmt.Errorf("неизвестный аргумент: %s", a)
		}
	}
	return cmd, opts, showHelp, nil
}

func run(args []string, stdout, stderr io.Writer, ag *agterm.Client) int {
	cmd, opts, showHelp, err := parseArgs(args)
	if err != nil {
		fmt.Fprintf(stderr, "xbox-mailbox: %v\n", err)
		return 2
	}
	if showHelp || cmd == "help" {
		printUsage(stdout)
		return 0
	}
	if ag == nil {
		ag = agterm.NewClient(agterm.EnvFromOS())
	}

	switch cmd {
	case "status":
		return runStatus(opts, stdout, stderr, ag)
	case "serve":
		return runServe(opts, stdout, stderr, ag)
	default:
		printUsage(stderr)
		return 2
	}
}

func runStatus(opts mailboxOptions, stdout, stderr io.Writer, ag *agterm.Client) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	report := map[string]any{
		"session": ag.Env.SessionID,
		"pane":    ag.Env.PaneID,
	}

	peer, peerErr := ag.OtherPane(ctx)
	if peerErr != nil {
		report["agterm_error"] = peerErr.Error()
	} else {
		report["peer_pane"] = peer
	}

	auth, _, authErr := client.ResolveAuth(opts.ConfigPath, opts.Host, opts.Port, os.Getenv("RUBYBOX_KEY"))
	var xboxStatus *lan.StatusResponse
	var xboxErr error
	if authErr != nil {
		xboxErr = authErr
	} else {
		st, err := lan.FetchStatus(ctx, auth)
		if err != nil {
			xboxErr = errors.New(lan.RedactSecrets(err.Error(), auth.Token, auth.Key))
		} else {
			xboxStatus = &st
		}
	}
	if xboxErr != nil {
		report["xbox_error"] = xboxErr.Error()
	} else if xboxStatus != nil {
		report["xbox"] = xboxStatus
	}

	if opts.JSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(report)
	} else {
		fmt.Fprintln(stdout, "xbox-mailbox статус:")
		if peerErr != nil {
			fmt.Fprintf(stdout, "  agterm: %v\n", peerErr)
		} else {
			fmt.Fprintf(stdout, "  agterm: панель %s ⇄ соседняя панель %s\n", ag.Env.PaneID, peer)
		}
		if xboxErr != nil {
			fmt.Fprintf(stdout, "  Xbox:   ошибка — %v\n", xboxErr)
		} else if xboxStatus != nil {
			fmt.Fprintf(stdout, "  Xbox:   %s (%s · %d/%d МиБ · %s)\n",
				xboxStatus.Address, xboxStatus.Model, xboxStatus.MemoryMiB, xboxStatus.MemoryLimitMiB, xboxStatus.StatusText)
		}
	}

	if peerErr != nil || xboxErr != nil {
		return 1
	}
	return 0
}

var deliveryRetryDelay = time.Second

func runServe(opts mailboxOptions, stdout, stderr io.Writer, ag *agterm.Client) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return runServeWithContext(ctx, opts, stdout, stderr, ag)
}

func runServeWithContext(ctx context.Context, opts mailboxOptions, stdout, stderr io.Writer, ag *agterm.Client) int {

	peer, err := ag.OtherPane(ctx)
	if err != nil {
		fmt.Fprintf(stderr, "xbox-mailbox: %v\n", err)
		return 1
	}

	auth, _, err := client.ResolveAuth(opts.ConfigPath, opts.Host, opts.Port, os.Getenv("RUBYBOX_KEY"))
	if err != nil {
		ag.SetStatus(context.Background(), "blocked", "--blink")
		fmt.Fprintf(stderr, "xbox-mailbox: %v\n", err)
		return 1
	}

	lock, err := ag.AcquirePaneLock()
	if err != nil {
		fmt.Fprintf(stderr, "xbox-mailbox: %v\n", err)
		return 1
	}
	defer func() {
		_ = lock.Close()
	}()
	defer ag.SetStatus(context.Background(), "idle")

	checkCtx, cancelCheck := context.WithTimeout(ctx, 5*time.Second)
	st, checkErr := lan.FetchStatus(checkCtx, auth)
	cancelCheck()
	if checkErr != nil {
		ag.SetStatus(ctx, "blocked", "--blink")
		fmt.Fprintf(stderr, "xbox-mailbox: предупреждение — Xbox %s пока недоступен (%s). Ожидаю задания в панели %s (сосед %s)…\n",
			auth.Address, lan.RedactSecrets(checkErr.Error(), auth.Token, auth.Key), ag.Env.PaneID, peer)
	} else {
		ag.SetStatus(ctx, "completed")
		fmt.Fprintf(stderr, "xbox-mailbox готов: панель %s ⇄ сосед %s · Xbox %s (%d/%d МиБ)\n",
			ag.Env.PaneID, peer, st.Address, st.MemoryMiB, st.MemoryLimitMiB)
	}
	fmt.Fprintln(stderr, "Один ответ или ошибка на каждое задание. Автоисполнение, автоотправка файлов и циклы отключены. Ctrl+C для выхода.")

	type pendingReply struct {
		body          string
		blockedStatus bool
	}

	delivered := make(map[string]struct{})
	pendingReplies := make(map[string]pendingReply)
	failures := 0

	deliver := func(msg agterm.Message, pr pendingReply) bool {
		if serr := ag.Send(ctx, peer, pr.body); serr != nil {
			fmt.Fprintf(stderr, "[xbox-mailbox] Ошибка отправки ответа соседу: %v\n", serr)
			if msg.ID != "" {
				pendingReplies[msg.ID] = pr
			}
			ag.SetStatus(ctx, "blocked", "--blink")
			if !opts.Once && deliveryRetryDelay > 0 {
				select {
				case <-ctx.Done():
				case <-time.After(deliveryRetryDelay):
				}
			}
			return false
		}
		if msg.ID != "" {
			delete(pendingReplies, msg.ID)
			delivered[msg.ID] = struct{}{}
		}
		ackMessage(ag, msg, stderr, auth.Token, auth.Key)
		if pr.blockedStatus {
			ag.SetStatus(ctx, "blocked", "--blink")
		} else {
			ag.SetStatus(ctx, "completed")
		}
		return true
	}

	for ctx.Err() == nil {
		messages, err := ag.ReadWait(ctx, agterm.WaitRoundSeconds)
		if err != nil {
			if ctx.Err() != nil {
				break
			}
			failures++
			if failures == 1 {
				fmt.Fprintf(stderr, "xbox-mailbox: ошибка чтения mailbox (повтор): %v\n", err)
			}
			select {
			case <-ctx.Done():
				break
			case <-time.After(time.Duration(min(failures, 5)) * time.Second):
			}
			continue
		}
		failures = 0
		if len(messages) == 0 {
			continue
		}

		for _, msg := range messages {
			if ctx.Err() != nil {
				break
			}
			if msg.ID != "" {
				if _, done := delivered[msg.ID]; done {
					ackMessage(ag, msg, stderr, auth.Token, auth.Key)
					continue
				}
				if pr, hasPending := pendingReplies[msg.ID]; hasPending {
					ok := deliver(msg, pr)
					if opts.Once {
						if ok {
							return 0
						}
						return 1
					}
					continue
				}
			}

			action, task, reason := agterm.ParseIncoming(msg.Body, opts.RequirePrefix)
			switch action {
			case agterm.ActionIgnore:
				fmt.Fprintf(stderr, "[xbox-mailbox] пропуск сообщения %s: %s\n", msg.ID, reason)
				if msg.ID != "" {
					delivered[msg.ID] = struct{}{}
				}
				ackMessage(ag, msg, stderr, auth.Token, auth.Key)
				continue
			case agterm.ActionInvalidTask:
				pr := pendingReply{
					body: agterm.FormatErrorReply(reason, auth.Token, auth.Key),
				}
				ok := deliver(msg, pr)
				if opts.Once {
					if ok {
						return 0
					}
					return 1
				}
				continue
			case agterm.ActionTask:
				replyBody, blocked, generated := generateTaskReply(ctx, ag, auth, task, stdout, stderr)
				if !generated {
					if opts.Once {
						return 1
					}
					continue
				}
				ok := deliver(msg, pendingReply{body: replyBody, blockedStatus: blocked})
				if opts.Once {
					if ok {
						return 0
					}
					return 1
				}
			}
		}
	}

	fmt.Fprintln(stderr, "\nxbox-mailbox остановлен.")
	return 0
}

func ackMessage(ag *agterm.Client, msg agterm.Message, stderr io.Writer, secrets ...string) {
	ag.SaveReceipt([]agterm.Message{msg}, secrets...)
	if msg.ID == "" {
		return
	}
	ackCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := ag.Ack(ackCtx, msg.ID); err != nil {
		fmt.Fprintf(stderr, "xbox-mailbox: ошибка ack %s: %v\n", msg.ID, err)
	}
}

func generateTaskReply(ctx context.Context, ag *agterm.Client, auth lan.AuthConfig, task string, stdout, stderr io.Writer) (reply string, blocked bool, ok bool) {
	ag.SetStatus(ctx, "active")
	fmt.Fprintf(stderr, "\n[xbox-mailbox] Задача от соседней панели:\n%s\n---\n", task)

	var codeBuf strings.Builder
	var lastByte byte
	stats, err := lan.AskStream(ctx, auth, task, func(delta string) error {
		if delta == "" {
			return nil
		}
		codeBuf.WriteString(delta)
		lastByte = delta[len(delta)-1]
		_, _ = io.WriteString(stdout, delta)
		return nil
	})
	if codeBuf.Len() > 0 && lastByte != '\n' {
		_, _ = io.WriteString(stdout, "\n")
	}

	if err != nil {
		if ctx.Err() != nil {
			return "", false, false
		}
		cleanErr := lan.RedactSecrets(err.Error(), auth.Token, auth.Key)
		fmt.Fprintf(stderr, "[xbox-mailbox] Ошибка Xbox: %s\n", cleanErr)
		isBlocked := strings.Contains(cleanErr, "401") ||
			strings.Contains(cleanErr, "сертификат") ||
			strings.Contains(cleanErr, "connection refused") ||
			strings.Contains(cleanErr, "no route")
		return agterm.FormatErrorReply(cleanErr, auth.Token, auth.Key), isBlocked, true
	}

	fmt.Fprintf(stderr, "[xbox-mailbox] Готово: %d ток. · %.1f с · %.1f ток/с\n",
		stats.Tokens, float64(stats.ElapsedMS)/1000.0, stats.TokPerSec)

	return agterm.FormatSuccessReply(codeBuf.String(), stats, auth.Token, auth.Key), false, true
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, nil))
}
