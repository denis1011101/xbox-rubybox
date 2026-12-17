//go:debug x509negativeserial=1

// Command xbox is the interactive and pipe-friendly CLI for Xbox RubyBox.
// Some Xbox Device Portal certificates have negative serial numbers.
// Allow parsing these certificates, still requiring the pinned SHA-256.
// It streams Ruby code simultaneously with the Xbox TV display, outputs pure
// Ruby source on stdout for redirection, and never executes model output.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"rubybox/internal/client"
	"rubybox/internal/lan"
)

type cliOptions struct {
	Host       string
	Port       string
	ConfigPath string
	JSON       bool
}

func isTTY(f *os.File) bool {
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	return (fi.Mode() & os.ModeCharDevice) != 0
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, `Использование:
  xbox                              Интерактивная сессия Ruby-помощника (в TTY)
  xbox 'задача'                     Отправить задачу и вывести чистый Ruby-код в stdout
  xbox -- 'задача'                  Явно передать текст задачи (даже если начинается со слова команды)
  xbox < task.txt > draft.rb        Прочитать задачу из stdin, сохранить чистый Ruby-код в файл
  xbox pair <IP> [--name ИМЯ]       Безопасное сопряжение с подтверждением кода на Xbox
  xbox tune [--threads N] [--context N]  Показать или изменить потоки CPU (1–6) и контекст (1024/2048/4096)
  xbox tune --reset                 Вернуть 2 потока и контекст 1024
  xbox status [--json]              Статус Xbox, модели, памяти и последней генерации
  xbox deploy setup <IP>            Настроить автодеплой из GitHub Actions на Xbox Device Portal
  xbox deploy [--dry-run|--watch]   Обновить RubyBox на Xbox, запустить и проверить готовность
  xbox model list [--json]          Список GGUF-моделей в LocalFolder на Xbox (алиас: models)
  xbox model push <file.gguf>       Загрузить GGUF-модель на Xbox по LAN (один раз)
  xbox model use <name.gguf>        Переключить активную модель на Xbox без пересборки
  xbox model rm <name.gguf>         Удалить модель из LocalFolder на Xbox
  xbox devices [--json]             Список доверенных ПК на Xbox
  xbox revoke [--all|--id ID|--local-only]  Отозвать доверие ПК (алиас: unpair)

Общие флаги:
  --host <IP>       Переопределить IPv4-адрес Xbox
  --port <PORT>     Порт Xbox (по умолчанию 8743)
  --config <PATH>   Путь к файлу конфигурации (или XBOX_RUBYBOX_CONFIG)
  --json            Машиночитаемый JSON (для status и devices)
  --version         Показать версию
  -h, --help        Показать справку

Безопасность:
  - TLS 1.3 с привязкой к отпечатку сертификата Xbox (SHA-256)
  - Ответ модели никогда не выполняется автоматически`)
}

func parseGlobalFlags(args []string) (cliOptions, []string, bool, bool, error) {
	var opts cliOptions
	var rest []string
	var showHelp, showVersion bool

	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			rest = append(rest, args[i:]...)
			break
		}
		switch {
		case a == "-h" || a == "--help":
			showHelp = true
		case a == "--version":
			showVersion = true
		case a == "--json":
			opts.JSON = true
		case a == "--host":
			if i+1 >= len(args) {
				return opts, nil, false, false, errors.New("--host требует IPv4-адрес")
			}
			i++
			opts.Host = args[i]
		case strings.HasPrefix(a, "--host="):
			opts.Host = strings.TrimPrefix(a, "--host=")
		case a == "--port":
			if i+1 >= len(args) {
				return opts, nil, false, false, errors.New("--port требует номер порта")
			}
			i++
			opts.Port = args[i]
		case strings.HasPrefix(a, "--port="):
			opts.Port = strings.TrimPrefix(a, "--port=")
		case a == "--config":
			if i+1 >= len(args) {
				return opts, nil, false, false, errors.New("--config требует путь к файлу")
			}
			i++
			opts.ConfigPath = args[i]
		case strings.HasPrefix(a, "--config="):
			opts.ConfigPath = strings.TrimPrefix(a, "--config=")
		default:
			rest = append(rest, args[i:]...)
			return opts, rest, showHelp, showVersion, nil
		}
	}
	return opts, rest, showHelp, showVersion, nil
}

func run(args []string, stdin *os.File, stdout, stderr io.Writer, stdoutIsTTY, stderrIsTTY bool) int {
	opts, rest, showHelp, showVersion, err := parseGlobalFlags(args)
	if err != nil {
		fmt.Fprintf(stderr, "xbox: %v\n", err)
		return 2
	}
	if showHelp {
		printUsage(stdout)
		return 0
	}
	if showVersion {
		fmt.Fprintf(stdout, "xbox-rubybox %s\n", lan.Version)
		return 0
	}

	if len(rest) > 0 && rest[0] != "--" {
		switch rest[0] {
		case "help":
			printUsage(stdout)
			return 0
		case "pair":
			return cmdPair(opts, rest[1:], stderr)
		case "tune":
			return cmdTune(opts, rest[1:], stdout, stderr)
		case "status":
			return cmdStatus(opts, rest[1:], stdout, stderr)
		case "deploy":
			return cmdDeploy(opts, rest[1:], stdin, stdout, stderr)
		case "model":
			return cmdModel(opts, rest[1:], stdout, stderr, stderrIsTTY)
		case "models":
			return cmdModelList(opts, rest[1:], stdout, stderr)
		case "devices":
			return cmdDevices(opts, rest[1:], stdout, stderr)
		case "revoke", "unpair":
			return cmdRevoke(opts, rest[1:], stderr)
		}
	}

	if len(rest) > 0 && rest[0] == "--" {
		rest = rest[1:]
	}

	if len(rest) > 0 {
		task := strings.Join(rest, " ")
		return cmdAskOnce(opts, task, stdout, stderr, stdoutIsTTY, stderrIsTTY)
	}

	if !isTTY(stdin) {
		data, err := io.ReadAll(io.LimitReader(stdin, lan.MaxBytes+1))
		if err != nil {
			fmt.Fprintf(stderr, "xbox: ошибка чтения stdin: %v\n", err)
			return 1
		}
		if len(data) > lan.MaxBytes {
			fmt.Fprintf(stderr, "xbox: %v\n", lan.ErrTooLong)
			return 1
		}
		task := strings.TrimSpace(string(data))
		if task == "" {
			fmt.Fprintln(stderr, "xbox: пустое задание из stdin")
			return 2
		}
		return cmdAskOnce(opts, task, stdout, stderr, stdoutIsTTY, stderrIsTTY)
	}

	return cmdInteractive(opts, stdin, stdout, stderr)
}

func cmdPair(opts cliOptions, args []string, stderr io.Writer) int {
	var host, name string
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--name":
			if i+1 >= len(args) {
				fmt.Fprintln(stderr, "xbox pair: --name требует значение")
				return 2
			}
			i++
			name = args[i]
		case strings.HasPrefix(a, "--name="):
			name = strings.TrimPrefix(a, "--name=")
		case strings.HasPrefix(a, "-"):
			fmt.Fprintf(stderr, "xbox pair: неизвестный флаг %s\n", a)
			return 2
		default:
			if host == "" {
				host = a
			} else {
				fmt.Fprintf(stderr, "xbox pair: лишний аргумент %s\n", a)
				return 2
			}
		}
	}
	if host == "" {
		host = opts.Host
	}
	if host == "" {
		fmt.Fprintln(stderr, "использование: xbox pair <IPv4-адрес Xbox> [--name ИМЯ]")
		return 2
	}
	port := opts.Port
	if port == "" {
		port = lan.Port
	}
	if name == "" {
		if h, err := os.Hostname(); err == nil && h != "" {
			name = h
		} else {
			name = "linux-pc"
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	addr := net.JoinHostPort(host, port)
	sess, err := lan.StartPair(ctx, addr, name)
	if err != nil {
		fmt.Fprintf(stderr, "xbox pair: %v\n", err)
		return 1
	}

	fmt.Fprintf(stderr, "Запрос сопряжения отправлен на Xbox (%s)\n", addr)
	fmt.Fprintf(stderr, "  Код подтверждения: %s\n", sess.SAS)
	fmt.Fprintf(stderr, "  Отпечаток TLS:     %s\n", lan.FormatFingerprint(sess.CertSHA256))
	fmt.Fprintf(stderr, "Сверьте код на телевизоре и нажмите «Разрешить» [A] на Xbox (ожидание до %d с)…\n", sess.ExpiresInSec)

	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()
	deadline := time.Now().Add(time.Duration(sess.ExpiresInSec+10) * time.Second)

	for {
		select {
		case <-ctx.Done():
			fmt.Fprintln(stderr, "\nСопряжение отменено.")
			return 130
		case <-ticker.C:
			if time.Now().After(deadline) {
				fmt.Fprintln(stderr, "Время ожидания подтверждения на Xbox истекло.")
				return 1
			}
			res, err := sess.Poll(ctx)
			if err != nil {
				if ctx.Err() != nil {
					fmt.Fprintln(stderr, "\nСопряжение отменено.")
					return 130
				}
				fmt.Fprintf(stderr, "xbox pair: %v\n", err)
				return 1
			}
			switch res.Status {
			case "pending":
				continue
			case "denied":
				fmt.Fprintln(stderr, "Сопряжение отклонено на Xbox.")
				return 1
			case "expired":
				fmt.Fprintln(stderr, "Время подтверждения на Xbox истекло.")
				return 1
			case "approved":
				cfg := &client.Config{
					Host:       host,
					Port:       port,
					CertSHA256: sess.CertSHA256,
					DeviceID:   res.DeviceID,
					DeviceName: lan.SanitizeClientName(name),
					Token:      res.Token,
					PairedAt:   time.Now().UTC(),
				}
				if err := client.Save(opts.ConfigPath, cfg); err != nil {
					fmt.Fprintf(stderr, "xbox pair: не удалось сохранить конфигурацию: %v\n", err)
					return 1
				}
				path := opts.ConfigPath
				if path == "" {
					path, _ = client.DefaultConfigPath()
				}
				fmt.Fprintf(stderr, "Сопряжение завершено! ПК «%s» (%s) добавлен в доверенные.\nКонфигурация (0600): %s\n",
					cfg.DeviceName, cfg.DeviceID, path)
				return 0
			}
		}
	}
}

func cmdStatus(opts cliOptions, args []string, stdout, stderr io.Writer) int {
	asJSON := opts.JSON
	for _, a := range args {
		if a == "--json" {
			asJSON = true
		} else {
			fmt.Fprintf(stderr, "xbox status: неизвестный аргумент %s\n", a)
			return 2
		}
	}
	auth, _, err := client.ResolveAuth(opts.ConfigPath, opts.Host, opts.Port, os.Getenv("RUBYBOX_KEY"))
	if err != nil {
		fmt.Fprintf(stderr, "xbox status: %v\n", err)
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	st, err := lan.FetchStatus(ctx, auth)
	if err != nil {
		fmt.Fprintf(stderr, "xbox status: %v\n", lan.RedactSecrets(err.Error(), auth.Token, auth.Key))
		return 1
	}
	if asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(st)
		return 0
	}
	busyStr := "свободна"
	if st.Busy {
		busyStr = "выполняет задачу"
	}
	fmt.Fprintf(stdout, "Xbox RubyBox %s (%s)\n", st.Version, st.Address)
	if st.ActiveModelFile != "" && st.ActiveModelFile != st.Model {
		fmt.Fprintf(stdout, "  Модель:         %s (%s)\n", st.Model, st.ActiveModelFile)
	} else {
		fmt.Fprintf(stdout, "  Модель:         %s\n", st.Model)
	}
	fmt.Fprintf(stdout, "  Состояние:      %s (%s)\n", st.StatusText, busyStr)
	fmt.Fprintf(stdout, "  Память:         %d / %d МиБ\n", st.MemoryMiB, st.MemoryLimitMiB)
	if st.Threads > 0 {
		fmt.Fprintf(stdout, "  Потоки CPU:     %d · контекст: %d токенов · лимит GGUF: %d МиБ\n", st.Threads, st.Context, st.MaxModelMiB)
	}
	fmt.Fprintf(stdout, "  Доверенные ПК:  %d\n", st.TrustedDevices)
	if st.ConnectedClient != "" {
		fmt.Fprintf(stdout, "  Последний ПК:   %s\n", st.ConnectedClient)
	}
	if st.LastTask != "" {
		fmt.Fprintf(stdout, "  Последняя задача: %s\n", st.LastTask)
		fmt.Fprintf(stdout, "  Телеметрия:     %d ток. · %.1f с · %.1f ток/с\n",
			st.LastTokens, float64(st.LastElapsedMS)/1000.0, st.LastTokPerSec)
	}
	if st.LastError != "" {
		fmt.Fprintf(stdout, "  Ошибка:         %s\n", st.LastError)
	}
	return 0
}

func cmdDevices(opts cliOptions, args []string, stdout, stderr io.Writer) int {
	asJSON := opts.JSON
	for _, a := range args {
		if a == "--json" {
			asJSON = true
		} else {
			fmt.Fprintf(stderr, "xbox devices: неизвестный аргумент %s\n", a)
			return 2
		}
	}
	auth, saved, err := client.ResolveAuth(opts.ConfigPath, opts.Host, opts.Port, os.Getenv("RUBYBOX_KEY"))
	if err != nil {
		fmt.Fprintf(stderr, "xbox devices: %v\n", err)
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	devs, err := lan.ListDevices(ctx, auth)
	if err != nil {
		fmt.Fprintf(stderr, "xbox devices: %v\n", lan.RedactSecrets(err.Error(), auth.Token, auth.Key))
		return 1
	}
	if asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(devs)
		return 0
	}
	if len(devs) == 0 {
		fmt.Fprintln(stdout, "Нет доверенных ПК.")
		return 0
	}
	for _, d := range devs {
		mark := ""
		if saved != nil && saved.DeviceID == d.ID {
			mark = " (этот ПК)"
		}
		fmt.Fprintf(stdout, "%s  %-20s  %s  сопряжён %s%s\n",
			d.ID, d.Name, d.IP, d.PairedAt.Local().Format("2006-01-02 15:04"), mark)
	}
	return 0
}

func cmdRevoke(opts cliOptions, args []string, stderr io.Writer) int {
	var all, localOnly bool
	var targetID string
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--all":
			all = true
		case a == "--local-only":
			localOnly = true
		case a == "--id":
			if i+1 >= len(args) {
				fmt.Fprintln(stderr, "xbox revoke: --id требует идентификатор устройства")
				return 2
			}
			i++
			targetID = args[i]
		case strings.HasPrefix(a, "--id="):
			targetID = strings.TrimPrefix(a, "--id=")
		case !strings.HasPrefix(a, "-") && targetID == "":
			targetID = a
		default:
			fmt.Fprintf(stderr, "xbox revoke: неизвестный аргумент %s\n", a)
			return 2
		}
	}

	if localOnly {
		if err := client.Remove(opts.ConfigPath); err != nil {
			fmt.Fprintf(stderr, "xbox revoke: %v\n", err)
			return 1
		}
		fmt.Fprintln(stderr, "Локальная конфигурация доверенного ПК удалена.")
		return 0
	}

	auth, saved, err := client.ResolveAuth(opts.ConfigPath, opts.Host, opts.Port, os.Getenv("RUBYBOX_KEY"))
	if err != nil {
		fmt.Fprintf(stderr, "xbox revoke: %v\n", err)
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	n, err := lan.RevokeDevice(ctx, auth, targetID, all)
	if err != nil {
		fmt.Fprintf(stderr, "xbox revoke: %v\n", lan.RedactSecrets(err.Error(), auth.Token, auth.Key))
		return 1
	}
	removeLocal := all || targetID == "" || (saved != nil && saved.DeviceID == targetID)
	if removeLocal {
		_ = client.Remove(opts.ConfigPath)
	}
	if all {
		fmt.Fprintf(stderr, "Отозвано доверенных ПК на Xbox: %d. Локальная конфигурация удалена.\n", n)
	} else {
		fmt.Fprintf(stderr, "Доверие отозвано (%d).\n", n)
	}
	return 0
}

func cmdModel(opts cliOptions, args []string, stdout, stderr io.Writer, stderrIsTTY bool) int {
	if len(args) == 0 {
		return cmdModelList(opts, nil, stdout, stderr)
	}
	switch args[0] {
	case "list", "ls":
		return cmdModelList(opts, args[1:], stdout, stderr)
	case "push", "upload":
		return cmdModelPush(opts, args[1:], stdout, stderr, stderrIsTTY)
	case "use", "select":
		return cmdModelUse(opts, args[1:], stdout, stderr)
	case "rm", "remove", "delete":
		return cmdModelRemove(opts, args[1:], stderr)
	case "help", "-h", "--help":
		fmt.Fprintln(stdout, `Использование:
  xbox model list [--json]
  xbox model push <путь/к/model.gguf> [--name ИМЯ.gguf] [--no-activate]
  xbox model use <ИМЯ.gguf>
  xbox model rm <ИМЯ.gguf>`)
		return 0
	default:
		fmt.Fprintf(stderr, "xbox model: неизвестная подкоманда %s (list, push, use, rm)\n", args[0])
		return 2
	}
}

func cmdModelList(opts cliOptions, args []string, stdout, stderr io.Writer) int {
	asJSON := opts.JSON
	for _, a := range args {
		if a == "--json" {
			asJSON = true
		} else {
			fmt.Fprintf(stderr, "xbox model list: неизвестный аргумент %s\n", a)
			return 2
		}
	}
	auth, _, err := client.ResolveAuth(opts.ConfigPath, opts.Host, opts.Port, os.Getenv("RUBYBOX_KEY"))
	if err != nil {
		fmt.Fprintf(stderr, "xbox model list: %v\n", err)
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	res, err := lan.ListModels(ctx, auth)
	if err != nil {
		fmt.Fprintf(stderr, "xbox model list: %v\n", lan.RedactSecrets(err.Error(), auth.Token, auth.Key))
		return 1
	}
	if asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(res)
		return 0
	}
	if !res.Available {
		fmt.Fprintln(stdout, "Хранилище моделей LocalFolder не настроено на этом сервере.")
		return 0
	}
	if len(res.Models) == 0 {
		fmt.Fprintln(stdout, "На Xbox пока нет загруженных моделей. Отправьте GGUF: xbox model push model.gguf")
		return 0
	}
	for _, m := range res.Models {
		mark := "  "
		if m.Active {
			mark = "* "
		}
		sha := ""
		if len(m.SHA256) >= 12 {
			sha = "  sha256:" + m.SHA256[:12]
		}
		fmt.Fprintf(stdout, "%s%-40s  %6.1f МиБ%s\n", mark, m.Name, float64(m.SizeBytes)/(1024*1024), sha)
	}
	return 0
}

func cmdModelPush(opts cliOptions, args []string, stdout, stderr io.Writer, stderrIsTTY bool) int {
	var localPath, remoteName string
	activate := true
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--no-activate":
			activate = false
		case a == "--name":
			if i+1 >= len(args) {
				fmt.Fprintln(stderr, "xbox model push: --name требует имя файла .gguf")
				return 2
			}
			i++
			remoteName = args[i]
		case strings.HasPrefix(a, "--name="):
			remoteName = strings.TrimPrefix(a, "--name=")
		case strings.HasPrefix(a, "-"):
			fmt.Fprintf(stderr, "xbox model push: неизвестный флаг %s\n", a)
			return 2
		default:
			if localPath == "" {
				localPath = a
			} else {
				fmt.Fprintf(stderr, "xbox model push: лишний аргумент %s\n", a)
				return 2
			}
		}
	}
	if localPath == "" {
		fmt.Fprintln(stderr, "использование: xbox model push <путь/к/model.gguf> [--name ИМЯ.gguf] [--no-activate]")
		return 2
	}
	auth, _, err := client.ResolveAuth(opts.ConfigPath, opts.Host, opts.Port, os.Getenv("RUBYBOX_KEY"))
	if err != nil {
		fmt.Fprintf(stderr, "xbox model push: %v\n", err)
		return 1
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	fmt.Fprintf(stderr, "Проверка GGUF и расчёт SHA-256 для %s…\n", localPath)
	started := time.Now()
	var lastPrint time.Time
	var printedProgress bool

	info, err := lan.UploadModel(ctx, auth, localPath, remoteName, activate, func(sent, total int64) {
		now := time.Now()
		if sent < total && now.Sub(lastPrint) < 300*time.Millisecond {
			return
		}
		lastPrint = now
		printedProgress = true
		pct := int64(0)
		if total > 0 {
			pct = (sent * 100) / total
		}
		elapsed := now.Sub(started).Seconds()
		speed := 0.0
		if elapsed > 0.05 {
			speed = (float64(sent) / (1024 * 1024)) / elapsed
		}
		if stderrIsTTY {
			fmt.Fprintf(stderr, "\rПередача на Xbox: %3d%%  (%.1f / %.1f МиБ · %.1f МиБ/с)   ",
				pct, float64(sent)/(1024*1024), float64(total)/(1024*1024), speed)
		}
	})
	if printedProgress && stderrIsTTY {
		fmt.Fprintln(stderr)
	}
	if err != nil {
		if errors.Is(err, context.Canceled) {
			fmt.Fprintln(stderr, "xbox model push: загрузка отменена.")
			return 130
		}
		fmt.Fprintf(stderr, "xbox model push: %v\n", lan.RedactSecrets(err.Error(), auth.Token, auth.Key))
		return 1
	}
	stateMsg := "сохранена в LocalFolder"
	if info.Active {
		stateMsg = "загружена и активирована"
	}
	shaShort := info.SHA256
	if len(shaShort) > 12 {
		shaShort = shaShort[:12]
	}
	fmt.Fprintf(stdout, "Модель %s %s (%.1f МиБ, sha256:%s)\n", info.Name, stateMsg, float64(info.SizeBytes)/(1024*1024), shaShort)
	return 0
}

func cmdModelUse(opts cliOptions, args []string, stdout, stderr io.Writer) int {
	if len(args) != 1 {
		fmt.Fprintln(stderr, "использование: xbox model use <ИМЯ.gguf>")
		return 2
	}
	auth, _, err := client.ResolveAuth(opts.ConfigPath, opts.Host, opts.Port, os.Getenv("RUBYBOX_KEY"))
	if err != nil {
		fmt.Fprintf(stderr, "xbox model use: %v\n", err)
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	info, err := lan.SelectModel(ctx, auth, args[0])
	if err != nil {
		fmt.Fprintf(stderr, "xbox model use: %v\n", lan.RedactSecrets(err.Error(), auth.Token, auth.Key))
		return 1
	}
	fmt.Fprintf(stdout, "Активная модель на Xbox: %s (%.1f МиБ)\n", info.Name, float64(info.SizeBytes)/(1024*1024))
	return 0
}

func cmdModelRemove(opts cliOptions, args []string, stderr io.Writer) int {
	if len(args) != 1 {
		fmt.Fprintln(stderr, "использование: xbox model rm <ИМЯ.gguf>")
		return 2
	}
	auth, _, err := client.ResolveAuth(opts.ConfigPath, opts.Host, opts.Port, os.Getenv("RUBYBOX_KEY"))
	if err != nil {
		fmt.Fprintf(stderr, "xbox model rm: %v\n", err)
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := lan.DeleteModel(ctx, auth, args[0]); err != nil {
		fmt.Fprintf(stderr, "xbox model rm: %v\n", lan.RedactSecrets(err.Error(), auth.Token, auth.Key))
		return 1
	}
	fmt.Fprintf(stderr, "Модель %s удалена из LocalFolder на Xbox.\n", args[0])
	return 0
}

func cmdAskOnce(opts cliOptions, task string, stdout, stderr io.Writer, stdoutIsTTY, stderrIsTTY bool) int {
	task = strings.TrimSpace(task)
	if task == "" {
		fmt.Fprintln(stderr, "xbox: пустое задание")
		return 2
	}
	auth, _, err := client.ResolveAuth(opts.ConfigPath, opts.Host, opts.Port, os.Getenv("RUBYBOX_KEY"))
	if err != nil {
		fmt.Fprintf(stderr, "xbox: %v\n", err)
		return 1
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var wroteAny bool
	var lastByte byte
	stats, err := lan.AskStream(ctx, auth, task, func(delta string) error {
		if delta == "" {
			return nil
		}
		wroteAny = true
		lastByte = delta[len(delta)-1]
		_, werr := io.WriteString(stdout, delta)
		return werr
	})
	if err != nil {
		if wroteAny && stdoutIsTTY && lastByte != '\n' {
			_, _ = io.WriteString(stdout, "\n")
		}
		if errors.Is(err, context.Canceled) {
			fmt.Fprintln(stderr, "xbox: генерация отменена.")
			return 130
		}
		fmt.Fprintf(stderr, "xbox: %v\n", lan.RedactSecrets(err.Error(), auth.Token, auth.Key))
		return 1
	}
	if wroteAny && lastByte != '\n' {
		_, _ = io.WriteString(stdout, "\n")
	}
	if stderrIsTTY {
		fmt.Fprintf(stderr, "\n[RubyBox: %d ток. · %.1f с · %.1f ток/с]\n",
			stats.Tokens, float64(stats.ElapsedMS)/1000.0, stats.TokPerSec)
	}
	return 0
}

func cmdInteractive(opts cliOptions, stdin *os.File, stdout, stderr io.Writer) int {
	auth, _, err := client.ResolveAuth(opts.ConfigPath, opts.Host, opts.Port, os.Getenv("RUBYBOX_KEY"))
	if err != nil {
		fmt.Fprintf(stderr, "xbox: %v\n", err)
		return 1
	}

	ctxCheck, cancelCheck := context.WithTimeout(context.Background(), 5*time.Second)
	st, err := lan.FetchStatus(ctxCheck, auth)
	cancelCheck()
	if err != nil {
		fmt.Fprintf(stderr, "xbox: не удалось подключиться к %s: %v\n", auth.Address, lan.RedactSecrets(err.Error(), auth.Token, auth.Key))
		return 1
	}

	fmt.Fprintf(stderr, "RubyBox %s · %s · %s · Память %d/%d МиБ\n",
		st.Version, st.Address, st.Model, st.MemoryMiB, st.MemoryLimitMiB)
	fmt.Fprintln(stderr, "Команды: /status, /tune, /save <файл>, /last, /devices, /revoke, /help, /quit (Ctrl+D)")
	fmt.Fprintln(stderr, "Ответы модели не выполняются автоматически. Используйте \\ в конце строки для многострочного ввода.")

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sigCh)

	scanner := bufio.NewScanner(stdin)
	scanner.Buffer(make([]byte, 0, 8192), lan.MaxBytes*2)

	var lastCode string
	var multiLine strings.Builder

	for {
		if multiLine.Len() == 0 {
			fmt.Fprint(stderr, "\nruby> ")
		} else {
			fmt.Fprint(stderr, "  ...> ")
		}
		if !scanner.Scan() {
			fmt.Fprintln(stderr, "\nВыход.")
			return 0
		}
		line := scanner.Text()
		if strings.HasSuffix(line, "\\") {
			multiLine.WriteString(strings.TrimSuffix(line, "\\"))
			multiLine.WriteByte('\n')
			continue
		}
		if multiLine.Len() > 0 {
			multiLine.WriteString(line)
			line = multiLine.String()
			multiLine.Reset()
		}

		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "/") {
			if handleReplCommand(trimmed, opts, auth, lastCode, stdout, stderr) {
				return 0
			}
			continue
		}

		reqCtx, cancelReq := context.WithCancel(context.Background())
		doneSig := make(chan struct{})
		go func() {
			select {
			case <-sigCh:
				cancelReq()
			case <-doneSig:
			}
		}()

		var codeBuf strings.Builder
		var lastByte byte
		stats, err := lan.AskStream(reqCtx, auth, trimmed, func(delta string) error {
			if delta == "" {
				return nil
			}
			codeBuf.WriteString(delta)
			lastByte = delta[len(delta)-1]
			_, werr := io.WriteString(stdout, delta)
			return werr
		})
		close(doneSig)
		cancelReq()
		// Drain any buffered signal so it does not affect the next prompt.
		select {
		case <-sigCh:
		default:
		}

		if codeBuf.Len() > 0 && lastByte != '\n' {
			_, _ = io.WriteString(stdout, "\n")
		}
		if err != nil {
			if errors.Is(err, context.Canceled) {
				fmt.Fprintln(stderr, "[Генерация отменена]")
			} else {
				fmt.Fprintf(stderr, "[Ошибка: %v]\n", lan.RedactSecrets(err.Error(), auth.Token, auth.Key))
			}
			continue
		}
		lastCode = codeBuf.String()
		fmt.Fprintf(stderr, "[%d ток. · %.1f с · %.1f ток/с]\n",
			stats.Tokens, float64(stats.ElapsedMS)/1000.0, stats.TokPerSec)
	}
}

func handleReplCommand(line string, opts cliOptions, auth lan.AuthConfig, lastCode string, stdout, stderr io.Writer) (quit bool) {
	fields := strings.Fields(line)
	if len(fields) == 0 {
		return false
	}
	switch fields[0] {
	case "/quit", "/exit", "/q":
		return true
	case "/help", "/h":
		fmt.Fprintln(stderr, "Команды сессии:")
		fmt.Fprintln(stderr, "  /tune [--threads N] [--context N] — настройки движка")
		fmt.Fprintln(stderr, "  /status         — состояние Xbox, памяти и модели")
		fmt.Fprintln(stderr, "  /last           — вывести последний сгенерированный Ruby-код")
		fmt.Fprintln(stderr, "  /save <файл>    — сохранить последний код в новый файл (или /save! для перезаписи)")
		fmt.Fprintln(stderr, "  /devices        — список доверенных ПК")
		fmt.Fprintln(stderr, "  /revoke         — отозвать доверие этого ПК и выйти")
		fmt.Fprintln(stderr, "  /quit           — выход")
		return false
	case "/tune":
		_ = cmdTune(opts, fields[1:], stderr, stderr)
		return false
	case "/status":
		_ = cmdStatus(opts, nil, stderr, stderr)
		return false
	case "/models":
		_ = cmdModelList(opts, nil, stderr, stderr)
		return false
	case "/devices":
		_ = cmdDevices(opts, nil, stderr, stderr)
		return false
	case "/revoke":
		if code := cmdRevoke(opts, nil, stderr); code == 0 {
			return true
		}
		return false
	case "/last":
		if lastCode == "" {
			fmt.Fprintln(stderr, "Пока нет сгенерированного кода.")
			return false
		}
		fmt.Fprintln(stdout, lastCode)
		return false
	case "/save", "/save!":
		if lastCode == "" {
			fmt.Fprintln(stderr, "Нет кода для сохранения.")
			return false
		}
		if len(fields) < 2 {
			fmt.Fprintln(stderr, "использование: /save <путь-к-файлу.rb>")
			return false
		}
		target := strings.TrimSpace(strings.TrimPrefix(line, fields[0]))
		overwrite := fields[0] == "/save!"
		if !overwrite {
			if _, err := os.Stat(target); err == nil {
				fmt.Fprintf(stderr, "Файл %s уже существует. Используйте /save! %s для перезаписи.\n", target, target)
				return false
			}
		}
		content := lastCode
		if !strings.HasSuffix(content, "\n") {
			content += "\n"
		}
		if err := os.WriteFile(target, []byte(content), 0o644); err != nil {
			fmt.Fprintf(stderr, "Ошибка сохранения: %v\n", err)
			return false
		}
		fmt.Fprintf(stderr, "Сохранено в %s (%d байт). Файл не запускался.\n", target, len(content))
		return false
	default:
		fmt.Fprintf(stderr, "Неизвестная команда %s. Введите /help.\n", fields[0])
		return false
	}
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr, isTTY(os.Stdout), isTTY(os.Stderr)))
}
