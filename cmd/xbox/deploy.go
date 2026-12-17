package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"rubybox/internal/deploy"
)

func printDeployUsage(w io.Writer) {
	fmt.Fprintln(w, `Использование:
  xbox deploy setup <IP> [флаги]    Однократная настройка Xbox Device Portal (сверка сертификата, путь к модели, проверка GitHub)
  xbox deploy --dry-run [флаги]     Показать план обновления без изменения Xbox, сопряжения и секретов
  xbox deploy [флаги]               Обновить RubyBox из успешной сборки main, запустить и проверить готовность
  xbox deploy --run <ID>            Установить конкретный проверенный запуск GitHub Actions
  xbox deploy --zip <PATH> --sha256 <HEX>  Установить из скачанного ZIP с проверкой SHA-256 (или --run <ID>)
  xbox deploy --watch [флаги]       Наблюдать за новыми сборками main на переднем плане до Ctrl+C

Флаги setup:
  --portal-port <PORT>   Порт Xbox Device Portal (по умолчанию 11443)
  --model <PATH>         Путь к локальному GGUF (запоминается абсолютно)
  --sources <PATH>       Путь к sources.json для проверки официального model.gguf
  --repo <OWNER/REPO>    Репозиторий GitHub (по умолчанию denis1011101/xbox-rubybox)
  --reverify-cert        Подтвердить новый сертификат Xbox Device Portal после его смены
  --store-password       Сохранить пароль WDP в системном keyring Linux (secret-tool)
  --no-store-password    Не предлагать сохранение пароля в keyring
  --deploy-config <PATH> Путь к deploy.json (или XBOX_RUBYBOX_DEPLOY_CONFIG)

Флаги deploy:
  --dry-run              Только проверить сборку, портал и версии без изменений
  --run <ID>             Номер запуска GitHub Actions
  --zip <PATH>           Локальный ZIP-артефакт (требует --sha256 или --run)
  --sha256 <HEX>         Ожидаемый SHA-256 архива (64 hex-символа)
  --model <PATH>         Явный путь к локальному GGUF
  --smoke                После готовности выполнить короткий тест генерации (без запуска ответа)
  --force                Не откладывать установку при обнаружении стороннего приложения на Xbox
  --wait-timeout <DUR>   Сколько ждать незавершённую сборку main (по умолчанию 30m)
  --watch                Наблюдать за main в foreground до Ctrl+C
  --interval <DUR>       Базовый интервал опроса для --watch (по умолчанию 60s)
  --deploy-config <PATH> Путь к deploy.json (или XBOX_RUBYBOX_DEPLOY_CONFIG)`)
}

func cmdDeploy(opts cliOptions, args []string, stdin *os.File, stdout, stderr io.Writer) int {
	if len(args) > 0 && (args[0] == "-h" || args[0] == "--help" || args[0] == "help") {
		printDeployUsage(stdout)
		return 0
	}
	if len(args) > 0 && args[0] == "setup" {
		return cmdDeploySetup(opts, args[1:], stdin, stdout, stderr)
	}

	var deployCfgPath string
	dopts := deploy.DeployOptions{
		RubyConfigPath: opts.ConfigPath,
		RubyPort:       opts.Port,
		InteractiveTTY: isTTY(stdin),
	}

	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-h" || a == "--help":
			printDeployUsage(stdout)
			return 0
		case a == "--dry-run":
			dopts.DryRun = true
		case a == "--smoke":
			dopts.Smoke = true
		case a == "--force":
			dopts.Force = true
		case a == "--watch":
			dopts.Watch = true
		case a == "--run":
			if i+1 >= len(args) {
				fmt.Fprintln(stderr, "xbox deploy: --run требует числовой ID запуска")
				return 2
			}
			i++
			id, err := strconv.ParseInt(args[i], 10, 64)
			if err != nil || id <= 0 {
				fmt.Fprintf(stderr, "xbox deploy: некорректный --run %q\n", args[i])
				return 2
			}
			dopts.RunID = id
		case strings.HasPrefix(a, "--run="):
			raw := strings.TrimPrefix(a, "--run=")
			id, err := strconv.ParseInt(raw, 10, 64)
			if err != nil || id <= 0 {
				fmt.Fprintf(stderr, "xbox deploy: некорректный --run %q\n", raw)
				return 2
			}
			dopts.RunID = id
		case a == "--zip":
			if i+1 >= len(args) {
				fmt.Fprintln(stderr, "xbox deploy: --zip требует путь к файлу")
				return 2
			}
			i++
			dopts.ZipPath = args[i]
		case strings.HasPrefix(a, "--zip="):
			dopts.ZipPath = strings.TrimPrefix(a, "--zip=")
		case a == "--sha256":
			if i+1 >= len(args) {
				fmt.Fprintln(stderr, "xbox deploy: --sha256 требует 64 hex-символа")
				return 2
			}
			i++
			dopts.ExpectedSHA256 = args[i]
		case strings.HasPrefix(a, "--sha256="):
			dopts.ExpectedSHA256 = strings.TrimPrefix(a, "--sha256=")
		case a == "--model":
			if i+1 >= len(args) {
				fmt.Fprintln(stderr, "xbox deploy: --model требует путь к файлу GGUF")
				return 2
			}
			i++
			dopts.ModelPath = args[i]
		case strings.HasPrefix(a, "--model="):
			dopts.ModelPath = strings.TrimPrefix(a, "--model=")
		case a == "--deploy-config":
			if i+1 >= len(args) {
				fmt.Fprintln(stderr, "xbox deploy: --deploy-config требует путь")
				return 2
			}
			i++
			deployCfgPath = args[i]
		case strings.HasPrefix(a, "--deploy-config="):
			deployCfgPath = strings.TrimPrefix(a, "--deploy-config=")
		case a == "--wait-timeout":
			if i+1 >= len(args) {
				fmt.Fprintln(stderr, "xbox deploy: --wait-timeout требует длительность (например 30m)")
				return 2
			}
			i++
			d, err := time.ParseDuration(args[i])
			if err != nil || d < 0 {
				fmt.Fprintf(stderr, "xbox deploy: некорректный --wait-timeout %q\n", args[i])
				return 2
			}
			dopts.WaitTimeout = d
		case strings.HasPrefix(a, "--wait-timeout="):
			raw := strings.TrimPrefix(a, "--wait-timeout=")
			d, err := time.ParseDuration(raw)
			if err != nil || d < 0 {
				fmt.Fprintf(stderr, "xbox deploy: некорректный --wait-timeout %q\n", raw)
				return 2
			}
			dopts.WaitTimeout = d
		case a == "--interval":
			if i+1 >= len(args) {
				fmt.Fprintln(stderr, "xbox deploy: --interval требует длительность (например 60s)")
				return 2
			}
			i++
			d, err := time.ParseDuration(args[i])
			if err != nil || d < 5*time.Second {
				fmt.Fprintf(stderr, "xbox deploy: --interval должен быть не менее 5s (%q)\n", args[i])
				return 2
			}
			dopts.WatchInterval = d
		case strings.HasPrefix(a, "--interval="):
			raw := strings.TrimPrefix(a, "--interval=")
			d, err := time.ParseDuration(raw)
			if err != nil || d < 5*time.Second {
				fmt.Fprintf(stderr, "xbox deploy: --interval должен быть не менее 5s (%q)\n", raw)
				return 2
			}
			dopts.WatchInterval = d
		default:
			fmt.Fprintf(stderr, "xbox deploy: неизвестный аргумент %s (см. xbox deploy --help)\n", a)
			return 2
		}
	}

	if dopts.Watch && (dopts.DryRun || dopts.ZipPath != "" || dopts.RunID > 0) {
		fmt.Fprintln(stderr, "xbox deploy: --watch нельзя сочетать с --dry-run, --run или --zip")
		return 2
	}

	dopts.DeployConfigPath = deployCfgPath
	cfg, err := deploy.LoadConfig(deployCfgPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			fmt.Fprintln(stderr, "xbox deploy: деплой не настроен. Сначала выполните: xbox deploy setup <IP-адрес Xbox>")
			return 1
		}
		fmt.Fprintf(stderr, "xbox deploy: ошибка чтения конфигурации: %v\n", err)
		return 1
	}
	if opts.Host != "" {
		cfg.Host = opts.Host
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	stdinReader := bufio.NewReader(stdin)
	deps := &deploy.Dependencies{
		Out: stderr,
		PromptLine: func(prompt string) (string, error) {
			fmt.Fprint(stderr, prompt)
			line, rerr := stdinReader.ReadString('\n')
			if rerr != nil && !errors.Is(rerr, io.EOF) {
				return "", rerr
			}
			return strings.TrimRight(line, "\r\n"), nil
		},
		PromptHidden: func(prompt string) (string, error) {
			return deploy.ReadHiddenLine(prompt, stderr)
		},
		OfferPair: func(pctx context.Context, host, rubyPort, rubyConfigPath string) error {
			pairOpts := cliOptions{Host: host, Port: rubyPort, ConfigPath: rubyConfigPath}
			if rc := cmdPair(pairOpts, []string{host}, stderr); rc != 0 {
				return fmt.Errorf("xbox pair завершился с кодом %d", rc)
			}
			return nil
		},
	}

	if dopts.Watch {
		if err := deploy.Watch(ctx, cfg, dopts, deps); err != nil {
			fmt.Fprintf(stderr, "xbox deploy --watch: %v\n", err)
			return 1
		}
		return 0
	}

	_, err = deploy.RunOnce(ctx, cfg, dopts, deps)
	if err != nil {
		if errors.Is(err, context.Canceled) {
			fmt.Fprintln(stderr, "\nxbox deploy: отменено.")
			return 130
		}
		fmt.Fprintf(stderr, "xbox deploy: %v\n", err)
		return 1
	}
	return 0
}

func cmdDeploySetup(opts cliOptions, args []string, stdin *os.File, stdout, stderr io.Writer) int {
	sopts := deploy.SetupOptions{
		Host:           opts.Host,
		RubyConfigPath: opts.ConfigPath,
	}

	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-h" || a == "--help":
			printDeployUsage(stdout)
			return 0
		case a == "--reverify-cert":
			sopts.ReverifyCert = true
		case a == "--store-password":
			sopts.StorePassword = true
		case a == "--no-store-password":
			sopts.NoStorePassword = true
		case a == "--portal-port":
			if i+1 >= len(args) {
				fmt.Fprintln(stderr, "xbox deploy setup: --portal-port требует порт")
				return 2
			}
			i++
			sopts.PortalPort = args[i]
		case strings.HasPrefix(a, "--portal-port="):
			sopts.PortalPort = strings.TrimPrefix(a, "--portal-port=")
		case a == "--model":
			if i+1 >= len(args) {
				fmt.Fprintln(stderr, "xbox deploy setup: --model требует путь")
				return 2
			}
			i++
			sopts.ModelPath = args[i]
		case strings.HasPrefix(a, "--model="):
			sopts.ModelPath = strings.TrimPrefix(a, "--model=")
		case a == "--sources":
			if i+1 >= len(args) {
				fmt.Fprintln(stderr, "xbox deploy setup: --sources требует путь")
				return 2
			}
			i++
			sopts.SourcesPath = args[i]
		case strings.HasPrefix(a, "--sources="):
			sopts.SourcesPath = strings.TrimPrefix(a, "--sources=")
		case a == "--repo":
			if i+1 >= len(args) {
				fmt.Fprintln(stderr, "xbox deploy setup: --repo требует OWNER/REPO")
				return 2
			}
			i++
			sopts.Repo = args[i]
		case strings.HasPrefix(a, "--repo="):
			sopts.Repo = strings.TrimPrefix(a, "--repo=")
		case a == "--deploy-config":
			if i+1 >= len(args) {
				fmt.Fprintln(stderr, "xbox deploy setup: --deploy-config требует путь")
				return 2
			}
			i++
			sopts.DeployConfigPath = args[i]
		case strings.HasPrefix(a, "--deploy-config="):
			sopts.DeployConfigPath = strings.TrimPrefix(a, "--deploy-config=")
		case strings.HasPrefix(a, "-"):
			fmt.Fprintf(stderr, "xbox deploy setup: неизвестный флаг %s\n", a)
			return 2
		default:
			if sopts.Host == "" {
				sopts.Host = a
			} else {
				fmt.Fprintf(stderr, "xbox deploy setup: лишний аргумент %s\n", a)
				return 2
			}
		}
	}

	if sopts.Host == "" {
		fmt.Fprintln(stderr, "использование: xbox deploy setup <IPv4-адрес Xbox> [--model PATH] [--store-password]")
		return 2
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	stdinReader := bufio.NewReader(stdin)
	deps := &deploy.Dependencies{
		Out: stderr,
		PromptLine: func(prompt string) (string, error) {
			fmt.Fprint(stderr, prompt)
			line, rerr := stdinReader.ReadString('\n')
			if rerr != nil && !errors.Is(rerr, io.EOF) {
				return "", rerr
			}
			return strings.TrimRight(line, "\r\n"), nil
		},
		PromptHidden: func(prompt string) (string, error) {
			return deploy.ReadHiddenLine(prompt, stderr)
		},
	}

	if _, err := deploy.RunSetup(ctx, sopts, deps); err != nil {
		if errors.Is(err, context.Canceled) {
			fmt.Fprintln(stderr, "\nxbox deploy setup: отменено.")
			return 130
		}
		fmt.Fprintf(stderr, "xbox deploy setup: %v\n", err)
		return 1
	}
	return 0
}
