package deploy

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"rubybox/internal/client"
)

// SetupOptions configures `xbox deploy setup <IP>`.
type SetupOptions struct {
	Host             string
	PortalPort       string
	Repo             string
	Workflow         string
	Branch           string
	ArtifactName     string
	ModelPath        string
	SourcesPath      string
	DeployConfigPath string
	RubyConfigPath   string
	ReverifyCert     bool
	StorePassword    bool
	NoStorePassword  bool
	ProbeCert        func(ctx context.Context, host, port string) (PortalCertInfo, error)
}

// RunSetup interactively verifies the Xbox Device Portal certificate fingerprint
// before sending credentials, validates WDP login, optionally stores the password
// in Linux Secret Service (never plaintext), checks GitHub Actions access, and
// writes non-secret deploy settings to deploy.json (0600).
func RunSetup(ctx context.Context, opts SetupOptions, deps *Dependencies) (*Config, error) {
	if deps == nil {
		deps = &Dependencies{}
	}
	deps.defaults()

	host := strings.TrimSpace(opts.Host)
	if !isPrivateOrLoopbackIPv4(host) {
		return nil, errors.New("укажите локальный приватный IPv4-адрес Xbox (например: xbox deploy setup 192.168.0.100)")
	}
	port := strings.TrimSpace(opts.PortalPort)
	if port == "" {
		port = DefaultPortalPort
	}

	existing, _ := LoadConfig(opts.DeployConfigPath)

	probe := opts.ProbeCert
	if probe == nil {
		probe = ProbePortalCert
	}
	deps.logf("[1/5 Портал]    Подключаюсь к Xbox Device Portal %s:%s для сверки сертификата…", host, port)
	certInfo, err := probe(ctx, host, port)
	if err != nil {
		return nil, err
	}

	if existing != nil && existing.Host == host && existing.PortalCertSHA256 != "" &&
		subtle.ConstantTimeCompare([]byte(existing.PortalCertSHA256), []byte(certInfo.SHA256)) != 1 &&
		!opts.ReverifyCert {
		return nil, fmt.Errorf("%w (ранее был %s…, теперь SHA-1 %s / SHA-256 %s…). Если сертификат Xbox действительно сменился, повторите с --reverify-cert",
			ErrPortalCertChanged, existing.PortalCertSHA256[:12], certInfo.SHA1Colon, certInfo.SHA256[:12])
	}

	deps.logf("  Отпечаток SHA-1 (сверьте с Dev Home → Remote Access): %s", certInfo.SHA1Colon)
	deps.logf("  Отпечаток SHA-256:                                   %s", certInfo.SHA256)
	if deps.PromptLine == nil || deps.PromptHidden == nil {
		return nil, errors.New("xbox deploy setup требует интерактивный терминал для сверки сертификата и скрытого ввода пароля")
	}

	confirm, err := deps.PromptLine("Отпечаток совпадает с экраном Xbox Dev Home? [y/N]: ")
	if err != nil {
		return nil, err
	}
	ans := strings.ToLower(strings.TrimSpace(confirm))
	if ans != "y" && ans != "yes" && ans != "д" && ans != "да" {
		return nil, errors.New("настройка отменена: отпечаток сертификата не подтверждён (пароль не отправлен)")
	}

	defaultUser := ""
	if existing != nil && existing.PortalUsername != "" {
		defaultUser = existing.PortalUsername
	}
	userPrompt := "Логин Xbox Device Portal: "
	if defaultUser != "" {
		userPrompt = fmt.Sprintf("Логин Xbox Device Portal [%s]: ", defaultUser)
	}
	user, err := deps.PromptLine(userPrompt)
	if err != nil {
		return nil, err
	}
	user = strings.TrimSpace(user)
	if user == "" {
		user = defaultUser
	}
	if user == "" || strings.Contains(user, ":") {
		return nil, errors.New("некорректный логин Xbox Device Portal")
	}

	pass, err := deps.PromptHidden("Пароль Xbox Device Portal (ввод скрыт): ")
	if err != nil {
		return nil, err
	}
	if pass == "" {
		return nil, errors.New("пароль Xbox Device Portal не может быть пустым")
	}

	wdp, err := deps.NewWDP(host, port, certInfo.SHA256, user, pass)
	if err != nil {
		return nil, err
	}
	installed, err := wdp.ListPackages(ctx)
	if err != nil {
		return nil, fmt.Errorf("проверка доступа к Xbox Device Portal не удалась: %w", err)
	}
	rubyPkgs := FindRubyBoxPackages(installed)
	if len(rubyPkgs) > 0 {
		names := make([]string, len(rubyPkgs))
		for i, p := range rubyPkgs {
			names[i] = p.PackageFullName
		}
		deps.logf("[2/5 Портал]    Доступ подтверждён. Установлено на Xbox: %s", strings.Join(names, ", "))
	} else {
		deps.logf("[2/5 Портал]    Доступ подтверждён. Пакет XboxRubyBox ещё не установлен.")
	}

	// Optional Linux Secret Service keyring storage (never plaintext fallback!).
	secretBackend := BackendNone
	wantStore := opts.StorePassword
	if !opts.StorePassword && !opts.NoStorePassword {
		if deps.Secrets.Available() {
			resp, perr := deps.PromptLine("Сохранить пароль портала в системном хранилище секретов Linux (secret-tool) для автодеплоя? [y/N]: ")
			if perr == nil {
				r := strings.ToLower(strings.TrimSpace(resp))
				wantStore = r == "y" || r == "yes" || r == "д" || r == "да"
			}
		} else {
			deps.logf("[3/5 Секреты]   Системное хранилище секретов (secret-tool / libsecret-tools) не установлено.")
			deps.logf("                Пароль в файл НЕ сохраняется. Для --watch установите `sudo apt install libsecret-tools` и повторите `xbox deploy setup %s --store-password`.", host)
		}
	}
	if wantStore {
		if serr := deps.Secrets.Store(ctx, host, port, user, pass); serr != nil {
			if errors.Is(serr, ErrKeyringUnavailable) {
				deps.logf("[3/5 Секреты]   %v", serr)
				deps.logf("                Установите `sudo apt install libsecret-tools` или используйте интерактивный ввод пароля.")
			} else {
				return nil, serr
			}
		} else {
			secretBackend = BackendSecretService
			deps.logf("[3/5 Секреты]   Пароль сохранён в системном хранилище секретов Linux (secret-tool).")
		}
	} else if deps.Secrets.Available() {
		deps.logf("[3/5 Секреты]   Пароль не сохраняется; будет запрашиваться при каждом запуске.")
	}

	// Resolve absolute model & sources paths so `xbox deploy` works from any directory.
	modelPath := strings.TrimSpace(opts.ModelPath)
	if modelPath == "" {
		if existing != nil && existing.ModelPath != "" {
			modelPath = existing.ModelPath
		} else if _, serr := os.Stat("model.gguf"); serr == nil {
			if abs, aerr := filepath.Abs("model.gguf"); aerr == nil {
				modelPath = abs
			}
		}
	} else if abs, aerr := filepath.Abs(modelPath); aerr == nil {
		modelPath = abs
	}

	sourcesPath := strings.TrimSpace(opts.SourcesPath)
	if sourcesPath == "" {
		if existing != nil && existing.SourcesPath != "" {
			sourcesPath = existing.SourcesPath
		} else if _, serr := os.Stat("sources.json"); serr == nil {
			if abs, aerr := filepath.Abs("sources.json"); aerr == nil {
				sourcesPath = abs
			}
		}
	} else if abs, aerr := filepath.Abs(sourcesPath); aerr == nil {
		sourcesPath = abs
	}

	if modelPath != "" {
		if sha, sz, herr := FileSHA256(modelPath); herr != nil {
			deps.logf("[4/5 Модель]    Предупреждение: локальный файл модели %s пока недоступен (%v)", modelPath, herr)
		} else {
			note := fmt.Sprintf("%s (%.1f МиБ, sha256:%s…)", modelPath, float64(sz)/(1024*1024), sha[:12])
			if strings.EqualFold(filepath.Base(modelPath), "model.gguf") && sourcesPath != "" {
				if want, serr := OfficialModelSHA256(sourcesPath); serr == nil {
					if subtle.ConstantTimeCompare([]byte(sha), []byte(want)) == 1 {
						note += " · совпала с sources.json"
					} else {
						note += " · ВНИМАНИЕ: не совпадает с sources.json!"
					}
				}
			}
			deps.logf("[4/5 Модель]    %s", note)
		}
	} else {
		deps.logf("[4/5 Модель]    Локальная модель не указана (можно задать через --model PATH или xbox model push).")
	}

	cfg := &Config{
		Host:             host,
		PortalPort:       port,
		PortalCertSHA256: certInfo.SHA256,
		PortalCertSHA1:   certInfo.SHA1Colon,
		PortalUsername:   user,
		SecretBackend:    secretBackend,
		Repo:             opts.Repo,
		Workflow:         opts.Workflow,
		Branch:           opts.Branch,
		ArtifactName:     opts.ArtifactName,
		ModelPath:        modelPath,
		SourcesPath:      sourcesPath,
	}
	if existing != nil && existing.Host == host {
		cfg.LastDeployed = existing.LastDeployed
		cfg.PendingInstall = existing.PendingInstall
		cfg.CacheDir = existing.CacheDir
	}
	cfg.ApplyDefaults()

	// Check GitHub Actions access (non-fatal so verified Xbox settings are still saved).
	if gerr := deps.GitHub.CheckAccess(ctx, cfg.Repo, cfg.Workflow); gerr != nil {
		deps.logf("[5/5 GitHub]    Нет доступа к Actions %s: %v", cfg.Repo, gerr)
		deps.logf("                Для авторизации выполните: gh auth login --hostname github.com --web")
	} else {
		deps.logf("[5/5 GitHub]    Доступ к GitHub Actions (%s · %s) подтверждён.", cfg.Repo, cfg.Workflow)
	}

	// Report RubyBox pairing status.
	if rcfg, rerr := client.Load(opts.RubyConfigPath); rerr == nil && rcfg.Token != "" {
		deps.logf("[Сопряжение]    ПК «%s» уже сопряжён с RubyBox (%s:%s).", rcfg.DeviceName, rcfg.Host, rcfg.Port)
	} else {
		deps.logf("[Сопряжение]    RubyBox ещё не сопряжён; после запуска приложения на Xbox выполните `xbox pair %s`.", host)
	}

	if err := SaveConfig(opts.DeployConfigPath, cfg); err != nil {
		return nil, fmt.Errorf("не удалось сохранить deploy.json: %w", err)
	}
	cfgPath := opts.DeployConfigPath
	if cfgPath == "" {
		cfgPath, _ = DefaultConfigPath()
	}
	deps.logf("Конфигурация деплоя (без пароля, 0600) сохранена: %s", cfgPath)
	return cfg, nil
}
