package deploy

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"strings"
	"time"

	"rubybox/internal/client"
	"rubybox/internal/lan"
)

var (
	ErrConsoleBusy       = errors.New("консоль занята (идёт генерация или передача модели)")
	ErrForeignAppRunning = errors.New("на Xbox запущено стороннее приложение; обновление отложено")
	ErrDowngrade         = errors.New("отказ от понижения версии RubyBox на Xbox")
	ErrVersionConflict   = errors.New("на Xbox уже установлена эта же версия пакета из другой сборки; повысьте версию для нового релиза")
)

// ManualActionError signals a blocker that requires human action (pairing,
// opening RubyBox in Dev Home, re-verifying changed cert, resolving conflict).
// Watch mode prints this once and pauses automatic retries for the same state.
type ManualActionError struct {
	Key     string
	Message string
}

func (e *ManualActionError) Error() string { return e.Message }

// DeployOptions controls one-shot and watch deployments.
type DeployOptions struct {
	DeployConfigPath string
	RubyConfigPath   string
	RubyPort         string
	DryRun           bool
	RunID            int64
	ZipPath          string
	ExpectedSHA256   string
	ModelPath        string
	Smoke            bool
	Force            bool
	Watch            bool
	WatchInterval    time.Duration
	WaitTimeout      time.Duration
	ReadyWaitTimeout time.Duration
	LockDir          string
	InteractiveTTY   bool
}

// StageReport summarizes the outcome of each deployment phase.
type StageReport struct {
	Source  string
	Install string
	Launch  string
	Pairing string
	Model   string
	Ready   string
	Version string
}

// Dependencies holds injectable collaborators for production and tests.
type Dependencies struct {
	GitHub        *GitHubClient
	Secrets       SecretStore
	Out           io.Writer
	PromptLine    func(prompt string) (string, error)
	PromptHidden  func(prompt string) (string, error)
	OfferPair     func(ctx context.Context, host, rubyPort, rubyConfigPath string) error
	NewWDP        func(host, port, certSHA256, user, pass string) (*WDPClient, error)
	Now           func() time.Time
	ReadyPollStep time.Duration
}

func (d *Dependencies) defaults() {
	if d.GitHub == nil {
		d.GitHub = NewGitHubClient()
	}
	if d.Secrets == nil {
		d.Secrets = DefaultSecretStore()
	}
	if d.Out == nil {
		d.Out = io.Discard
	}
	if d.NewWDP == nil {
		d.NewWDP = NewWDPClient
	}
	if d.Now == nil {
		d.Now = time.Now
	}
	if d.ReadyPollStep <= 0 {
		d.ReadyPollStep = 2 * time.Second
	}
}

func (d *Dependencies) logf(format string, args ...any) {
	_, _ = fmt.Fprintf(d.Out, format+"\n", args...)
}

type resolvedSource struct {
	ZipPath     string
	SHA256      string
	FromCache   bool
	RunID       int64
	ArtifactID  int64
	HeadSHA     string
	SourceLabel string
}

func resolveArtifactSource(ctx context.Context, cfg *Config, opts DeployOptions, deps *Dependencies) (resolvedSource, error) {
	waitTimeout := opts.WaitTimeout
	if waitTimeout == 0 && !opts.Watch {
		waitTimeout = 30 * time.Minute
	}

	if opts.ZipPath != "" {
		wantSHA := strings.ToLower(strings.TrimSpace(opts.ExpectedSHA256))
		var runID, artID int64
		var headSHA string
		if opts.RunID > 0 {
			run, err := deps.GitHub.ResolveRun(ctx, cfg.Repo, cfg.Workflow, cfg.Branch, opts.RunID, waitTimeout, func(r WorkflowRun) {
				deps.logf("[Источник] Ожидание завершения сборки #%d (%s)…", r.ID, r.Status)
			})
			if err != nil {
				return resolvedSource{}, err
			}
			art, err := deps.GitHub.ResolveArtifact(ctx, cfg.Repo, run.ID, cfg.ArtifactName)
			if err != nil {
				return resolvedSource{}, err
			}
			metaSHA := art.SHA256Hex()
			if wantSHA != "" && metaSHA != "" && wantSHA != metaSHA {
				return resolvedSource{}, fmt.Errorf("%w: --sha256 не совпадает с метаданными run #%d", ErrDigestMismatch, run.ID)
			}
			if wantSHA == "" {
				wantSHA = metaSHA
			}
			runID = run.ID
			artID = art.ID
			headSHA = run.HeadSHA
		}
		if len(wantSHA) != 64 {
			return resolvedSource{}, errors.New("для --zip укажите --sha256 <64-hex> или --run <ID> для сверки контрольной суммы")
		}
		return resolvedSource{
			ZipPath:     opts.ZipPath,
			SHA256:      wantSHA,
			RunID:       runID,
			ArtifactID:  artID,
			HeadSHA:     headSHA,
			SourceLabel: fmt.Sprintf("локальный ZIP %s", filepath.Base(opts.ZipPath)),
		}, nil
	}

	run, err := deps.GitHub.ResolveRun(ctx, cfg.Repo, cfg.Workflow, cfg.Branch, opts.RunID, waitTimeout, func(r WorkflowRun) {
		deps.logf("[Источник] Сборка #%d (%s, %s) ещё идёт — жду…", r.ID, shortSHA(r.HeadSHA), r.Status)
	})
	if err != nil {
		return resolvedSource{}, err
	}
	art, err := deps.GitHub.ResolveArtifact(ctx, cfg.Repo, run.ID, cfg.ArtifactName)
	if err != nil {
		return resolvedSource{}, err
	}
	wantSHA := strings.ToLower(strings.TrimSpace(opts.ExpectedSHA256))
	if wantSHA == "" {
		wantSHA = art.SHA256Hex()
	} else if meta := art.SHA256Hex(); meta != "" && meta != wantSHA {
		return resolvedSource{}, fmt.Errorf("%w: --sha256 не совпадает с digest артефакта #%d", ErrDigestMismatch, art.ID)
	}

	zipPath, gotSHA, fromCache, err := deps.GitHub.DownloadVerifiedArtifact(ctx, cfg.CacheDir, art, wantSHA, nil)
	if err != nil {
		return resolvedSource{}, err
	}
	cacheNote := "скачан"
	if fromCache {
		cacheNote = "из кэша"
	}
	return resolvedSource{
		ZipPath:     zipPath,
		SHA256:      gotSHA,
		FromCache:   fromCache,
		RunID:       run.ID,
		ArtifactID:  art.ID,
		HeadSHA:     run.HeadSHA,
		SourceLabel: fmt.Sprintf("GitHub run #%d (%s), artifact #%d (%s)", run.ID, shortSHA(run.HeadSHA), art.ID, cacheNote),
	}, nil
}

func resolvePortalCredentials(ctx context.Context, cfg *Config, opts DeployOptions, deps *Dependencies) (user, pass string, err error) {
	user = strings.TrimSpace(cfg.PortalUsername)
	if cfg.SecretBackend == BackendSecretService && user != "" {
		pw, lerr := deps.Secrets.Lookup(ctx, cfg.Host, cfg.PortalPort, user)
		if lerr == nil && pw != "" {
			return user, pw, nil
		}
		if opts.Watch {
			return "", "", &ManualActionError{
				Key:     "keyring-missing",
				Message: fmt.Sprintf("для --watch требуется сохранённый пароль портала Xbox в keyring (%v). Повторите xbox deploy setup %s --store-password", lerr, cfg.Host),
			}
		}
		if !opts.InteractiveTTY || deps.PromptHidden == nil {
			return "", "", fmt.Errorf("не удалось получить пароль Xbox Device Portal из keyring: %w", lerr)
		}
		deps.logf("[Портал] Не удалось получить пароль из keyring (%v); запрашиваю ввод в терминале.", lerr)
	}

	if opts.Watch {
		return "", "", &ManualActionError{
			Key:     "watch-needs-keyring",
			Message: fmt.Sprintf("режим --watch требует системное хранилище секретов (libsecret-tools / secret-tool). Выполните xbox deploy setup %s --store-password", cfg.Host),
		}
	}
	if !opts.InteractiveTTY || deps.PromptHidden == nil {
		return "", "", errors.New("нет пароля Xbox Device Portal (настройте keyring через xbox deploy setup --store-password или запустите в интерактивном терминале)")
	}
	if user == "" && deps.PromptLine != nil {
		user, err = deps.PromptLine("Логин Xbox Device Portal: ")
		if err != nil {
			return "", "", err
		}
		user = strings.TrimSpace(user)
	}
	if user == "" || strings.Contains(user, ":") {
		return "", "", errors.New("логин Xbox Device Portal пуст или содержит ':'")
	}
	pass, err = deps.PromptHidden("Пароль Xbox Device Portal (ввод скрыт): ")
	if err != nil {
		return "", "", err
	}
	if pass == "" {
		return "", "", errors.New("пароль Xbox Device Portal не может быть пустым")
	}
	return user, pass, nil
}

// RunOnce executes a single end-to-end deploy (or --dry-run preview).
func RunOnce(ctx context.Context, cfg *Config, opts DeployOptions, deps *Dependencies) (StageReport, error) {
	if deps == nil {
		deps = &Dependencies{}
	}
	deps.defaults()
	var rep StageReport

	if cfg == nil || cfg.Host == "" || cfg.PortalCertSHA256 == "" {
		return rep, errors.New("деплой не настроен; сначала выполните: xbox deploy setup <IP-адрес Xbox>")
	}
	cfg.ApplyDefaults()
	rubyPort := opts.RubyPort
	if rubyPort == "" {
		rubyPort = lan.Port
	}

	if !opts.DryRun {
		lock, err := AcquireHostLock(opts.LockDir, cfg.Host)
		if err != nil {
			return rep, err
		}
		defer lock.Close()
	}

	// 1. Source resolution & strict ZIP/MSIX inspection.
	src, err := resolveArtifactSource(ctx, cfg, opts, deps)
	if err != nil {
		return rep, err
	}
	pkg, err := InspectAndExtractArtifact(src.ZipPath, src.SHA256)
	if err != nil {
		return rep, err
	}
	defer pkg.Cleanup()

	rep.Source = fmt.Sprintf("%s · %s %s (SHA-256 %s…)", src.SourceLabel, pkg.PackageName, pkg.Version, pkg.ZipSHA256[:12])
	rep.Version = pkg.Version.String()
	deps.logf("[1/6 Источник] %s", rep.Source)

	// 2. Check if RubyBox is currently busy (generation or model transfer).
	rubyAuth, _, rubyAuthErr := client.ResolveAuth(opts.RubyConfigPath, cfg.Host, rubyPort, "")
	var preStatus *lan.StatusResponse
	if rubyAuthErr == nil {
		stCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
		st, serr := lan.FetchStatus(stCtx, rubyAuth)
		cancel()
		if serr == nil {
			preStatus = &st
			if st.Busy {
				return rep, fmt.Errorf("%w (%s)", ErrConsoleBusy, st.StatusText)
			}
		}
	}

	// 3. Connect to Xbox Device Portal with pinned TLS certificate.
	user, pass, err := resolvePortalCredentials(ctx, cfg, opts, deps)
	if err != nil {
		return rep, err
	}
	wdp, err := deps.NewWDP(cfg.Host, cfg.PortalPort, cfg.PortalCertSHA256, user, pass)
	if err != nil {
		return rep, err
	}
	installed, err := wdp.ListPackages(ctx)
	if err != nil {
		if errors.Is(err, ErrPortalCertChanged) {
			return rep, &ManualActionError{
				Key:     "portal-cert-changed",
				Message: fmt.Sprintf("%v. Сверьте отпечаток в Dev Home -> Remote Access и выполните: xbox deploy setup %s --reverify-cert", err, cfg.Host),
			}
		}
		return rep, err
	}

	// Some Xbox firmware lists just ImageName and omits package metadata.
	procs, perr := wdp.RunningProcesses(ctx)
	if perr != nil && !opts.Force {
		return rep, perr
	}
	if !opts.Force {
		if foreign := ForeignRunningApps(procs); len(foreign) > 0 {
			return rep, fmt.Errorf("%w (%s)", ErrForeignAppRunning, strings.Join(foreign, ", "))
		}
	}
	if preStatus == nil {
		for _, p := range procs {
			if strings.EqualFold(p.ImageName, "RubyBox.exe") || (p.IsRunning && strings.HasPrefix(p.PackageFullName, PackageName+"_")) {
				return rep, fmt.Errorf("%w: RubyBox запущен, но /status недоступен", ErrConsoleBusy)
			}
		}
		if opts.Watch && len(FindRubyBoxPackages(installed)) > 0 {
			return rep, fmt.Errorf("%w: не удалось проверить /status. Откройте RubyBox и проверьте сопряжение", ErrConsoleBusy)
		}
	}

	// Decide install / skip / conflict / refuse downgrade.
	rubyPkgs := FindRubyBoxPackages(installed)
	var currentPkg *InstalledPackage
	for i := range rubyPkgs {
		if currentPkg == nil || rubyPkgs[i].Version.Compare(currentPkg.Version) > 0 {
			p := rubyPkgs[i]
			currentPkg = &p
		}
	}

	receipt := &LastDeployment{RunID: src.RunID, ArtifactID: src.ArtifactID, ArtifactSHA256: pkg.ZipSHA256, HeadSHA: src.HeadSHA, PackageVersion: pkg.Version.String(), DeployedAt: deps.Now().UTC()}
	skipInstall := false
	installPlan := fmt.Sprintf("установить %s %s", pkg.PackageName, pkg.Version)
	if currentPkg != nil {
		cmp := currentPkg.Version.Compare(pkg.Version)
		switch {
		case cmp > 0:
			return rep, fmt.Errorf("%w: на Xbox установлена %s, в артефакте %s", ErrDowngrade, currentPkg.Version, pkg.Version)
		case cmp == 0:
			receipt = cfg.PendingInstall
			if receipt == nil || receipt.PackageVersion != pkg.Version.String() {
				receipt = cfg.LastDeployed
			}
			if receipt == nil || receipt.PackageVersion != pkg.Version.String() || receipt.ArtifactSHA256 == "" {
				receipt = nil
				if opts.Watch {
					return rep, &ManualActionError{Key: "unknown-artifact", Message: "версия совпадает, но SHA-256 установленной сборки неизвестен. Проверьте её вручную или повысьте версию"}
				}
				deps.logf("Версия совпадает, SHA-256 установленной сборки неизвестен. Проверю готовность без привязки нового архива.")
			} else if receipt.ArtifactSHA256 != pkg.ZipSHA256 {
				return rep, &ManualActionError{Key: "version-conflict-" + pkg.ZipSHA256[:12], Message: fmt.Sprintf("%v (установлен артефакт %.12s…, новый %.12s…)", ErrVersionConflict, receipt.ArtifactSHA256, pkg.ZipSHA256)}
			}
			skipInstall = true
			installPlan = fmt.Sprintf("версия %s уже установлена — пропуск установки", pkg.Version)
		default:
			installPlan = fmt.Sprintf("обновить %s → %s поверх текущего пакета (LocalFolder сохраняется)", currentPkg.Version, pkg.Version)
		}
	}
	missingDeps := SelectMissingDependencies(pkg.Dependencies, installed)

	if opts.DryRun {
		deps.logf("[2/6 Портал]   %s:%s (сертификат проверен)", cfg.Host, cfg.PortalPort)
		deps.logf("[3/6 Установка] [dry-run] %s", installPlan)
		if !skipInstall {
			if len(missingDeps) == 0 {
				deps.logf("                Зависимости x64 уже установлены (загрузится только %s, %.1f МиБ)", pkg.MainName, float64(pkg.MainSize)/(1024*1024))
			} else {
				names := make([]string, len(missingDeps))
				for i, d := range missingDeps {
					names[i] = d.File
				}
				deps.logf("                Недостающие зависимости x64: %s", strings.Join(names, ", "))
			}
		}
		if preStatus != nil {
			deps.logf("[4-6 Состояние] RubyBox %s отвечает, модель: %s (loaded=%v)", preStatus.Version, preStatus.Model, preStatus.ModelLoaded)
		} else if rubyAuthErr != nil {
			deps.logf("[4-6 Состояние] ПК ещё не сопряжён с RubyBox (потребуется xbox pair %s)", cfg.Host)
		} else {
			deps.logf("[4-6 Состояние] RubyBox сейчас не запущен; после установки будет выполнен запуск и проверка модели")
		}
		rep.Install = "[dry-run] " + installPlan
		rep.Ready = "dry-run (консоль не изменялась)"
		return rep, nil
	}

	// A push can overtake a CI wait or a slow download. An explicit --run is pinned.
	if opts.ZipPath == "" && (opts.RunID == 0 || opts.Watch) {
		head, err := deps.GitHub.branchHead(ctx, cfg.Repo, cfg.Branch)
		if err != nil {
			return rep, err
		}
		if head != src.HeadSHA {
			return rep, fmt.Errorf("ветка %s обновилась до %s, повторите деплой", cfg.Branch, shortSHA(head))
		}
	}
	// 4. Upload & install via Xbox Device Portal if needed.
	var installedTarget InstalledPackage
	if skipInstall && currentPkg != nil {
		installedTarget = *currentPkg
		rep.Install = fmt.Sprintf("пропущена (версия %s уже установлена)", pkg.Version)
		deps.logf("[2/6 Установка] %s", rep.Install)
	} else {
		deps.logf("[2/6 Установка] %s (зависимостей x64 к загрузке: %d)…", installPlan, len(missingDeps))
		installErr := wdp.UploadAndInstall(ctx, pkg.MainPath, pkg.MainName, missingDeps, nil)

		// Even if polling lost connection, inspect actual installed packages first.
		afterPkgs, listErr := wdp.ListPackages(ctx)
		if listErr == nil {
			for _, p := range FindRubyBoxPackages(afterPkgs) {
				if p.Version.Compare(pkg.Version) == 0 {
					installedTarget = p
					break
				}
			}
		}
		if installErr != nil {
			if installedTarget.PackageFullName == "" {
				return rep, installErr
			}
			deps.logf("[2/6 Установка] Предупреждение при опросе статуса (%v), но пакет %s подтверждён в списке установленных.", installErr, installedTarget.PackageFullName)
		}
		if installedTarget.PackageFullName == "" {
			return rep, fmt.Errorf("установка %s %s не подтверждена в списке пакетов Xbox Device Portal", pkg.PackageName, pkg.Version)
		}
		rep.Install = fmt.Sprintf("установлен %s", installedTarget.PackageFullName)
		deps.logf("[2/6 Установка] Подтверждено: %s", installedTarget.PackageFullName)
		pending := *cfg
		pending.PendingInstall = receipt
		if err := SaveConfig(opts.DeployConfigPath, &pending); err != nil {
			return rep, fmt.Errorf("обновление установлено, не удалось сохранить данные установки: %w", err)
		}
		cfg.PendingInstall = receipt
	}

	// 5. Launch RubyBox and verify reachability.
	readyTimeout := opts.ReadyWaitTimeout
	if readyTimeout <= 0 {
		readyTimeout = 45 * time.Second
	}
	alreadyServingTarget := false
	if rubyAuthErr == nil {
		stCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		st, serr := lan.FetchStatus(stCtx, rubyAuth)
		cancel()
		if serr == nil && st.Version == pkg.Version.String() {
			alreadyServingTarget = true
		}
	}

	var launchErr error
	if alreadyServingTarget {
		rep.Launch = "уже запущен"
		deps.logf("[3/6 Запуск]    RubyBox %s уже запущен и отвечает.", pkg.Version)
	} else {
		deps.logf("[3/6 Запуск]    Запускаю %s через Xbox Device Portal…", installedTarget.PackageFullName)
		if err := wdp.LaunchApp(ctx, installedTarget); err != nil {
			launchErr = err
			rep.Launch = fmt.Sprintf("требуется ручной запуск (%v)", err)
			deps.logf("[3/6 Запуск]    Установка прошла успешно, но автозапуск не удался: %v", err)
			if opts.InteractiveTTY && !opts.Watch && opts.ReadyWaitTimeout <= 0 {
				readyTimeout = 3 * time.Minute
			}
			deps.logf("                Проверьте вход в профиль Xbox и откройте RubyBox в Dev Home. Жду до %s…", readyTimeout)
		} else {
			rep.Launch = "запущен через WDP"
			deps.logf("[3/6 Запуск]    Команда запуска принята Xbox Device Portal.")
		}
	}

	// 6. Pairing & authenticated status verification (never treat 401 / open port as ready!).
	rubyAuth, _, rubyAuthErr = client.ResolveAuth(opts.RubyConfigPath, cfg.Host, rubyPort, "")
	if rubyAuthErr != nil {
		if !opts.Watch && opts.InteractiveTTY && deps.OfferPair != nil {
			// WDP can accept the launch well before the app starts listening.
			// Wait without creating repeated pairing requests on the TV.
			if err := waitForListener(ctx, net.JoinHostPort(cfg.Host, rubyPort), readyTimeout, deps.ReadyPollStep); err != nil {
				if ctx.Err() != nil {
					return rep, ctx.Err()
				}
				return rep, &ManualActionError{
					Key:     "manual-launch-required",
					Message: fmt.Sprintf("версия %s установлена. Откройте RubyBox в Dev Home и повторите команду для сопряжения (%v)", pkg.Version, err),
				}
			}
			deps.logf("[4/6 Сопряжение] ПК ещё не сопряжён с RubyBox; запускаю сопряжение (подтвердите код кнопкой [A] на Xbox)…")
			if perr := deps.OfferPair(ctx, cfg.Host, rubyPort, opts.RubyConfigPath); perr != nil {
				return rep, fmt.Errorf("установка выполнена, но сопряжение не завершено: %w", perr)
			}
			rubyAuth, _, rubyAuthErr = client.ResolveAuth(opts.RubyConfigPath, cfg.Host, rubyPort, "")
		}
		if rubyAuthErr != nil {
			return rep, &ManualActionError{
				Key:     "pairing-required",
				Message: fmt.Sprintf("установка выполнена (%s), но требуется сопряжение ПК: выполните `xbox pair %s`, сверьте код на ТВ и нажмите [A] на Xbox, затем повторите `xbox deploy`", rep.Install, cfg.Host),
			}
		}
	}

	status, err := waitForRubyBoxStatus(ctx, rubyAuth, pkg.Version.String(), readyTimeout, deps.ReadyPollStep)
	if err != nil {
		if strings.Contains(err.Error(), "401") {
			return rep, &ManualActionError{
				Key:     "pairing-unauthorized",
				Message: fmt.Sprintf("установка выполнена (%s), но RubyBox отклонил токен ПК (401). Выполните `xbox pair %s` и подтвердите код [A] на Xbox", rep.Install, cfg.Host),
			}
		}
		if launchErr != nil {
			return rep, &ManualActionError{
				Key:     "manual-launch-required",
				Message: fmt.Sprintf("установка %s прошла успешно, но автозапуск не сработал (%v) и приложение пока не отвечает. Откройте RubyBox в Dev Home на Xbox и повторите `xbox deploy` (повторной установки не будет)", pkg.Version, launchErr),
			}
		}
		return rep, fmt.Errorf("установка %s завершена, но RubyBox не вышел в готовность: %w", pkg.Version, err)
	}
	rep.Pairing = "подтверждено (TLS 1.3 + доверенный ПК)"
	deps.logf("[4/6 Сопряжение] RubyBox %s отвечает по TLS 1.3 (%s, память %d/%d МиБ).", status.Version, status.StatusText, status.MemoryMiB, status.MemoryLimitMiB)

	// 7. Model verification / selection / first-time upload (never silently overwrite user's choice or hash conflict!).
	modelSummary, err := ensureModelReady(ctx, cfg, opts, rubyAuth, status, deps)
	if err != nil {
		return rep, err
	}
	rep.Model = modelSummary
	deps.logf("[5/6 Модель]    %s", rep.Model)

	// 8. Final readiness verification (+ optional --smoke).
	finalStatus, err := lan.FetchStatus(ctx, rubyAuth)
	if err != nil {
		return rep, fmt.Errorf("финальная проверка статуса не удалась: %w", err)
	}
	if !finalStatus.ModelLoaded {
		return rep, errors.New("финальная проверка: модель не загружена в память RubyBox")
	}
	if finalStatus.Version != pkg.Version.String() {
		return rep, fmt.Errorf("финальная проверка: запущена версия %s вместо %s", finalStatus.Version, pkg.Version)
	}

	if opts.Smoke {
		deps.logf("[6/6 Smoke]     Отправляю короткий тест генерации (без выполнения ответа)…")
		var smokeBuf strings.Builder
		stats, serr := lan.AskStream(ctx, rubyAuth, "Напиши метод square(n) на Ruby. Верни квадрат числа n.", func(delta string) error {
			smokeBuf.WriteString(delta)
			return nil
		})
		if serr != nil {
			return rep, fmt.Errorf("smoke-проверка не прошла: %w", serr)
		}
		if !strings.Contains(smokeBuf.String(), "def ") {
			return rep, fmt.Errorf("smoke-проверка вернула неожиданный ответ: %q", truncateSnippet(smokeBuf.String(), 120))
		}
		rep.Ready = fmt.Sprintf("готов · версия %s · модель %s · smoke OK (%d ток., %.1f ток/с)", finalStatus.Version, finalStatus.Model, stats.Tokens, stats.TokPerSec)
	} else {
		rep.Ready = fmt.Sprintf("готов · версия %s · модель %s · память %d/%d МиБ", finalStatus.Version, finalStatus.Model, finalStatus.MemoryMiB, finalStatus.MemoryLimitMiB)
	}
	deps.logf("[6/6 Готово]    %s", rep.Ready)

	// Never attribute an unknown, manually installed package to this archive.
	if receipt != nil {
		done := *cfg
		done.LastDeployed = receipt
		done.PendingInstall = nil
		if err := SaveConfig(opts.DeployConfigPath, &done); err != nil {
			return rep, fmt.Errorf("не удалось сохранить результат деплоя: %w", err)
		}
		*cfg = done
	}
	return rep, nil
}

func waitForListener(ctx context.Context, addr string, timeout, step time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	dialer := net.Dialer{Timeout: 2 * time.Second}
	for {
		conn, err := dialer.DialContext(ctx, "tcp4", addr)
		if err == nil {
			conn.Close()
			return nil
		}
		if !sleepCtx(ctx, step) {
			return ctx.Err()
		}
	}
}

func waitForRubyBoxStatus(ctx context.Context, auth lan.AuthConfig, wantVersion string, maxWait, step time.Duration) (lan.StatusResponse, error) {
	deadline := time.Now().Add(maxWait)
	var lastErr error
	for {
		stCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
		st, err := lan.FetchStatus(stCtx, auth)
		cancel()
		if err == nil {
			if wantVersion == "" || st.Version == wantVersion {
				return st, nil
			}
			lastErr = fmt.Errorf("ответила старая версия RubyBox %s (ожидалась %s)", st.Version, wantVersion)
		} else {
			if strings.Contains(err.Error(), "401") || strings.Contains(err.Error(), "сертификат") {
				return lan.StatusResponse{}, err
			}
			lastErr = err
		}
		if time.Now().After(deadline) {
			if lastErr == nil {
				lastErr = errors.New("истёк таймаут ожидания запуска RubyBox")
			}
			return lan.StatusResponse{}, lastErr
		}
		select {
		case <-ctx.Done():
			return lan.StatusResponse{}, ctx.Err()
		case <-time.After(step):
		}
	}
}

func ensureModelReady(ctx context.Context, cfg *Config, opts DeployOptions, auth lan.AuthConfig, st lan.StatusResponse, deps *Dependencies) (string, error) {
	if st.ModelLoaded {
		return fmt.Sprintf("сохранена активная модель %s (%s)", st.Model, st.ActiveModelFile), nil
	}

	modelsResp, err := lan.ListModels(ctx, auth)
	if err != nil {
		return "", fmt.Errorf("не удалось получить список моделей с Xbox: %w", err)
	}

	localPath := strings.TrimSpace(opts.ModelPath)
	if localPath == "" {
		localPath = strings.TrimSpace(cfg.ModelPath)
	}

	if localPath != "" {
		targetName := filepath.Base(localPath)
		cleanName, verr := lan.ValidateModelName(targetName)
		if verr != nil {
			return "", fmt.Errorf("локальная модель %q: %w", localPath, verr)
		}
		localSHA, localSize, herr := FileSHA256(localPath)
		if herr != nil {
			return "", fmt.Errorf("не удалось прочитать локальную модель %s: %w", localPath, herr)
		}

		// For the official model.gguf, verify SHA-256 against sources.json when available.
		if strings.EqualFold(cleanName, "model.gguf") && cfg.SourcesPath != "" {
			officialSHA, serr := OfficialModelSHA256(cfg.SourcesPath)
			if serr != nil {
				return "", &ManualActionError{
					Key:     "model-sources-unavailable",
					Message: fmt.Sprintf("не удалось проверить model.gguf по %s: %v. Загрузка отменена", cfg.SourcesPath, serr),
				}
			}
			if subtle.ConstantTimeCompare([]byte(localSHA), []byte(officialSHA)) != 1 {
				return "", &ManualActionError{
					Key:     "model-sources-mismatch",
					Message: fmt.Sprintf("контрольная сумма локального %s (%s…) не совпадает с sources.json (%s…); загрузка отменена", localPath, localSHA[:12], officialSHA[:12]),
				}
			}
		}

		// Check if a file with the same name already exists in Xbox LocalFolder.
		for _, m := range modelsResp.Models {
			if strings.EqualFold(m.Name, cleanName) {
				if m.SHA256 != "" && subtle.ConstantTimeCompare([]byte(strings.ToLower(m.SHA256)), []byte(localSHA)) == 1 {
					sel, serr := lan.SelectModel(ctx, auth, m.Name)
					if serr != nil {
						return "", fmt.Errorf("не удалось активировать имеющуюся модель %s: %w", m.Name, serr)
					}
					return fmt.Sprintf("активирована уже хранящаяся на Xbox модель %s (без повторной передачи)", sel.Name), nil
				}
				return "", &ManualActionError{
					Key:     "model-hash-conflict-" + cleanName,
					Message: fmt.Sprintf("на Xbox уже есть файл %s с другим SHA-256 (молча не перезаписываю). Проверьте `xbox model list` и выберите нужную модель вручную", cleanName),
				}
			}
		}

		// Only upload automatically when storage has no models yet (or user explicitly requested --model).
		if len(modelsResp.Models) > 0 && opts.ModelPath == "" {
			// Activate the existing user model on Xbox instead of overwriting/adding unasked.
			existing := modelsResp.Models[0]
			sel, serr := lan.SelectModel(ctx, auth, existing.Name)
			if serr != nil {
				return "", fmt.Errorf("не удалось активировать существующую модель %s: %w", existing.Name, serr)
			}
			return fmt.Sprintf("активирована существующая модель %s (пользовательское хранилище сохранено)", sel.Name), nil
		}

		deps.logf("[5/6 Модель]    Загружаю %s (%.1f МиБ) в LocalFolder на Xbox…", cleanName, float64(localSize)/(1024*1024))
		info, uerr := lan.UploadModel(ctx, auth, localPath, cleanName, true, nil)
		if uerr != nil {
			return "", fmt.Errorf("ошибка загрузки модели %s: %w", cleanName, uerr)
		}
		return fmt.Sprintf("загружена и активирована %s (%.1f МиБ)", info.Name, float64(info.SizeBytes)/(1024*1024)), nil
	}

	if len(modelsResp.Models) > 0 {
		sel, serr := lan.SelectModel(ctx, auth, modelsResp.Models[0].Name)
		if serr != nil {
			return "", fmt.Errorf("не удалось активировать модель %s: %w", modelsResp.Models[0].Name, serr)
		}
		return fmt.Sprintf("активирована сохранённая модель %s", sel.Name), nil
	}

	return "", &ManualActionError{
		Key:     "model-missing",
		Message: "на Xbox нет модели GGUF и не указан путь к локальному файлу; выполните `xbox model push model.gguf` или укажите `--model`",
	}
}

// Watch runs foreground polling on main until ctx is canceled (Ctrl+C).
// It skips already-deployed artifacts, backs off on transient console errors,
// and prints manual blockers once without spamming or sending unapproved pair requests.
func Watch(ctx context.Context, cfg *Config, opts DeployOptions, deps *Dependencies) error {
	if deps == nil {
		deps = &Dependencies{}
	}
	deps.defaults()
	if cfg == nil || cfg.Host == "" || cfg.PortalCertSHA256 == "" {
		return errors.New("деплой не настроен; сначала выполните: xbox deploy setup <IP-адрес Xbox>")
	}
	cfg.ApplyDefaults()

	baseInterval := opts.WatchInterval
	if baseInterval <= 0 {
		baseInterval = 60 * time.Second
	}
	const maxBackoff = 5 * time.Minute

	opts.Watch = true
	opts.WaitTimeout = 0 // never block inside ResolveRun; re-poll on watch ticks

	backoff := baseInterval
	pausedKey := ""

	deps.logf("[Watch] Наблюдаю за %s (%s, ветка %s) для Xbox %s. Нажмите Ctrl+C для выхода.",
		cfg.Repo, cfg.Workflow, cfg.Branch, cfg.Host)

	for {
		if ctx.Err() != nil {
			return nil
		}

		// Lightweight GitHub check first so we do not touch Xbox when nothing new appeared.
		run, rerr := deps.GitHub.ResolveRun(ctx, cfg.Repo, cfg.Workflow, cfg.Branch, 0, 0, nil)
		if rerr != nil {
			if ctx.Err() != nil {
				return nil
			}
			switch {
			case errors.Is(rerr, ErrGitHubAuthRequired), errors.Is(rerr, ErrLatestRunFailed):
				key := "gh:" + rerr.Error()
				if pausedKey != key {
					pausedKey = key
					deps.logf("[Watch] Приостановлено до исправления: %v", rerr)
				}
			default:
				// Run in progress or temporary GitHub network glitch.
				deps.logf("[Watch] Ожидание: %v", rerr)
			}
			if !sleepCtx(ctx, backoff) {
				return nil
			}
			backoff = minDuration(backoff*2, maxBackoff)
			continue
		}

		art, aerr := deps.GitHub.ResolveArtifact(ctx, cfg.Repo, run.ID, cfg.ArtifactName)
		if aerr != nil {
			if ctx.Err() != nil {
				return nil
			}
			if errors.Is(aerr, ErrArtifactExpired) {
				key := fmt.Sprintf("expired:%d", run.ID)
				if pausedKey != key {
					pausedKey = key
					deps.logf("[Watch] Приостановлено: %v", aerr)
				}
			} else {
				deps.logf("[Watch] Артефакт ещё недоступен: %v", aerr)
			}
			if !sleepCtx(ctx, backoff) {
				return nil
			}
			backoff = minDuration(backoff*2, maxBackoff)
			continue
		}

		digest := art.SHA256Hex()
		if cfg.LastDeployed != nil && digest != "" && cfg.LastDeployed.ArtifactSHA256 == digest {
			// Already deployed this exact artifact; stay quiet and reset backoff.
			backoff = baseInterval
			pausedKey = ""
			if !sleepCtx(ctx, baseInterval) {
				return nil
			}
			continue
		}

		// If paused on a manual blocker for this same artifact, do not spam Xbox.
		artifactBlockerPrefix := "art:" + digest + ":"
		if strings.HasPrefix(pausedKey, artifactBlockerPrefix) {
			if !sleepCtx(ctx, baseInterval) {
				return nil
			}
			continue
		}

		deps.logf("[Watch] Обнаружена новая сборка main: run #%d (%s), artifact #%d", run.ID, shortSHA(run.HeadSHA), art.ID)
		runOpts := opts
		runOpts.RunID = run.ID
		_, derr := RunOnce(ctx, cfg, runOpts, deps)
		if derr == nil {
			backoff = baseInterval
			pausedKey = ""
		} else {
			if ctx.Err() != nil {
				return nil
			}
			var manual *ManualActionError
			if errors.As(derr, &manual) {
				key := artifactBlockerPrefix + manual.Key
				if pausedKey != key {
					pausedKey = key
					deps.logf("[Watch] Требуется действие пользователя (автоповторы приостановлены): %s", manual.Message)
				}
			} else if errors.Is(derr, ErrConsoleBusy) || errors.Is(derr, ErrForeignAppRunning) {
				deps.logf("[Watch] Консоль занята (%v); повторю через %s.", derr, backoff)
				backoff = minDuration(backoff*2, maxBackoff)
			} else {
				deps.logf("[Watch] Временная ошибка деплоя (%v); повторю через %s.", derr, backoff)
				backoff = minDuration(backoff*2, maxBackoff)
			}
		}

		if !sleepCtx(ctx, backoff) {
			return nil
		}
	}
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

func minDuration(a, b time.Duration) time.Duration {
	if a < b {
		return a
	}
	return b
}
