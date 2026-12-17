package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"rubybox/internal/client"
	"rubybox/internal/lan"
)

func cmdTune(opts cliOptions, args []string, out, stderr io.Writer) int {
	fs := flag.NewFlagSet("xbox tune", flag.ContinueOnError)
	fs.SetOutput(stderr)
	threads := fs.Int("threads", 0, "Потоки CPU для обработки запроса и генерации (1–6)")
	size := fs.Int("context", 0, "Размер контекста в токенах (1024, 2048, 4096)")
	reset := fs.Bool("reset", false, "Вернуть 2 потока и 1024 токена")
	asJSON := fs.Bool("json", opts.JSON, "Показать настройки в JSON")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	var patch lan.SettingsPatch
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "threads":
			patch.Threads = threads
		case "context":
			patch.Context = size
		}
	})
	change := patch.Threads != nil || patch.Context != nil
	if fs.NArg() != 0 || (*reset && change) {
		fs.Usage()
		return 2
	}
	defaults := lan.DefaultInferenceSettings()
	if *reset {
		patch = lan.SettingsPatch{Threads: &defaults.Threads, Context: &defaults.Context}
		change = true
	}
	if change {
		if _, err := patch.Apply(defaults); err != nil {
			fmt.Fprintln(stderr, "xbox tune:", err)
			return 2
		}
	}
	auth, _, err := client.ResolveAuth(opts.ConfigPath, opts.Host, opts.Port, os.Getenv("RUBYBOX_KEY"))
	if err != nil {
		fmt.Fprintln(stderr, "xbox tune:", err)
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var settings lan.InferenceSettings
	if change {
		settings, err = lan.Tune(ctx, auth, patch)
	} else {
		var st lan.StatusResponse
		st, err = lan.FetchStatus(ctx, auth)
		settings = st.InferenceSettings
		if err == nil && settings.Threads == 0 {
			err = fmt.Errorf("обновите RubyBox на Xbox до 0.4.0.0 или новее (установлена %s)", st.Version)
		}
	}
	if err != nil {
		fmt.Fprintln(stderr, "xbox tune:", lan.RedactSecrets(err.Error(), auth.Token, auth.Key))
		return 1
	}
	if *asJSON {
		_ = json.NewEncoder(out).Encode(settings)
	} else {
		fmt.Fprintf(out, "Потоки CPU: %d · контекст: %d токенов\n", settings.Threads, settings.Context)
	}
	return 0
}
