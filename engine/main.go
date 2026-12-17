//go:build llama

package main

/*
#include <stdlib.h>
#include <stdint.h>
*/
import "C"

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"rubybox/internal/lan"
)

var (
	once     sync.Once
	state    = lan.NewStateStore()
	trustPtr atomic.Pointer[lan.TrustStore]
)

// modelHolder owns the single active llama.cpp model instance and guarantees
// the previous model is unloaded before loading a new one.
type modelHolder struct {
	mu       sync.Mutex
	current  *model
	settings lan.InferenceSettings
	dir      string
}

func (h *modelHolder) Configure(next lan.InferenceSettings) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if err := next.Validate(); err != nil {
		return err
	}
	var err error
	if h.current == nil {
		err = lan.SaveInferenceSettings(h.dir, next)
	} else {
		err = h.current.configure(next, h.dir)
	}
	if err == nil {
		h.settings = next
	}
	return err
}

func (h *modelHolder) ActivateModel(path, name string) (string, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	fi, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	limit := lan.ModelLimitBytes(state.Status().MemoryLimitMiB)
	if fi.Size() > limit {
		return "", fmt.Errorf("файл %s превышает лимит %d МиБ, проверьте режим Game", name, limit>>20)
	}
	if h.current != nil {
		h.current.close()
		h.current = nil
		runtime.GC()
	}
	m, err := loadWithSettings(path, h.settings)
	if err != nil {
		return "", err
	}
	h.current = m
	return m.description(name), nil
}

func (h *modelHolder) UnloadModel() {
	h.mu.Lock()
	if h.current != nil {
		h.current.close()
		h.current = nil
		runtime.GC()
	}
	h.mu.Unlock()
}

func (h *modelHolder) GenerateStream(ctx context.Context, task string, onDelta func(string, int) error) (lan.StreamStats, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	m := h.current
	if m == nil {
		return lan.StreamStats{}, lan.ErrNoModel
	}
	return m.generateStream(ctx, task, onDelta)
}

func run(ip, port, fallbackModelPath, stateDir string, cliMode bool) error {
	models, err := lan.NewModelStore(stateDir)
	if err != nil {
		state.SetStatus("error", "Ошибка хранилища: "+err.Error())
		return err
	}

	settings, loadSettingsErr := lan.LoadInferenceSettings(stateDir)
	if loadSettingsErr != nil {
		fmt.Fprintln(os.Stderr, "inference.json:", loadSettingsErr)
	}
	if state.Status().MemoryLimitMiB < lan.GameMemoryMiB {
		settings.Context = lan.DefaultInferenceSettings().Context
	}
	state.SetInferenceSettings(settings)
	holder := &modelHolder{dir: stateDir, settings: settings}
	defer holder.UnloadModel()

	modelPath, modelName, found := models.ResolveInitial(fallbackModelPath)
	if found {
		state.SetStatus("loading", "Загружаю модель "+modelName+"…")
		displayName, loadErr := holder.ActivateModel(modelPath, modelName)
		if loadErr != nil {
			// Keep the LAN server running even if an old model file failed so the
			// user can upload a valid GGUF via `xbox model push`.
			state.SetNeedsModel()
			state.SetStatus("needs_model", "Ошибка загрузки "+modelName+": "+loadErr.Error())
		} else {
			if models.Available() {
				_ = models.SetActive(modelName)
			}
			state.SetModel(displayName, modelName, true)
		}
	} else {
		state.SetNeedsModel()
	}

	return lan.ServeStream(ip, port, holder.GenerateStream, lan.ServerOptions{
		StateDir:       stateDir,
		State:          state,
		Models:         models,
		ModelActivator: holder,
		OnTrust: func(ts *lan.TrustStore) {
			trustPtr.Store(ts)
			if cliMode {
				go watchCLIPairing(ts)
			}
		},
		OnReady: func(addr, key string) {
			if cliMode {
				fmt.Fprintf(os.Stderr, "%s\n%s\n", addr, key)
				fmt.Fprintln(os.Stderr, "Команды консоли engine: y — подтвердить сопряжение, n — отклонить, r — отозвать все ПК")
			}
		},
	})
}

func watchCLIPairing(ts *lan.TrustStore) {
	go func() {
		var lastPairID string
		ticker := time.NewTicker(300 * time.Millisecond)
		defer ticker.Stop()
		for range ticker.C {
			p := ts.PendingSnapshot()
			if p != nil && p.ID != lastPairID {
				lastPairID = p.ID
				fmt.Fprintf(os.Stderr, "\n[Сопряжение] ПК %s (%s) · Код: %s · Введите y + Enter для разрешения или n + Enter для отказа\n",
					p.ClientName, p.ClientIP, p.SAS)
			} else if p == nil {
				lastPairID = ""
			}
		}
	}()

	sc := bufio.NewScanner(os.Stdin)
	for sc.Scan() {
		cmd := strings.ToLower(strings.TrimSpace(sc.Text()))
		switch cmd {
		case "y", "yes", "д", "да":
			if dev, err := ts.ApprovePairing(""); err != nil {
				fmt.Fprintf(os.Stderr, "[Сопряжение] %v\n", err)
			} else {
				fmt.Fprintf(os.Stderr, "[Сопряжение] Разрешено: %s (%s)\n", dev.Name, dev.ID)
			}
		case "n", "no", "н", "нет":
			if err := ts.RejectPairing(""); err != nil {
				fmt.Fprintf(os.Stderr, "[Сопряжение] %v\n", err)
			} else {
				fmt.Fprintln(os.Stderr, "[Сопряжение] Отклонено")
			}
		case "r", "revoke":
			if n, err := ts.RevokeAll(); err != nil {
				fmt.Fprintf(os.Stderr, "[Доверие] %v\n", err)
			} else {
				state.ResetConnection()
				fmt.Fprintf(os.Stderr, "[Доверие] Отозвано ПК: %d. Новый ключ: %s\n", n, ts.SessionKey())
			}
		}
	}
}

//export StartRubyBoxEx
func StartRubyBoxEx(ip, path, stateDir *C.char) {
	once.Do(func() {
		addr := C.GoString(ip)
		file := ""
		if path != nil {
			file = C.GoString(path)
		}
		dir := ""
		if stateDir != nil {
			dir = C.GoString(stateDir)
		}
		go func() {
			if err := run(addr, lan.Port, file, dir, false); err != nil {
				state.SetStatus("error", "Ошибка: "+err.Error())
			}
		}()
	})
}

//export StartRubyBox
func StartRubyBox(ip, path *C.char) {
	StartRubyBoxEx(ip, path, nil)
}

//export RubyBoxSeq
func RubyBoxSeq() C.uint64_t {
	return C.uint64_t(state.Seq())
}

//export RubyBoxSnapshot
func RubyBoxSnapshot() *C.char {
	snap := state.Snapshot()
	raw, err := json.Marshal(snap)
	if err != nil {
		return C.CString("{}")
	}
	return C.CString(string(raw))
}

//export RubyBoxStatus
func RubyBoxStatus() *C.char {
	snap := state.Snapshot()
	if snap.Address != "" && snap.Key != "" {
		return C.CString(snap.Address + "\n" + snap.Key + "\n" + snap.StatusText)
	}
	return C.CString(snap.StatusText)
}

//export ReleaseStatus
func ReleaseStatus(s *C.char) { C.free(unsafe.Pointer(s)) }

//export ApprovePairing
func ApprovePairing(pairID *C.char) C.int {
	ts := trustPtr.Load()
	if ts == nil {
		return 0
	}
	id := ""
	if pairID != nil {
		id = C.GoString(pairID)
	}
	if _, err := ts.ApprovePairing(id); err != nil {
		return 0
	}
	return 1
}

//export RejectPairing
func RejectPairing(pairID *C.char) C.int {
	ts := trustPtr.Load()
	if ts == nil {
		return 0
	}
	id := ""
	if pairID != nil {
		id = C.GoString(pairID)
	}
	if err := ts.RejectPairing(id); err != nil {
		return 0
	}
	return 1
}

//export RevokeAllTrusted
func RevokeAllTrusted() C.int {
	ts := trustPtr.Load()
	if ts == nil {
		return -1
	}
	n, err := ts.RevokeAll()
	if err != nil {
		return -1
	}
	state.ResetConnection()
	return C.int(n)
}

//export UpdateMemoryUsage
func UpdateMemoryUsage(usedBytes, limitBytes C.uint64_t) {
	state.UpdateMemoryUsage(uint64(usedBytes), uint64(limitBytes))
}

func main() {
	ipFlag := flag.String("ip", "127.0.0.1", "private IPv4 address to bind")
	portFlag := flag.String("port", lan.Port, "TCP port to listen on")
	stateFlag := flag.String("state", os.Getenv("RUBYBOX_STATE_DIR"), "directory for persistent cert, trusted devices, and GGUF models")
	limitFlag := flag.Uint64("memory-mib", 1024, "simulated model budget in MiB (1024 for App, 5120 for Game)")
	flag.Parse()
	if *limitFlag != 1024 && *limitFlag != 5120 {
		fmt.Fprintln(os.Stderr, "-memory-mib: 1024 or 5120")
		os.Exit(2)
	}
	state.SetMemoryLimitMiB(*limitFlag)

	var modelArg string
	switch flag.NArg() {
	case 0:
		if *stateFlag == "" {
			fmt.Fprintln(os.Stderr, "usage: engine [-ip 127.0.0.1] [-port 8743] [-state DIR] [model.gguf]")
			os.Exit(1)
		}
	case 1:
		modelArg = flag.Arg(0)
	default:
		fmt.Fprintln(os.Stderr, "usage: engine [-ip 127.0.0.1] [-port 8743] [-state DIR] [model.gguf]")
		os.Exit(1)
	}
	if err := run(*ipFlag, *portFlag, modelArg, *stateFlag, true); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
