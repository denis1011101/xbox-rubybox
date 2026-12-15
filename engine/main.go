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

func run(ip, port, path, stateDir string, cliMode bool) error {
	state.SetStatus("loading", "Загружаю Qwen2.5-Coder 0.5B…")
	m, err := load(path)
	if err != nil {
		state.SetStatus("error", "Ошибка: "+err.Error())
		return err
	}
	defer m.close()

	generate := func(ctx context.Context, task string, onDelta func(string, int) error) (lan.StreamStats, error) {
		return m.generateStream(ctx, task, onDelta)
	}

	return lan.ServeStream(ip, port, generate, lan.ServerOptions{
		StateDir: stateDir,
		State:    state,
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
		file := C.GoString(path)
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
	stateFlag := flag.String("state", os.Getenv("RUBYBOX_STATE_DIR"), "optional directory for persistent cert and trusted devices")
	flag.Parse()

	if flag.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: engine [-ip 127.0.0.1] [-port 8743] [-state DIR] model.gguf")
		os.Exit(1)
	}
	if err := run(*ipFlag, *portFlag, flag.Arg(0), *stateFlag, true); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
