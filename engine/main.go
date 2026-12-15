//go:build llama

package main

/*
#include <stdlib.h>
*/
import "C"

import (
	"context"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"unsafe"

	"rubybox/internal/lan"
)

var (
	once   sync.Once
	status atomic.Value
)

func run(ip, path string) error {
	status.Store("Загружаю Qwen2.5-Coder 0.5B…")
	m, err := load(path)
	if err != nil {
		return err
	}
	var info string
	generate := func(ctx context.Context, task string) (code string, err error) {
		status.Store(info + "Генерирую Ruby…")
		defer func() { status.Store(info + "Жду задание") }()
		return m.generate(ctx, task)
	}
	return lan.Serve(ip, lan.Port, generate, func(addr, key string) {
		info = addr + "\n" + key + "\n"
		status.Store(info + "Жду задание")
		if ip == "127.0.0.1" {
			fmt.Fprint(os.Stderr, info)
		}
	})
}

//export StartRubyBox
func StartRubyBox(ip, path *C.char) {
	once.Do(func() {
		addr, file := C.GoString(ip), C.GoString(path)
		go func() {
			if err := run(addr, file); err != nil {
				status.Store("Ошибка: " + err.Error())
			}
		}()
	})
}

//export RubyBoxStatus
func RubyBoxStatus() *C.char {
	s, _ := status.Load().(string)
	return C.CString(s)
}

//export ReleaseStatus
func ReleaseStatus(s *C.char) { C.free(unsafe.Pointer(s)) }

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: engine model.gguf")
		os.Exit(1)
	}
	if err := run("127.0.0.1", os.Args[1]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
