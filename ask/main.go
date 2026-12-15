// ask sends a task and prints the generated source. It never evaluates model output.
package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"strings"

	"rubybox/internal/lan"
)

func run() error {
	if len(os.Args) < 2 {
		return fmt.Errorf("запуск: rubyask IP [задание]")
	}
	task := strings.Join(os.Args[2:], " ")
	if len(os.Args) == 2 {
		b, err := io.ReadAll(io.LimitReader(os.Stdin, lan.MaxBytes+1))
		if err != nil {
			return err
		}
		task = string(b)
	}
	code, err := lan.Ask(context.Background(), net.JoinHostPort(os.Args[1], lan.Port), os.Getenv("RUBYBOX_KEY"), task)
	if err != nil {
		return err
	}
	_, err = fmt.Print(code)
	return err
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
