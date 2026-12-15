//go:build llama

package main

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"rubybox/internal/lan"
)

// Exercise the actual pinned weights without running any generated code.
func TestQwen(t *testing.T) {
	path := os.Getenv("RUBYBOX_TEST_MODEL")
	if path == "" {
		t.Skip("set RUBYBOX_TEST_MODEL to the path to the Qwen GGUF")
	}
	m, err := load(path)
	if err != nil {
		t.Fatal(err)
	}
	defer m.close()
	if _, err = m.generate(t.Context(), strings.Repeat(" ruby", 1000)); !errors.Is(err, lan.ErrTooLong) {
		t.Fatalf("context limit: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err = m.generate(ctx, "add"); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancel: %v", err)
	}
	for _, tc := range []struct{ task, signature string }{
		{"Write a Ruby method add(a, b) that returns the sum of the two numbers.", "def add"},
		{"Напиши метод square(n) на Ruby. Верни квадрат числа n.", "def square"},
	} {
		got, err := m.generate(t.Context(), tc.task)
		if err != nil {
			t.Fatal(err)
		}
		t.Log(got)
		if !strings.Contains(got, tc.signature) || strings.Contains(got, "```") {
			t.Errorf("unexpected Ruby source for %s", tc.signature)
		}
	}
}
