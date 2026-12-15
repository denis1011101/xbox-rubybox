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

	// Verify real token-by-token streaming with valid UTF-8 chunks and telemetry.
	var streamBuf strings.Builder
	var deltaCount int
	stats, err := m.generateStream(t.Context(), "Напиши метод even_sum(numbers) на Ruby. Верни сумму чётных чисел.", func(delta string, _ int) error {
		if delta != "" {
			deltaCount++
			streamBuf.WriteString(delta)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("generateStream: %v", err)
	}
	t.Logf("streamed %d chunks, %d tokens, %.1f tok/s:\n%s", deltaCount, stats.Tokens, stats.TokPerSec, streamBuf.String())
	if deltaCount < 3 || stats.Tokens < 3 {
		t.Fatalf("expected incremental token streaming, got chunks=%d tokens=%d", deltaCount, stats.Tokens)
	}
	if !strings.Contains(streamBuf.String(), "def even_sum") || strings.Contains(streamBuf.String(), "```") {
		t.Fatalf("unexpected streamed Ruby output: %q", streamBuf.String())
	}

	// Verify cancellation mid-generation stops cleanly after the first chunk.
	cancelCtx, cancelGen := context.WithCancel(t.Context())
	defer cancelGen()
	_, err = m.generateStream(cancelCtx, "Напиши метод factorial(n) на Ruby.", func(delta string, _ int) error {
		if delta != "" {
			cancelGen()
		}
		return nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("mid-stream cancel: got %v, want context.Canceled", err)
	}
}
