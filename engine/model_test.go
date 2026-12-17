//go:build llama

package main

import (
	"context"
	"errors"
	"os"
	"runtime"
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
	if name := m.description("model.gguf"); !strings.Contains(name, "Qwen2.5") || !strings.Contains(name, "0.5B") {
		t.Errorf("unexpected GGUF model name: %q", name)
	}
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

func TestLiveTuning(t *testing.T) {
	path := os.Getenv("RUBYBOX_TEST_MODEL")
	if path == "" {
		t.Skip("set RUBYBOX_TEST_MODEL")
	}
	t.Logf("runtime.NumCPU()=%d", runtime.NumCPU())
	h := &modelHolder{dir: t.TempDir(), settings: lan.DefaultInferenceSettings()}
	if _, err := h.ActivateModel(path, "model.gguf"); err != nil {
		t.Fatal(err)
	}
	defer h.UnloadModel()
	weights := h.current.weights
	oldCtx := h.current.ctx
	for _, next := range []lan.InferenceSettings{
		{Threads: 4, Context: 1024},
		{Threads: 6, Context: 4096},
		{Threads: 2, Context: 4096},
	} {
		if err := h.Configure(next); err != nil {
			t.Fatal(err)
		}
		if h.current.weights != weights || h.current.settings() != next {
			t.Fatalf("effective settings %+v", h.current.settings())
		}
		if next.Context == 1024 && oldCtx != h.current.ctx {
			t.Fatal("thread-only change replaced context")
		}
		if got, err := lan.LoadInferenceSettings(h.dir); err != nil || got != next {
			t.Fatalf("persisted settings %+v, %v", got, err)
		}
	}
	// Cancel before decoding to exercise the tokenizer limit without a long generation.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := h.current.generate(ctx, strings.Repeat(" ruby", 1000)); !errors.Is(err, context.Canceled) {
		t.Fatalf("larger context: %v", err)
	}
	if _, err := h.current.generate(ctx, strings.Repeat(" ruby", 4200)); !errors.Is(err, lan.ErrTooLong) {
		t.Fatalf("missing context limit: %v", err)
	}
	before := h.current.settings()
	h.dir = path // A regular file cannot hold inference.json.
	if err := h.Configure(lan.DefaultInferenceSettings()); err == nil || h.current.settings() != before {
		t.Fatalf("failed persistence changed engine: %v", err)
	}
	if out, err := h.current.generate(t.Context(), "Write a Ruby method square(n) returning n squared."); err != nil || !strings.Contains(out, "def square") {
		t.Fatalf("generation after rollback: %q, %v", out, err)
	}
}
