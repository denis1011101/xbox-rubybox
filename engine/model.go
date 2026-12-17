//go:build llama

package main

/*
#cgo linux LDFLAGS: -lllama -lggml -lggml-cpu -lggml-base -lstdc++ -lm -lpthread -ldl
#cgo windows LDFLAGS: -lllama -l:ggml.a -l:ggml-cpu.a -l:ggml-base.a -lstdc++ -lwinpthread
#include <stdlib.h>
#include <llama.h>

static int decode(struct llama_context *ctx, llama_token *tokens, int count) {
    return llama_decode(ctx, llama_batch_get_one(tokens, count));
}
*/
import "C"

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
	"unsafe"

	"rubybox/internal/lan"
)

const (
	batchSize   = 64
	outputLimit = 384
)

var backendOnce sync.Once

// Only the request holding the server's single inference slot may use this context.
type model struct {
	weights *C.struct_llama_model
	ctx     *C.struct_llama_context
}

func load(path string) (*model, error) {
	return loadWithSettings(path, lan.DefaultInferenceSettings())
}

func loadWithSettings(path string, settings lan.InferenceSettings) (*model, error) {
	if err := settings.Validate(); err != nil {
		return nil, err
	}
	backendOnce.Do(func() {
		C.llama_backend_init()
	})
	name := C.CString(path)
	defer C.free(unsafe.Pointer(name))
	params := C.llama_model_default_params()
	params.n_gpu_layers = 0
	params.use_mmap = false
	weights := C.llama_model_load_from_file(name, params)
	if weights == nil {
		return nil, fmt.Errorf("не удалось загрузить %s", filepath.Base(path))
	}
	m := &model{weights: weights}
	m.ctx = m.newContext(settings)
	if m.ctx == nil {
		m.close()
		return nil, fmt.Errorf("не удалось выделить контекст для %s", filepath.Base(path))
	}
	return m, nil
}

func (m *model) newContext(settings lan.InferenceSettings) *C.struct_llama_context {
	cp := C.llama_context_default_params()
	cp.n_ctx = C.uint32_t(settings.Context)
	cp.n_batch = batchSize
	cp.n_ubatch = batchSize
	cp.n_threads = C.int32_t(settings.Threads)
	cp.n_threads_batch = cp.n_threads
	return C.llama_init_from_model(m.weights, cp)
}

func (m *model) settings() lan.InferenceSettings {
	return lan.InferenceSettings{Threads: int(C.llama_n_threads(m.ctx)), Context: int(C.llama_n_ctx(m.ctx))}
}

// Stage just the KV cache and context. Weights are shared, and the old
// context remains usable if allocation or writing inference.json fails.
func (m *model) configure(next lan.InferenceSettings, dir string) error {
	var replacement *C.struct_llama_context
	if m.settings().Context != next.Context {
		replacement = m.newContext(next)
		if replacement == nil {
			return errors.New("не удалось выделить новый контекст, прежние настройки сохранены")
		}
	}
	if err := lan.SaveInferenceSettings(dir, next); err != nil {
		if replacement != nil {
			C.llama_free(replacement)
		}
		return err
	}
	if replacement != nil {
		C.llama_free(m.ctx)
		m.ctx = replacement
	} else {
		C.llama_set_n_threads(m.ctx, C.int32_t(next.Threads), C.int32_t(next.Threads))
	}
	return nil
}

func (m *model) description(filename string) string {
	// llama_model_desc reports the 0.5B Qwen as "qwen2 1B". Prefer the
	// model's GGUF name, falling back to the backend for missing labels.
	var buf [128]C.char
	key := C.CString("general.name")
	defer C.free(unsafe.Pointer(key))
	n := int(C.llama_model_meta_val_str(m.weights, key, &buf[0], C.size_t(len(buf))))
	label := func(n int) string {
		// snprintf returns the untruncated size, which may exceed the buffer.
		if n <= 0 || n >= len(buf) {
			return ""
		}
		s := C.GoStringN(&buf[0], C.int(n))
		if !utf8.ValidString(s) || strings.IndexFunc(s, func(r rune) bool { return !unicode.IsPrint(r) }) >= 0 {
			return ""
		}
		return strings.TrimSpace(s)
	}
	desc := label(n)
	if desc == "" {
		desc = label(int(C.llama_model_desc(m.weights, &buf[0], C.size_t(len(buf)))))
	}
	base := strings.TrimSuffix(filepath.Base(filename), filepath.Ext(filename))
	if desc != "" {
		if base != "" && !strings.EqualFold(base, "model") && !strings.EqualFold(base, desc) {
			return base + " · " + desc
		}
		return desc
	}
	if base != "" {
		return base
	}
	return lan.ModelName
}

func (m *model) generate(ctx context.Context, task string) (string, error) {
	var out strings.Builder
	_, err := m.generateStream(ctx, task, func(delta string, _ int) error {
		if delta != "" {
			out.WriteString(delta)
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	return out.String(), nil
}

func (m *model) generateStream(ctx context.Context, task string, onDelta func(text string, tokens int) error) (lan.StreamStats, error) {
	// Start inside a Ruby code block so that the first generated token is code.
	prompt := "<|im_start|>system\nYou are a Ruby programmer. Write only concise, correct Ruby code using the standard library. No explanation, tests or usage examples.<|im_end|>\n<|im_start|>user\n" + task + "<|im_end|>\n<|im_start|>assistant\n```ruby\n"
	input := C.CString(prompt)
	defer C.free(unsafe.Pointer(input))
	vocab := C.llama_model_get_vocab(m.weights)
	tokens := make([]C.llama_token, int(C.llama_n_ctx(m.ctx))-outputLimit)
	n := int(C.llama_tokenize(vocab, input, C.int32_t(len(prompt)), &tokens[0], C.int32_t(len(tokens)), false, true))
	if n <= 0 {
		return lan.StreamStats{}, lan.ErrTooLong
	}
	C.llama_memory_clear(C.llama_get_memory(m.ctx), true)
	sampler := C.llama_sampler_init_greedy()
	defer C.llama_sampler_free(sampler)

	started := time.Now()
	makeStats := func(genTokens int) lan.StreamStats {
		elapsed := time.Since(started)
		var tps float64
		if sec := elapsed.Seconds(); sec > 0.001 {
			tps = float64(genTokens) / sec
		}
		return lan.StreamStats{
			Tokens:    genTokens,
			ElapsedMS: elapsed.Milliseconds(),
			TokPerSec: tps,
		}
	}

	for i := 0; i < n; i += batchSize {
		if err := ctx.Err(); err != nil {
			return makeStats(0), err
		}
		if C.decode(m.ctx, &tokens[i], C.int(min(batchSize, n-i))) != 0 {
			return makeStats(0), errors.New("ошибка обработки задания")
		}
	}

	var filter lan.StreamFilter
	var buf [512]C.char
	generated := 0

	emit := func(chunk string) error {
		if onDelta == nil {
			return nil
		}
		return onDelta(chunk, generated)
	}

	for i := 0; i < outputLimit; i++ {
		if err := ctx.Err(); err != nil {
			return makeStats(generated), err
		}
		id := C.llama_sampler_sample(sampler, m.ctx, -1)
		if C.llama_vocab_is_eog(vocab, id) {
			if err := filter.Finish(emit); err != nil {
				return makeStats(generated), err
			}
			return makeStats(generated), nil
		}
		size := C.llama_token_to_piece(vocab, id, &buf[0], C.int32_t(len(buf)), 0, false)
		if size < 0 {
			return makeStats(generated), fmt.Errorf("не удалось декодировать токен %d", id)
		}
		generated++
		raw := C.GoBytes(unsafe.Pointer(&buf[0]), C.int(size))
		emittedAny := false
		closed, err := filter.Feed(raw, func(chunk string) error {
			emittedAny = true
			return emit(chunk)
		})
		if err != nil {
			return makeStats(generated), err
		}
		if !emittedAny && onDelta != nil {
			if err := onDelta("", generated); err != nil {
				return makeStats(generated), err
			}
		}
		if closed {
			if err := filter.Finish(emit); err != nil {
				return makeStats(generated), err
			}
			return makeStats(generated), nil
		}
		if C.decode(m.ctx, &id, 1) != 0 {
			return makeStats(generated), errors.New("ошибка генерации")
		}
	}
	return makeStats(generated), lan.ErrIncomplete
}

func (m *model) close() {
	if m == nil {
		return
	}
	if m.ctx != nil {
		C.llama_free(m.ctx)
		m.ctx = nil
	}
	if m.weights != nil {
		C.llama_model_free(m.weights)
		m.weights = nil
	}
}
