package lan

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

// InferenceSettings describes the effective CPU configuration for this server.
type InferenceSettings struct {
	Threads int `json:"threads"`
	Context int `json:"context"`
}

func DefaultInferenceSettings() InferenceSettings {
	return InferenceSettings{Threads: 2, Context: 1024}
}

func (s InferenceSettings) Validate() error {
	if s.Threads < 1 || s.Threads > 6 {
		return errors.New("число потоков должно быть от 1 до 6")
	}
	switch s.Context {
	case 1024, 2048, 4096:
		return nil
	default:
		return errors.New("размер контекста должен быть 1024, 2048 или 4096 токенов")
	}
}

// A partial update is merged under the inference slot, never against a stale client read.
type SettingsPatch struct {
	Threads *int `json:"threads,omitempty"`
	Context *int `json:"context,omitempty"`
}

func (p SettingsPatch) Apply(s InferenceSettings) (InferenceSettings, error) {
	if p.Threads == nil && p.Context == nil {
		return s, errors.New("укажите threads или context")
	}
	if p.Threads != nil {
		s.Threads = *p.Threads
	}
	if p.Context != nil {
		s.Context = *p.Context
	}
	return s, s.Validate()
}

func LoadInferenceSettings(dir string) (InferenceSettings, error) {
	defaults := DefaultInferenceSettings()
	if dir == "" {
		return defaults, nil
	}
	b, err := os.ReadFile(filepath.Join(dir, "inference.json"))
	if errors.Is(err, os.ErrNotExist) {
		return defaults, nil
	}
	if err != nil {
		return defaults, err
	}
	var s InferenceSettings
	if err := json.Unmarshal(b, &s); err != nil {
		return defaults, err
	}
	if err := s.Validate(); err != nil {
		return defaults, err
	}
	return s, nil
}

func SaveInferenceSettings(dir string, s InferenceSettings) error {
	if err := s.Validate(); err != nil {
		return err
	}
	if dir == "" {
		return nil
	}
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(dir, "inference.json"), b, 0600)
}

// Configure must leave the running model unchanged if it returns an error.
type InferenceTuner interface {
	Configure(InferenceSettings) error
}

func handleTune(w http.ResponseWriter, r *http.Request, active chan struct{}, state *StateStore, activator ModelActivator) {
	tuner, ok := activator.(InferenceTuner)
	if !ok {
		http.Error(w, "движок не поддерживает настройку", http.StatusNotImplemented)
		return
	}
	var patch SettingsPatch
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024))
	dec.DisallowUnknownFields()
	if dec.Decode(&patch) != nil || dec.Decode(new(any)) != io.EOF {
		http.Error(w, "некорректные параметры генерации", http.StatusBadRequest)
		return
	}
	select {
	case active <- struct{}{}:
		defer func() { <-active }()
	default:
		http.Error(w, "движок занят, повторите после завершения задания", http.StatusTooManyRequests)
		return
	}
	before := state.Status()
	next, err := patch.Apply(before.InferenceSettings)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if next.Context > 1024 && before.MemoryLimitMiB < GameMemoryMiB {
		http.Error(w, "для увеличенного контекста запустите RubyBox в режиме Game", http.StatusUnprocessableEntity)
		return
	}
	if next != before.InferenceSettings {
		state.setTuning(true)
		err = tuner.Configure(next)
		if err == nil {
			state.SetInferenceSettings(next)
		}
		state.setTuning(false)
		if err != nil {
			http.Error(w, err.Error(), http.StatusUnprocessableEntity)
			return
		}
	}
	writeJSONResponse(w, http.StatusOK, next)
}

func Tune(ctx context.Context, cfg AuthConfig, patch SettingsPatch) (InferenceSettings, error) {
	var out InferenceSettings
	addr, bearer, verify, err := cfg.validated()
	if err != nil {
		return out, err
	}
	body, err := json.Marshal(patch)
	if err != nil {
		return out, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+addr+"/tune", bytes.NewReader(body))
	if err != nil {
		return out, err
	}
	req.Header.Set("Authorization", "Bearer "+bearer)
	req.Header.Set("Content-Type", "application/json")
	resp, err := newPinnedClient(verify, timeout).Do(req)
	if err != nil {
		return out, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return out, err
	}
	if resp.StatusCode == http.StatusNotFound {
		return out, errors.New("для xbox tune обновите RubyBox на Xbox до 0.4.0.0 или новее")
	}
	if resp.StatusCode != http.StatusOK {
		return out, fmt.Errorf("%s: %s", resp.Status, strings.TrimSpace(string(data)))
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return out, err
	}
	return out, out.Validate()
}
