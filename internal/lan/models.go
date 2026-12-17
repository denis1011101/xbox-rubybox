package lan

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	// Absolute transport ceiling. The server also enforces its current UWP budget.
	MaxModelBytes int64 = 3072 << 20
	AppModelBytes int64 = 850 << 20
	GameMemoryMiB       = 4096
	minModelBytes int64 = 64
)

var (
	ErrNoModel      = errors.New("модель не загружена на Xbox — отправьте GGUF: xbox model push model.gguf")
	ErrModelTooBig  = fmt.Errorf("файл модели превышает лимит %d МиБ для Xbox One S", MaxModelBytes>>20)
	ErrInvalidModel = errors.New("некорректный файл модели (ожидается GGUF)")

	validModelNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\.[gG][gG][uU][fF]$`)
)

// ModelLimitBytes reserves space for the UI, backend, context and runtime.
// File size is a guardrail, not an estimate of actual per-model memory use.
func ModelLimitBytes(memoryMiB uint64) int64 {
	if memoryMiB >= GameMemoryMiB {
		return MaxModelBytes
	}
	return AppModelBytes
}

func modelSizeError(limit int64) error {
	return fmt.Errorf("лимит GGUF при текущем объёме памяти — %d МиБ", limit>>20)
}

// ModelInfo describes one GGUF model stored in the server's LocalFolder/models directory.
type ModelInfo struct {
	Name       string    `json:"name"`
	SizeBytes  int64     `json:"size_bytes"`
	SHA256     string    `json:"sha256,omitempty"`
	Active     bool      `json:"active"`
	ModifiedAt time.Time `json:"modified_at"`
}

// ModelListResponse is returned by GET /models.
type ModelListResponse struct {
	Active    string      `json:"active"`
	Available bool        `json:"available"`
	Models    []ModelInfo `json:"models"`
}

// ModelActivator swaps or unloads the live llama.cpp model in RAM.
// Implementations must unload any currently loaded model before loading a new
// one to avoid holding two sets of weights in RAM.
type ModelActivator interface {
	ActivateModel(path, name string) (displayName string, err error)
	UnloadModel()
}

type activeModelRecord struct {
	Filename string `json:"filename"`
	SHA256   string `json:"sha256,omitempty"`
}

type modelMetaFile struct {
	Hashes map[string]string `json:"hashes"`
}

// ModelStore persists GGUF models inside <stateDir>/models so they survive
// UWP app package updates on Xbox.
type ModelStore struct {
	mu       sync.Mutex
	stateDir string
	active   string
	hashes   map[string]string
}

// ValidateModelName checks that name is a safe basename ending in .gguf.
func ValidateModelName(name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" || strings.Contains(name, "..") || strings.ContainsAny(name, `/\`) {
		return "", errors.New("некорректное имя файла модели (нужно имя вида model.gguf без путей)")
	}
	if !validModelNameRE.MatchString(name) {
		return "", errors.New("имя модели должно содержать только латиницу, цифры, '.', '_', '-' и оканчиваться на .gguf")
	}
	return name, nil
}

// NewModelStore initializes persistent GGUF storage under stateDir.
// When stateDir is empty, model upload/storage is unavailable (ephemeral CLI mode).
func NewModelStore(stateDir string) (*ModelStore, error) {
	ms := &ModelStore{
		stateDir: strings.TrimSpace(stateDir),
		hashes:   make(map[string]string),
	}
	if ms.stateDir == "" {
		return ms, nil
	}
	if err := os.MkdirAll(ms.modelsDir(), 0o700); err != nil {
		return nil, err
	}
	ms.cleanupTempUploads()
	ms.loadMetadataLocked()
	return ms, nil
}

// Available reports whether persistent model storage is configured.
func (ms *ModelStore) Available() bool {
	return ms != nil && ms.stateDir != ""
}

func (ms *ModelStore) modelsDir() string {
	return filepath.Join(ms.stateDir, "models")
}

func (ms *ModelStore) activePath() string {
	return filepath.Join(ms.stateDir, "active-model.json")
}

func (ms *ModelStore) metaPath() string {
	return filepath.Join(ms.modelsDir(), ".meta.json")
}

func (ms *ModelStore) cleanupTempUploads() {
	entries, err := os.ReadDir(ms.modelsDir())
	if err != nil {
		return
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".upload-") {
			_ = os.Remove(filepath.Join(ms.modelsDir(), e.Name()))
		}
	}
}

func (ms *ModelStore) loadMetadataLocked() {
	if data, err := os.ReadFile(ms.metaPath()); err == nil {
		var meta modelMetaFile
		if json.Unmarshal(data, &meta) == nil && meta.Hashes != nil {
			ms.hashes = meta.Hashes
		}
	}
	if data, err := os.ReadFile(ms.activePath()); err == nil {
		var rec activeModelRecord
		if json.Unmarshal(data, &rec) == nil && rec.Filename != "" {
			if clean, verr := ValidateModelName(rec.Filename); verr == nil {
				if _, serr := os.Stat(filepath.Join(ms.modelsDir(), clean)); serr == nil {
					ms.active = clean
					if rec.SHA256 != "" {
						ms.hashes[clean] = rec.SHA256
					}
				}
			}
		}
	}
}

func (ms *ModelStore) saveMetaLocked() error {
	if !ms.Available() {
		return nil
	}
	data, err := json.MarshalIndent(modelMetaFile{Hashes: ms.hashes}, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(ms.metaPath(), data, 0o600)
}

func (ms *ModelStore) saveActiveLocked() error {
	if !ms.Available() {
		return nil
	}
	if ms.active == "" {
		err := os.Remove(ms.activePath())
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	rec := activeModelRecord{
		Filename: ms.active,
		SHA256:   ms.hashes[ms.active],
	}
	data, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(ms.activePath(), data, 0o600)
}

// ActiveName returns the currently active stored model filename (or "").
func (ms *ModelStore) ActiveName() string {
	if ms == nil {
		return ""
	}
	ms.mu.Lock()
	defer ms.mu.Unlock()
	return ms.active
}

// SetActive records name as the persisted active model.
func (ms *ModelStore) SetActive(name string) error {
	if !ms.Available() {
		return nil
	}
	clean, err := ValidateModelName(name)
	if err != nil {
		return err
	}
	ms.mu.Lock()
	defer ms.mu.Unlock()
	if _, err := os.Stat(filepath.Join(ms.modelsDir(), clean)); err != nil {
		return err
	}
	ms.active = clean
	return ms.saveActiveLocked()
}

// ClearActive clears the persisted active model selection.
func (ms *ModelStore) ClearActive() error {
	if !ms.Available() {
		return nil
	}
	ms.mu.Lock()
	defer ms.mu.Unlock()
	ms.active = ""
	return ms.saveActiveLocked()
}

// ResolveInitial finds the model to load at startup:
// 1) persisted active model in LocalFolder/models,
// 2) first .gguf file in LocalFolder/models,
// 3) optional fallbackPath (e.g., dev bundle model.gguf).
func (ms *ModelStore) ResolveInitial(fallbackPath string) (path, name string, found bool) {
	if ms.Available() {
		ms.mu.Lock()
		if ms.active != "" {
			p := filepath.Join(ms.modelsDir(), ms.active)
			if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
				name := ms.active
				ms.mu.Unlock()
				return p, name, true
			}
		}
		entries, err := os.ReadDir(ms.modelsDir())
		ms.mu.Unlock()
		if err == nil {
			var names []string
			for _, e := range entries {
				if e.IsDir() || strings.HasPrefix(e.Name(), ".") {
					continue
				}
				if clean, verr := ValidateModelName(e.Name()); verr == nil {
					names = append(names, clean)
				}
			}
			sort.Strings(names)
			if len(names) > 0 {
				return filepath.Join(ms.modelsDir(), names[0]), names[0], true
			}
		}
	}
	if fallbackPath != "" {
		if fi, err := os.Stat(fallbackPath); err == nil && !fi.IsDir() {
			return fallbackPath, filepath.Base(fallbackPath), true
		}
	}
	return "", "", false
}

// PathFor returns the full path of an existing stored model.
func (ms *ModelStore) PathFor(name string) (string, ModelInfo, error) {
	if !ms.Available() {
		return "", ModelInfo{}, errors.New("хранилище моделей не настроено (передайте -state)")
	}
	clean, err := ValidateModelName(name)
	if err != nil {
		return "", ModelInfo{}, err
	}
	full := filepath.Join(ms.modelsDir(), clean)
	fi, err := os.Stat(full)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", ModelInfo{}, fmt.Errorf("модель %s не найдена на Xbox", clean)
		}
		return "", ModelInfo{}, err
	}
	ms.mu.Lock()
	info := ModelInfo{
		Name:       clean,
		SizeBytes:  fi.Size(),
		SHA256:     ms.hashes[clean],
		Active:     ms.active == clean,
		ModifiedAt: fi.ModTime().UTC(),
	}
	ms.mu.Unlock()
	return full, info, nil
}

// List returns all GGUF models stored in LocalFolder/models.
func (ms *ModelStore) List() (ModelListResponse, error) {
	if !ms.Available() {
		return ModelListResponse{Available: false, Models: []ModelInfo{}}, nil
	}
	entries, err := os.ReadDir(ms.modelsDir())
	if err != nil {
		return ModelListResponse{}, err
	}
	ms.mu.Lock()
	defer ms.mu.Unlock()
	out := make([]ModelInfo, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		clean, verr := ValidateModelName(e.Name())
		if verr != nil {
			continue
		}
		fi, err := e.Info()
		if err != nil {
			continue
		}
		out = append(out, ModelInfo{
			Name:       clean,
			SizeBytes:  fi.Size(),
			SHA256:     ms.hashes[clean],
			Active:     ms.active == clean,
			ModifiedAt: fi.ModTime().UTC(),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return ModelListResponse{
		Active:    ms.active,
		Available: true,
		Models:    out,
	}, nil
}

// StagedModel represents a validated GGUF upload stored in a temporary file
// beside <stateDir>/models until activation succeeds and Commit is called.
type StagedModel struct {
	store     *ModelStore
	Name      string
	TempPath  string
	SizeBytes int64
	SHA256    string
	committed bool
	discarded bool
}

// Discard removes the temporary upload file if it has not been committed.
func (sm *StagedModel) Discard() {
	if sm == nil || sm.committed || sm.discarded {
		return
	}
	sm.discarded = true
	_ = os.Remove(sm.TempPath)
}

// Commit atomically moves the staged file into <stateDir>/models/<Name> and
// updates metadata.
func (sm *StagedModel) Commit() (ModelInfo, string, error) {
	if sm == nil || sm.discarded {
		return ModelInfo{}, "", errors.New("временный файл модели уже удалён")
	}
	if sm.committed {
		full, info, err := sm.store.PathFor(sm.Name)
		return info, full, err
	}
	finalPath := filepath.Join(sm.store.modelsDir(), sm.Name)
	if err := os.Rename(sm.TempPath, finalPath); err != nil {
		return ModelInfo{}, "", err
	}
	sm.committed = true

	fi, err := os.Stat(finalPath)
	if err != nil {
		return ModelInfo{}, "", err
	}
	sm.store.mu.Lock()
	sm.store.hashes[sm.Name] = sm.SHA256
	_ = sm.store.saveMetaLocked()
	info := ModelInfo{
		Name:       sm.Name,
		SizeBytes:  fi.Size(),
		SHA256:     sm.SHA256,
		Active:     sm.store.active == sm.Name,
		ModifiedAt: fi.ModTime().UTC(),
	}
	sm.store.mu.Unlock()
	return info, finalPath, nil
}

// StageStream streams a GGUF upload directly to a temporary file on disk using
// a fixed 64 KiB buffer, validates the GGUF magic header and optional SHA-256,
// and leaves any existing file with the same name untouched until Commit.
func (ms *ModelStore) StageStream(name string, r io.Reader, expectedSHA256 string, expectedSize int64, onProgress func(written, total int64)) (*StagedModel, error) {
	if !ms.Available() {
		return nil, errors.New("хранилище моделей не настроено (передайте -state)")
	}
	clean, err := ValidateModelName(name)
	if err != nil {
		return nil, err
	}
	expectedSHA256 = strings.ToLower(strings.TrimSpace(expectedSHA256))
	if expectedSHA256 != "" {
		if len(expectedSHA256) != 64 {
			return nil, errors.New("некорректный заголовок X-Model-SHA256")
		}
		if _, err := hex.DecodeString(expectedSHA256); err != nil {
			return nil, errors.New("некорректный заголовок X-Model-SHA256")
		}
	}
	if expectedSize > MaxModelBytes {
		return nil, ErrModelTooBig
	}

	if err := os.MkdirAll(ms.modelsDir(), 0o700); err != nil {
		return nil, err
	}
	tmp, err := os.CreateTemp(ms.modelsDir(), ".upload-*.tmp")
	if err != nil {
		return nil, err
	}
	tmpName := tmp.Name()
	keep := false
	defer func() {
		if !keep {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		return nil, err
	}

	hasher := sha256.New()
	buf := make([]byte, 64*1024)
	var written int64
	var header [4]byte
	headerRead := 0

	for {
		n, rerr := r.Read(buf)
		if n > 0 {
			if headerRead < 4 {
				take := min(4-headerRead, n)
				copy(header[headerRead:headerRead+take], buf[:take])
				headerRead += take
				if headerRead == 4 && string(header[:]) != "GGUF" {
					return nil, ErrInvalidModel
				}
			}
			written += int64(n)
			if written > MaxModelBytes {
				return nil, ErrModelTooBig
			}
			if _, werr := tmp.Write(buf[:n]); werr != nil {
				return nil, werr
			}
			_, _ = hasher.Write(buf[:n])
			if onProgress != nil {
				onProgress(written, expectedSize)
			}
		}
		if errors.Is(rerr, io.EOF) {
			break
		}
		if rerr != nil {
			return nil, rerr
		}
	}

	if written < minModelBytes || headerRead < 4 || string(header[:]) != "GGUF" {
		return nil, ErrInvalidModel
	}
	gotSHA := hex.EncodeToString(hasher.Sum(nil))
	if expectedSHA256 != "" && subtle.ConstantTimeCompare([]byte(gotSHA), []byte(expectedSHA256)) != 1 {
		return nil, errors.New("контрольная сумма SHA-256 модели не совпала при передаче")
	}
	if err := tmp.Sync(); err != nil {
		return nil, err
	}
	if err := tmp.Close(); err != nil {
		return nil, err
	}
	keep = true
	return &StagedModel{
		store:     ms,
		Name:      clean,
		TempPath:  tmpName,
		SizeBytes: written,
		SHA256:    gotSHA,
	}, nil
}

// SaveStream stages and immediately commits a GGUF upload.
func (ms *ModelStore) SaveStream(name string, r io.Reader, expectedSHA256 string, expectedSize int64, onProgress func(written, total int64)) (ModelInfo, string, error) {
	staged, err := ms.StageStream(name, r, expectedSHA256, expectedSize, onProgress)
	if err != nil {
		return ModelInfo{}, "", err
	}
	defer staged.Discard()
	return staged.Commit()
}

// Delete removes a stored GGUF file from LocalFolder/models.
func (ms *ModelStore) Delete(name string) (wasActive bool, err error) {
	if !ms.Available() {
		return false, errors.New("хранилище моделей не настроено (передайте -state)")
	}
	clean, err := ValidateModelName(name)
	if err != nil {
		return false, err
	}
	full := filepath.Join(ms.modelsDir(), clean)
	if _, err := os.Stat(full); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, fmt.Errorf("модель %s не найдена на Xbox", clean)
		}
		return false, err
	}
	if err := os.Remove(full); err != nil {
		return false, err
	}
	ms.mu.Lock()
	wasActive = ms.active == clean
	if wasActive {
		ms.active = ""
		_ = ms.saveActiveLocked()
	}
	delete(ms.hashes, clean)
	_ = ms.saveMetaLocked()
	ms.mu.Unlock()
	return wasActive, nil
}
