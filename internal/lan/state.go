package lan

import (
	"bufio"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

const DefaultMemoryLimitMiB = 1024

// Snapshot is exported to the Xbox TV dashboard via C FFI as compact JSON.
type Snapshot struct {
	InferenceSettings
	MaxModelMiB     int64            `json:"max_model_mib"`
	Version         string           `json:"version"`
	Model           string           `json:"model"`
	ActiveModelFile string           `json:"active_model_file,omitempty"`
	ModelLoaded     bool             `json:"model_loaded"`
	Seq             uint64           `json:"seq"`
	CodeSeq         uint64           `json:"code_seq"`
	Address         string           `json:"address"`
	Key             string           `json:"key"`
	KeyHidden       bool             `json:"key_hidden"`
	ConnectedClient string           `json:"connected_client"`
	TrustedCount    int              `json:"trusted_count"`
	State           string           `json:"state"`
	StatusText      string           `json:"status_text"`
	Busy            bool             `json:"busy"`
	Task            string           `json:"task"`
	Code            string           `json:"code"`
	Tokens          int              `json:"tokens"`
	ElapsedMS       int64            `json:"elapsed_ms"`
	TokPerSec       float64          `json:"tok_per_sec"`
	Error           string           `json:"error"`
	MemoryMiB       uint64           `json:"memory_mib"`
	MemoryLimitMiB  uint64           `json:"memory_limit_mib"`
	UptimeSec       int64            `json:"uptime_sec"`
	PendingPair     *PendingPairView `json:"pending_pair,omitempty"`
}

// StatusResponse is returned by GET /status (never includes the session key).
type StatusResponse struct {
	InferenceSettings
	MaxModelMiB     int64   `json:"max_model_mib"`
	Version         string  `json:"version"`
	Model           string  `json:"model"`
	ActiveModelFile string  `json:"active_model_file,omitempty"`
	ModelLoaded     bool    `json:"model_loaded"`
	Address         string  `json:"address"`
	State           string  `json:"state"`
	StatusText      string  `json:"status_text"`
	Busy            bool    `json:"busy"`
	ConnectedClient string  `json:"connected_client,omitempty"`
	TrustedDevices  int     `json:"trusted_devices"`
	LastTask        string  `json:"last_task,omitempty"`
	LastTokens      int     `json:"last_tokens"`
	LastElapsedMS   int64   `json:"last_elapsed_ms"`
	LastTokPerSec   float64 `json:"last_tok_per_sec"`
	LastError       string  `json:"last_error,omitempty"`
	MemoryMiB       uint64  `json:"memory_mib"`
	MemoryLimitMiB  uint64  `json:"memory_limit_mib"`
	UptimeSec       int64   `json:"uptime_sec"`
}

// StateStore holds the live server & generation state shared between HTTP
// handlers, the model runner, and the Xbox TV dashboard.
type StateStore struct {
	mu               sync.Mutex
	startedAt        time.Time
	seq              uint64
	codeSeq          uint64
	address          string
	key              string
	keyHidden        bool
	connectedClient  string
	modelName        string
	activeModelFile  string
	modelLoaded      bool
	state            string
	statusText       string
	busy             bool
	taskID           uint64
	task             string
	code             strings.Builder
	tokens           int
	genStartedAt     time.Time
	elapsedMS        int64
	tokPerSec        float64
	errMsg           string
	memUsedBytes     uint64
	memLimitBytes    uint64
	settings         InferenceSettings
	tuning           bool
	hasExternalMem   bool
	lastUploadReport int64
	trust            *TrustStore
}

// NewStateStore creates an initialized StateStore.
func NewStateStore() *StateStore {
	return &StateStore{
		startedAt:     time.Now(),
		settings:      DefaultInferenceSettings(),
		seq:           1,
		modelName:     ModelName,
		modelLoaded:   true,
		state:         "loading",
		statusText:    "Загружаю модель…",
		memLimitBytes: DefaultMemoryLimitMiB << 20,
	}
}

// SetModel updates the active model display name and file name.
func (s *StateStore) SetModel(displayName, filename string, loaded bool) {
	s.mu.Lock()
	if displayName != "" {
		s.modelName = displayName
	} else if !loaded {
		s.modelName = "Модель не загружена"
	}
	s.activeModelFile = filename
	s.modelLoaded = loaded
	s.seq++
	s.mu.Unlock()
}

// SetNeedsModel transitions the dashboard into awaiting a GGUF upload over LAN.
func (s *StateStore) SetNeedsModel() {
	s.mu.Lock()
	s.modelName = "Модель не загружена"
	s.activeModelFile = ""
	s.modelLoaded = false
	s.busy = false
	s.state = "needs_model"
	s.statusText = "Нет модели · отправьте GGUF: xbox model push model.gguf"
	s.errMsg = ""
	s.seq++
	s.mu.Unlock()
}

// SetUploadProgress updates TV progress during a LAN model upload, throttled
// to ~2 MiB intervals so the UI stays lightweight.
func (s *StateStore) SetUploadProgress(name string, written, total int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if written != total && written-s.lastUploadReport < (2<<20) && s.state == "uploading" {
		return
	}
	s.lastUploadReport = written
	s.busy = true
	s.state = "uploading"
	if total > 0 {
		pct := (written * 100) / total
		if pct > 100 {
			pct = 100
		}
		s.statusText = fmt.Sprintf("Загружаю %s: %d / %d МиБ (%d%%)", name, written>>20, total>>20, pct)
	} else {
		s.statusText = fmt.Sprintf("Загружаю %s: %d МиБ", name, written>>20)
	}
	s.errMsg = ""
	s.seq++
}

// ResetUploadProgress clears throttling state before a new upload starts.
func (s *StateStore) ResetUploadProgress(name string) {
	s.mu.Lock()
	s.lastUploadReport = 0
	s.busy = true
	s.state = "uploading"
	s.statusText = fmt.Sprintf("Загружаю модель %s…", name)
	s.errMsg = ""
	s.seq++
	s.mu.Unlock()
}

// AttachTrust connects a TrustStore so snapshots reflect pairing and trusted counts.
func (s *StateStore) AttachTrust(ts *TrustStore) {
	s.mu.Lock()
	s.trust = ts
	if ts != nil {
		s.key = ts.SessionKey()
	}
	s.seq++
	s.mu.Unlock()
	if ts != nil {
		ts.SetOnChange(func() {
			s.mu.Lock()
			s.key = ts.SessionKey()
			s.seq++
			s.mu.Unlock()
		})
	}
}

// SetStatus updates high-level startup/error status without clearing code.
func (s *StateStore) SetStatus(state, text string) {
	s.mu.Lock()
	s.state = state
	s.statusText = text
	s.busy = state == "generating" || state == "uploading" || state == "loading"
	if state == "error" {
		s.errMsg = text
	} else if state == "idle" || state == "loading" || state == "uploading" {
		s.errMsg = ""
	}
	s.seq++
	s.mu.Unlock()
}

// SetReady marks the server listening on addr with pairing key.
func (s *StateStore) SetReady(addr, key string) {
	s.mu.Lock()
	s.address = addr
	s.key = key
	s.busy = false
	if s.modelLoaded {
		s.state = "idle"
		s.statusText = "Жду задание"
	} else if s.state != "needs_model" {
		s.state = "needs_model"
		s.statusText = "Нет модели · отправьте GGUF: xbox model push model.gguf"
	}
	s.errMsg = ""
	s.seq++
	s.mu.Unlock()
}

// MarkConnected records an authenticated client connection and hides the TV key.
func (s *StateStore) MarkConnected(clientName string) {
	s.mu.Lock()
	changed := !s.keyHidden || s.connectedClient != clientName
	s.keyHidden = true
	if clientName != "" {
		s.connectedClient = clientName
	}
	if changed {
		s.seq++
	}
	s.mu.Unlock()
}

// ResetConnection clears the connected banner and unhides the fresh key after revoke-all.
func (s *StateStore) ResetConnection() {
	s.mu.Lock()
	s.keyHidden = false
	s.connectedClient = ""
	if s.trust != nil {
		s.key = s.trust.SessionKey()
	}
	s.seq++
	s.mu.Unlock()
}

// StartTask clears the previous task/code and transitions into live generation.
func (s *StateStore) StartTask(task, clientName string) uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.taskID++
	s.task = task
	s.code.Reset()
	s.tokens = 0
	s.genStartedAt = time.Now()
	s.elapsedMS = 0
	s.tokPerSec = 0
	s.errMsg = ""
	s.busy = true
	s.state = "generating"
	s.statusText = "Генерирую Ruby…"
	s.keyHidden = true
	if clientName != "" {
		s.connectedClient = clientName
	}
	s.codeSeq++
	s.seq++
	return s.taskID
}

// AppendDelta appends streamed UTF-8 Ruby code and updates live token telemetry.
func (s *StateStore) AppendDelta(delta string, tokens int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if delta != "" {
		s.code.WriteString(delta)
		s.codeSeq++
	}
	s.tokens = tokens
	elapsed := time.Since(s.genStartedAt)
	s.elapsedMS = elapsed.Milliseconds()
	if sec := elapsed.Seconds(); sec > 0.001 {
		s.tokPerSec = float64(tokens) / sec
	}
	s.seq++
}

// FinishTask freezes telemetry and keeps the task + generated code on screen
// until the next task arrives.
func (s *StateStore) FinishTask(tokens int, err error, canceled bool) StreamStats {
	s.mu.Lock()
	defer s.mu.Unlock()
	elapsed := time.Since(s.genStartedAt)
	s.elapsedMS = elapsed.Milliseconds()
	if tokens > s.tokens {
		s.tokens = tokens
	}
	if sec := elapsed.Seconds(); sec > 0.001 {
		s.tokPerSec = float64(s.tokens) / sec
	}
	s.busy = false
	switch {
	case err == nil:
		s.state = "done"
		s.statusText = "Готово · жду следующее задание"
		s.errMsg = ""
	case canceled:
		s.state = "cancelled"
		s.statusText = "Отменено"
		s.errMsg = "генерация отменена клиентом"
	default:
		s.state = "error"
		s.statusText = "Ошибка генерации"
		s.errMsg = err.Error()
	}
	s.seq++
	return StreamStats{
		Tokens:    s.tokens,
		ElapsedMS: s.elapsedMS,
		TokPerSec: s.tokPerSec,
	}
}

func (s *StateStore) SetInferenceSettings(settings InferenceSettings) {
	s.mu.Lock()
	s.settings = settings
	s.seq++
	s.mu.Unlock()
}

func (s *StateStore) setTuning(busy bool) {
	s.mu.Lock()
	s.tuning = busy
	s.seq++
	s.mu.Unlock()
}

// SetMemoryLimitMiB allows a standalone Linux engine to simulate a UWP budget.
func (s *StateStore) SetMemoryLimitMiB(limit uint64) {
	s.mu.Lock()
	s.memLimitBytes = limit << 20
	s.mu.Unlock()
}

// UpdateMemoryUsage stores memory numbers reported by UWP MemoryManager.
func (s *StateStore) UpdateMemoryUsage(usedBytes, limitBytes uint64) {
	s.mu.Lock()
	s.memUsedBytes = usedBytes
	if limitBytes > 0 {
		s.memLimitBytes = limitBytes
	}
	s.hasExternalMem = true
	s.mu.Unlock()
}

// Seq returns the current monotonically increasing UI revision number.
func (s *StateStore) Seq() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.seq
}

func (s *StateStore) memoryMiBLocked() (usedMiB, limitMiB uint64) {
	limitMiB = s.memLimitBytes >> 20
	if limitMiB == 0 {
		limitMiB = DefaultMemoryLimitMiB
	}
	if s.hasExternalMem {
		return s.memUsedBytes >> 20, limitMiB
	}
	if rss := readLinuxRSSBytes(); rss > 0 {
		return rss >> 20, limitMiB
	}
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	return ms.Sys >> 20, limitMiB
}

func readLinuxRSSBytes() uint64 {
	f, err := os.Open("/proc/self/status")
	if err != nil {
		return 0
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "VmRSS:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				kb, err := strconv.ParseUint(fields[1], 10, 64)
				if err == nil {
					return kb * 1024
				}
			}
			break
		}
	}
	return 0
}

// Snapshot builds a full point-in-time snapshot for the Xbox TV UI.
func (s *StateStore) Snapshot() Snapshot {
	s.mu.Lock()
	defer s.mu.Unlock()

	elapsedMS := s.elapsedMS
	tokPerSec := s.tokPerSec
	if s.state == "generating" && !s.genStartedAt.IsZero() {
		elapsed := time.Since(s.genStartedAt)
		elapsedMS = elapsed.Milliseconds()
		if sec := elapsed.Seconds(); sec > 0.001 && s.tokens > 0 {
			tokPerSec = float64(s.tokens) / sec
		}
	}

	usedMiB, limitMiB := s.memoryMiBLocked()
	modelLabel := s.modelName
	if modelLabel == "" {
		modelLabel = ModelName
	}
	snap := Snapshot{
		InferenceSettings: s.settings, MaxModelMiB: ModelLimitBytes(limitMiB) >> 20,
		Version:         Version,
		Model:           modelLabel,
		ActiveModelFile: s.activeModelFile,
		ModelLoaded:     s.modelLoaded,
		Seq:             s.seq,
		CodeSeq:         s.codeSeq,
		Address:         s.address,
		Key:             s.key,
		KeyHidden:       s.keyHidden,
		ConnectedClient: s.connectedClient,
		State:           s.state,
		StatusText:      s.statusText,
		Busy:            s.busy,
		Task:            s.task,
		Code:            s.code.String(),
		Tokens:          s.tokens,
		ElapsedMS:       elapsedMS,
		TokPerSec:       tokPerSec,
		Error:           s.errMsg,
		MemoryMiB:       usedMiB,
		MemoryLimitMiB:  limitMiB,
		UptimeSec:       int64(time.Since(s.startedAt).Seconds()),
	}
	if s.tuning {
		snap.Busy = true
		snap.State = "loading"
		snap.StatusText = "Применяю настройки…"
	}
	if s.trust != nil {
		snap.TrustedCount = s.trust.TrustedCount()
		snap.PendingPair = s.trust.PendingSnapshot()
		snap.Key = s.trust.SessionKey()
	}
	return snap
}

// Status returns the sanitized status struct for GET /status.
func (s *StateStore) Status() StatusResponse {
	snap := s.Snapshot()
	return StatusResponse{
		InferenceSettings: snap.InferenceSettings, MaxModelMiB: snap.MaxModelMiB,
		Version:         snap.Version,
		Model:           snap.Model,
		ActiveModelFile: snap.ActiveModelFile,
		ModelLoaded:     snap.ModelLoaded,
		Address:         snap.Address,
		State:           snap.State,
		StatusText:      snap.StatusText,
		Busy:            snap.Busy,
		ConnectedClient: snap.ConnectedClient,
		TrustedDevices:  snap.TrustedCount,
		LastTask:        snap.Task,
		LastTokens:      snap.Tokens,
		LastElapsedMS:   snap.ElapsedMS,
		LastTokPerSec:   snap.TokPerSec,
		LastError:       snap.Error,
		MemoryMiB:       snap.MemoryMiB,
		MemoryLimitMiB:  snap.MemoryLimitMiB,
		UptimeSec:       snap.UptimeSec,
	}
}
