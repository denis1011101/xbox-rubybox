// Package lan implements the RubyBox LAN protocol over TLS 1.3 with certificate
// pinning, real-time NDJSON streaming, Xbox-confirmed device pairing, and
// backward compatibility with legacy POST /ruby clients such as rubyask.
package lan

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base32"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	Port            = "8743"
	MaxBytes        = 16384
	MaxPairBytes    = 1024
	MaxResponseSize = 65536
	timeout         = 20 * time.Minute
)

var (
	ErrTooLong    = errors.New("задание слишком длинное для контекста модели")
	ErrIncomplete = errors.New("модель не закончила ответ, попробуйте упростить задачу")
)

// StreamStats summarizes one generation run.
type StreamStats struct {
	Tokens    int     `json:"tokens"`
	ElapsedMS int64   `json:"elapsed_ms"`
	TokPerSec float64 `json:"tok_per_sec"`
}

// StreamEvent is one NDJSON line sent on POST /ruby/stream (or POST /ruby with
// Accept: application/x-ndjson).
type StreamEvent struct {
	Type      string  `json:"type"` // "start", "delta", "done", "error"
	TaskID    uint64  `json:"task_id,omitempty"`
	Text      string  `json:"text,omitempty"`
	Tokens    int     `json:"tokens,omitempty"`
	ElapsedMS int64   `json:"elapsed_ms,omitempty"`
	TokPerSec float64 `json:"tok_per_sec,omitempty"`
	Code      string  `json:"code,omitempty"`
	Message   string  `json:"message,omitempty"`
}

// Generate is the legacy synchronous generator signature preserved for compatibility.
type Generate func(context.Context, string) (string, error)

// StreamGenerate streams decoded UTF-8 Ruby chunks via onDelta as tokens arrive.
type StreamGenerate func(ctx context.Context, task string, onDelta func(text string, tokens int) error) (StreamStats, error)

// ServerOptions configures ServeStream.
type ServerOptions struct {
	StateDir       string
	State          *StateStore
	Models         *ModelStore
	ModelActivator ModelActivator
	OnTrust        func(*TrustStore)
	OnReady        func(addr, key string)
}

func local(ip string) bool {
	addr, err := netip.ParseAddr(ip)
	return err == nil && addr.Is4() && (addr.IsPrivate() || addr.IsLoopback())
}

func pin(der []byte) string {
	h := sha256.Sum256(der)
	return base32.StdEncoding.EncodeToString(h[:10])
}

func identity() (tls.Certificate, string, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Minute), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	var secret [10]byte
	if _, err := rand.Read(secret[:]); err != nil {
		return tls.Certificate{}, "", err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, pin(der) + base32.StdEncoding.EncodeToString(secret[:]), nil
}

// handler preserves the legacy test helper signature while routing through NewHandler.
func handler(secret string, generate Generate) http.Handler {
	ts, _ := NewTrustStore("", nil, secret)
	st := NewStateStore()
	st.AttachTrust(ts)
	return NewHandler(ts, st, wrapGenerate(generate))
}

func wrapGenerate(generate Generate) StreamGenerate {
	return func(ctx context.Context, task string, onDelta func(string, int) error) (StreamStats, error) {
		start := time.Now()
		code, err := generate(ctx, task)
		if err != nil {
			return StreamStats{}, err
		}
		if onDelta != nil {
			if err := onDelta(code, 1); err != nil {
				return StreamStats{}, err
			}
		}
		elapsed := time.Since(start)
		var tps float64
		if sec := elapsed.Seconds(); sec > 0.001 {
			tps = 1 / sec
		}
		return StreamStats{Tokens: 1, ElapsedMS: elapsed.Milliseconds(), TokPerSec: tps}, nil
	}
}

type pairStartRequest struct {
	ClientName  string `json:"client_name"`
	ClientNonce string `json:"client_nonce"`
	PollSecret  string `json:"poll_secret"`
}

type pairStartResponse struct {
	PairID       string `json:"pair_id"`
	ServerNonce  string `json:"server_nonce"`
	SAS          string `json:"sas"`
	ExpiresInSec int    `json:"expires_in_sec"`
}

type pairPollRequest struct {
	PairID     string `json:"pair_id"`
	PollSecret string `json:"poll_secret"`
}

type pairPollResponse struct {
	Status   string `json:"status"`
	DeviceID string `json:"device_id,omitempty"`
	Token    string `json:"token,omitempty"`
}

type revokeRequest struct {
	DeviceID string `json:"device_id"`
}

func writeJSONResponse(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func errorCode(err error) string {
	switch {
	case errors.Is(err, ErrNoModel):
		return "no_model"
	case errors.Is(err, ErrTooLong):
		return "too_long"
	case errors.Is(err, ErrIncomplete):
		return "incomplete"
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return "canceled"
	default:
		return "internal"
	}
}

// NewHandler creates the RubyBox HTTP handler without model upload endpoints.
func NewHandler(trust *TrustStore, state *StateStore, generate StreamGenerate) http.Handler {
	return NewHandlerWithModels(trust, state, nil, nil, generate)
}

// NewHandlerWithModels creates the full RubyBox HTTP handler including
// persistent GGUF model upload, listing, selection, and deletion.
func NewHandlerWithModels(trust *TrustStore, state *StateStore, models *ModelStore, activator ModelActivator, generate StreamGenerate) http.Handler {
	active := make(chan struct{}, 1)
	if state == nil {
		state = NewStateStore()
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, _ := net.SplitHostPort(r.RemoteAddr)
		if !local(host) {
			http.Error(w, "Проверьте ключ с экрана Xbox", http.StatusUnauthorized)
			return
		}

		// Pairing endpoints are local-only and require explicit Xbox UI confirmation.
		if r.URL.Path == "/pair/start" {
			handlePairStart(w, r, host, trust)
			return
		}
		if r.URL.Path == "/pair/poll" {
			handlePairPoll(w, r, trust, state)
			return
		}

		clientName, callerDeviceID, _, ok := trust.Authenticate(r.Header.Get("Authorization"))
		if !ok {
			http.Error(w, "Проверьте ключ с экрана Xbox", http.StatusUnauthorized)
			return
		}
		state.MarkConnected(clientName)

		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/status":
			writeJSONResponse(w, http.StatusOK, state.Status())
			return

		case r.Method == http.MethodPost && r.URL.Path == "/tune":
			handleTune(w, r, active, state, activator)
			return

		case r.Method == http.MethodGet && r.URL.Path == "/devices":
			writeJSONResponse(w, http.StatusOK, map[string]any{"devices": trust.ListDevices()})
			return

		case r.Method == http.MethodPost && r.URL.Path == "/devices/revoke":
			handleRevoke(w, r, trust, state, callerDeviceID)
			return

		case r.Method == http.MethodPost && r.URL.Path == "/devices/revoke-all":
			count, err := trust.RevokeAll()
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			state.ResetConnection()
			writeJSONResponse(w, http.StatusOK, map[string]any{"revoked": count})
			return

		case r.Method == http.MethodGet && r.URL.Path == "/models":
			handleModelsList(w, models)
			return

		case r.Method == http.MethodPost && r.URL.Path == "/models/select":
			handleModelSelect(w, r, active, state, models, activator)
			return

		case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/models/"):
			name := strings.TrimPrefix(r.URL.Path, "/models/")
			handleModelUpload(w, r, active, state, models, activator, name)
			return

		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/models/"):
			name := strings.TrimPrefix(r.URL.Path, "/models/")
			handleModelDelete(w, active, state, models, activator, name)
			return

		case r.Method == http.MethodPost && (r.URL.Path == "/ruby" || r.URL.Path == "/ruby/stream"):
			streamMode := r.URL.Path == "/ruby/stream" || strings.Contains(r.Header.Get("Accept"), "application/x-ndjson")
			handleRuby(w, r, active, state, generate, clientName, streamMode)
			return

		default:
			http.NotFound(w, r)
			return
		}
	})
}

type modelSelectRequest struct {
	Name string `json:"name"`
}

func handleModelsList(w http.ResponseWriter, models *ModelStore) {
	if models == nil || !models.Available() {
		writeJSONResponse(w, http.StatusOK, ModelListResponse{Available: false, Models: []ModelInfo{}})
		return
	}
	res, err := models.List()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSONResponse(w, http.StatusOK, res)
}

func activateWithRollback(state *StateStore, models *ModelStore, activator ModelActivator, prevPath, prevName, newPath, newName string) (string, error) {
	state.SetStatus("loading", "Загружаю модель "+newName+"…")
	if activator == nil {
		_ = models.SetActive(newName)
		state.SetModel(newName, newName, true)
		state.SetStatus("idle", "Жду задание")
		return newName, nil
	}
	displayName, err := activator.ActivateModel(newPath, newName)
	if err != nil {
		// Try restoring the previous model so Xbox stays usable.
		if prevPath != "" && prevPath != newPath {
			if prevDisp, rerr := activator.ActivateModel(prevPath, prevName); rerr == nil {
				_ = models.SetActive(prevName)
				state.SetModel(prevDisp, prevName, true)
				state.SetStatus("idle", "Жду задание")
				return "", fmt.Errorf("не удалось загрузить %s (%v); возвращена модель %s", newName, err, prevName)
			}
		}
		_ = models.ClearActive()
		state.SetNeedsModel()
		return "", err
	}
	_ = models.SetActive(newName)
	if displayName == "" {
		displayName = newName
	}
	state.SetModel(displayName, newName, true)
	state.SetStatus("idle", "Жду задание")
	return displayName, nil
}

func handleModelUpload(w http.ResponseWriter, r *http.Request, active chan struct{}, state *StateStore, models *ModelStore, activator ModelActivator, rawName string) {
	if models == nil || !models.Available() {
		http.Error(w, "хранилище моделей не настроено на этом сервере", http.StatusNotImplemented)
		return
	}
	name, err := ValidateModelName(rawName)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	select {
	case active <- struct{}{}:
		defer func() { <-active }()
	default:
		http.Error(w, "Модель уже занята другим заданием", http.StatusTooManyRequests)
		return
	}

	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(20 * time.Minute))
	_ = rc.SetWriteDeadline(time.Now().Add(20 * time.Minute))

	prevName := models.ActiveName()
	activate := !strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Model-Activate")), "false")
	// On Xbox, filenames differing only by case can refer to the same file.
	if !activate && strings.EqualFold(name, prevName) {
		http.Error(w, "нельзя заменить активную модель с --no-activate, укажите другое имя через --name", http.StatusConflict)
		return
	}
	var prevPath string
	if prevName != "" {
		prevPath, _, _ = models.PathFor(prevName)
	}
	prevSnap := state.Snapshot()
	limit := ModelLimitBytes(prevSnap.MemoryLimitMiB)
	if r.ContentLength > limit {
		http.Error(w, modelSizeError(limit).Error(), http.StatusRequestEntityTooLarge)
		return
	}
	restoreStateOnErr := func() {
		if prevSnap.ModelLoaded {
			state.SetModel(prevSnap.Model, prevSnap.ActiveModelFile, true)
			state.SetStatus("idle", "Жду задание")
		} else {
			state.SetNeedsModel()
		}
	}

	state.ResetUploadProgress(name)
	expectedSHA := r.Header.Get("X-Model-SHA256")
	limitedBody := http.MaxBytesReader(w, r.Body, limit)

	staged, err := models.StageStream(name, limitedBody, expectedSHA, r.ContentLength, func(written, total int64) {
		state.SetUploadProgress(name, written, total)
	})
	if err != nil {
		restoreStateOnErr()
		status := http.StatusBadRequest
		if errors.Is(err, ErrModelTooBig) || strings.Contains(err.Error(), "request body too large") {
			status = http.StatusRequestEntityTooLarge
			err = modelSizeError(limit)
		}
		http.Error(w, err.Error(), status)
		return
	}
	defer staged.Discard()

	if activate {
		// Validate & load from staged temp path BEFORE replacing any existing file
		// with the same name so rollback can cleanly restore the untouched original.
		state.SetStatus("loading", "Загружаю модель "+name+"…")
		displayName := name
		// Activation changes the live model before the rename. On either failure
		// restore the engine as well as the dashboard.
		rollback := func(cause error, status int) {
			if activator == nil {
				restoreStateOnErr()
			} else {
				activator.UnloadModel()
				if prevPath != "" {
					if prevDisp, err := activator.ActivateModel(prevPath, prevName); err == nil {
						state.SetModel(prevDisp, prevName, true)
						state.SetStatus("idle", "Жду задание")
						http.Error(w, fmt.Sprintf("%v — возвращена модель %s", cause, prevName), status)
						return
					}
				}
				_ = models.ClearActive()
				state.SetNeedsModel()
			}
			http.Error(w, cause.Error(), status)
		}
		if activator != nil {
			displayName, err = activator.ActivateModel(staged.TempPath, name)
			if err != nil {
				rollback(fmt.Errorf("не удалось загрузить %s (%w)", name, err), http.StatusUnprocessableEntity)
				return
			}
		}
		info, _, cerr := staged.Commit()
		if cerr != nil {
			rollback(cerr, http.StatusInternalServerError)
			return
		}
		_ = models.SetActive(name)
		if displayName == "" {
			displayName = name
		}
		state.SetModel(displayName, name, true)
		state.SetStatus("idle", "Жду задание")
		info.Active = true
		writeJSONResponse(w, http.StatusOK, info)
		return
	}

	info, _, cerr := staged.Commit()
	if cerr != nil {
		restoreStateOnErr()
		http.Error(w, cerr.Error(), http.StatusInternalServerError)
		return
	}
	restoreStateOnErr()
	writeJSONResponse(w, http.StatusOK, info)
}

func handleModelSelect(w http.ResponseWriter, r *http.Request, active chan struct{}, state *StateStore, models *ModelStore, activator ModelActivator) {
	if models == nil || !models.Available() {
		http.Error(w, "хранилище моделей не настроено на этом сервере", http.StatusNotImplemented)
		return
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxPairBytes))
	if err != nil {
		http.Error(w, "запрос слишком большой", http.StatusRequestEntityTooLarge)
		return
	}
	var req modelSelectRequest
	if err := json.Unmarshal(data, &req); err != nil {
		http.Error(w, "некорректный JSON", http.StatusBadRequest)
		return
	}
	newPath, info, err := models.PathFor(req.Name)
	if err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	select {
	case active <- struct{}{}:
		defer func() { <-active }()
	default:
		http.Error(w, "Модель уже занята другим заданием", http.StatusTooManyRequests)
		return
	}

	limit := ModelLimitBytes(state.Status().MemoryLimitMiB)
	if info.SizeBytes > limit {
		http.Error(w, modelSizeError(limit).Error(), http.StatusRequestEntityTooLarge)
		return
	}
	prevName := models.ActiveName()
	var prevPath string
	if prevName != "" {
		prevPath, _, _ = models.PathFor(prevName)
	}
	if _, err := activateWithRollback(state, models, activator, prevPath, prevName, newPath, info.Name); err != nil {
		http.Error(w, err.Error(), http.StatusUnprocessableEntity)
		return
	}
	info.Active = true
	writeJSONResponse(w, http.StatusOK, info)
}

func handleModelDelete(w http.ResponseWriter, active chan struct{}, state *StateStore, models *ModelStore, activator ModelActivator, rawName string) {
	if models == nil || !models.Available() {
		http.Error(w, "хранилище моделей не настроено на этом сервере", http.StatusNotImplemented)
		return
	}
	name, err := ValidateModelName(rawName)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	select {
	case active <- struct{}{}:
		defer func() { <-active }()
	default:
		http.Error(w, "Модель уже занята другим заданием", http.StatusTooManyRequests)
		return
	}

	isActive := models.ActiveName() == name
	if isActive && activator != nil {
		activator.UnloadModel()
	}
	wasActive, err := models.Delete(name)
	if err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	if wasActive || isActive {
		state.SetNeedsModel()
	}
	writeJSONResponse(w, http.StatusOK, map[string]any{"deleted": name, "was_active": wasActive || isActive})
}

func handlePairStart(w http.ResponseWriter, r *http.Request, clientIP string, trust *TrustStore) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxPairBytes))
	if err != nil {
		http.Error(w, "запрос сопряжения слишком большой", http.StatusRequestEntityTooLarge)
		return
	}
	var req pairStartRequest
	if err := json.Unmarshal(data, &req); err != nil {
		http.Error(w, "некорректный JSON сопряжения", http.StatusBadRequest)
		return
	}
	pairID, serverNonce, sas, exp, err := trust.StartPairing(req.ClientName, clientIP, req.ClientNonce, req.PollSecret)
	if err != nil {
		status := http.StatusBadRequest
		if strings.Contains(err.Error(), "уже открыт") || strings.Contains(err.Error(), "слишком частые") {
			status = http.StatusTooManyRequests
		}
		http.Error(w, err.Error(), status)
		return
	}
	writeJSONResponse(w, http.StatusOK, pairStartResponse{
		PairID:       pairID,
		ServerNonce:  serverNonce,
		SAS:          sas,
		ExpiresInSec: exp,
	})
}

func handlePairPoll(w http.ResponseWriter, r *http.Request, trust *TrustStore, state *StateStore) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxPairBytes))
	if err != nil {
		http.Error(w, "запрос слишком большой", http.StatusRequestEntityTooLarge)
		return
	}
	var req pairPollRequest
	if err := json.Unmarshal(data, &req); err != nil {
		http.Error(w, "некорректный JSON", http.StatusBadRequest)
		return
	}
	status, devID, tok, err := trust.PollPairing(req.PairID, req.PollSecret)
	if err != nil {
		http.Error(w, err.Error(), http.StatusUnauthorized)
		return
	}
	if status == "approved" {
		state.MarkConnected("")
	}
	writeJSONResponse(w, http.StatusOK, pairPollResponse{
		Status:   status,
		DeviceID: devID,
		Token:    tok,
	})
}

func handleRevoke(w http.ResponseWriter, r *http.Request, trust *TrustStore, state *StateStore, callerDeviceID string) {
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxPairBytes))
	if err != nil {
		http.Error(w, "запрос слишком большой", http.StatusRequestEntityTooLarge)
		return
	}
	var req revokeRequest
	if len(strings.TrimSpace(string(data))) > 0 {
		if err := json.Unmarshal(data, &req); err != nil {
			http.Error(w, "некорректный JSON", http.StatusBadRequest)
			return
		}
	}
	targetID := strings.TrimSpace(req.DeviceID)
	if targetID == "" {
		targetID = callerDeviceID
	}
	if targetID == "" {
		http.Error(w, "укажите device_id или используйте --all", http.StatusBadRequest)
		return
	}
	removed, err := trust.RevokeDevice(targetID)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if !removed {
		http.Error(w, "устройство не найдено", http.StatusNotFound)
		return
	}
	if trust.TrustedCount() == 0 {
		state.ResetConnection()
	}
	writeJSONResponse(w, http.StatusOK, map[string]any{"revoked": 1, "device_id": targetID})
}

func handleRuby(w http.ResponseWriter, r *http.Request, active chan struct{}, state *StateStore, generate StreamGenerate, clientName string, streamMode bool) {
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxBytes))
	if err != nil {
		http.Error(w, fmt.Sprintf("Максимум %d байт", MaxBytes), http.StatusRequestEntityTooLarge)
		return
	}
	task := strings.TrimSpace(string(data))
	if task == "" || !utf8.Valid(data) || strings.Contains(task, "<|") || strings.ContainsRune(task, 0) {
		http.Error(w, "Нужно задание в UTF-8 без служебных токенов", http.StatusBadRequest)
		return
	}
	select {
	case active <- struct{}{}:
		defer func() { <-active }()
	default:
		http.Error(w, "Модель уже выполняет другое задание", http.StatusTooManyRequests)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), timeout)
	defer cancel()

	taskID := state.StartTask(task, clientName)

	if !streamMode {
		var buf strings.Builder
		stats, err := generate(ctx, task, func(delta string, tokens int) error {
			if delta != "" {
				buf.WriteString(delta)
			}
			state.AppendDelta(delta, tokens)
			return nil
		})
		canceled := errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || r.Context().Err() != nil
		if errors.Is(err, ErrNoModel) {
			state.SetNeedsModel()
			http.Error(w, err.Error(), http.StatusServiceUnavailable)
			return
		}
		state.FinishTask(stats.Tokens, err, canceled)
		if err != nil {
			status := http.StatusInternalServerError
			if errors.Is(err, ErrTooLong) || errors.Is(err, ErrIncomplete) {
				status = http.StatusUnprocessableEntity
			}
			http.Error(w, err.Error(), status)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		fmt.Fprintln(w, buf.String())
		return
	}

	w.Header().Set("Content-Type", "application/x-ndjson; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)

	flusher, _ := w.(http.Flusher)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	writeEvent := func(ev StreamEvent) error {
		if err := enc.Encode(ev); err != nil {
			return err
		}
		if flusher != nil {
			flusher.Flush()
		}
		return nil
	}

	if err := writeEvent(StreamEvent{Type: "start", TaskID: taskID}); err != nil {
		state.FinishTask(0, err, true)
		return
	}

	var writeFailed bool
	stats, err := generate(ctx, task, func(delta string, tokens int) error {
		state.AppendDelta(delta, tokens)
		if delta == "" {
			return nil
		}
		if werr := writeEvent(StreamEvent{Type: "delta", Text: delta, Tokens: tokens}); werr != nil {
			writeFailed = true
			return werr
		}
		return nil
	})
	canceled := writeFailed || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || r.Context().Err() != nil
	var finalStats StreamStats
	if errors.Is(err, ErrNoModel) {
		state.SetNeedsModel()
	} else {
		finalStats = state.FinishTask(stats.Tokens, err, canceled)
	}
	if writeFailed {
		return
	}
	if err != nil {
		_ = writeEvent(StreamEvent{
			Type:    "error",
			Code:    errorCode(err),
			Message: err.Error(),
		})
		return
	}
	_ = writeEvent(StreamEvent{
		Type:      "done",
		Tokens:    finalStats.Tokens,
		ElapsedMS: finalStats.ElapsedMS,
		TokPerSec: finalStats.TokPerSec,
	})
}

// Serve binds one private interface only (legacy signature preserved).
func Serve(ip, port string, generate Generate, ready func(string, string)) error {
	return ServeStream(ip, port, wrapGenerate(generate), ServerOptions{OnReady: ready})
}

// ServeStream binds one private IPv4 interface with TLS 1.3, persistent identity
// (when StateDir is set), live streaming, and Xbox-confirmed device pairing.
func ServeStream(ip, port string, generate StreamGenerate, opts ServerOptions) error {
	if !local(ip) {
		return errors.New("нужен локальный IPv4")
	}
	cert, key, err := LoadOrCreateIdentity(opts.StateDir)
	if err != nil {
		return err
	}
	trust, err := NewTrustStore(opts.StateDir, cert.Certificate[0], key[16:])
	if err != nil {
		return err
	}
	state := opts.State
	if state == nil {
		state = NewStateStore()
	}
	state.AttachTrust(trust)
	if opts.OnTrust != nil {
		opts.OnTrust(trust)
	}

	ln, err := net.Listen("tcp4", net.JoinHostPort(ip, port))
	if err != nil {
		return err
	}
	defer ln.Close()

	models := opts.Models
	if models == nil && opts.StateDir != "" {
		models, err = NewModelStore(opts.StateDir)
		if err != nil {
			return err
		}
	}

	server := &http.Server{
		Handler:           NewHandlerWithModels(trust, state, models, opts.ModelActivator, generate),
		ReadHeaderTimeout: 10 * time.Second,
		WriteTimeout:      0,
		IdleTimeout:       15 * time.Second,
		MaxHeaderBytes:    8192,
	}
	addr := ln.Addr().String()
	state.SetReady(addr, key)
	if opts.OnReady != nil {
		opts.OnReady(addr, key)
	}
	return server.Serve(tls.NewListener(ln, &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
	}))
}
