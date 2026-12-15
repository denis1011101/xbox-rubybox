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
	MaxBytes        = 4096
	MaxPairBytes    = 1024
	MaxResponseSize = 65536
	timeout         = 5 * time.Minute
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
	StateDir string
	State    *StateStore
	OnTrust  func(*TrustStore)
	OnReady  func(addr, key string)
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

// NewHandler creates the full RubyBox HTTP handler supporting legacy POST /ruby,
// streaming POST /ruby/stream, GET /status, pairing confirmation, and device revocation.
func NewHandler(trust *TrustStore, state *StateStore, generate StreamGenerate) http.Handler {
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
		http.Error(w, "Максимум 4096 байт", http.StatusRequestEntityTooLarge)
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
	finalStats := state.FinishTask(stats.Tokens, err, canceled)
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

	server := &http.Server{
		Handler:        NewHandler(trust, state, generate),
		ReadTimeout:    10 * time.Second,
		WriteTimeout:   timeout + 20*time.Second,
		IdleTimeout:    15 * time.Second,
		MaxHeaderBytes: 8192,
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
