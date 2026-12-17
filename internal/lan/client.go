package lan

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base32"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// AuthConfig configures TLS 1.3 certificate pinning and Bearer authentication.
// Either (CertSHA256 + Token) for a paired trusted PC or Key (32-char Base32
// RUBYBOX_KEY from TV) must be provided. Unpinned connections are rejected.
type AuthConfig struct {
	Address    string
	CertSHA256 string
	Token      string
	Key        string
}

func (c AuthConfig) validated() (address, bearer string, verify func(tls.ConnectionState) error, err error) {
	ip, _, err := net.SplitHostPort(c.Address)
	if err != nil || !local(ip) {
		return "", "", nil, errors.New("укажите локальный IPv4 консоли")
	}

	if strings.TrimSpace(c.Token) != "" || strings.TrimSpace(c.CertSHA256) != "" {
		fp := strings.ToLower(strings.TrimSpace(c.CertSHA256))
		if len(fp) != 64 {
			return "", "", nil, errors.New("некорректный SHA-256 отпечаток сертификата Xbox")
		}
		if _, decErr := hex.DecodeString(fp); decErr != nil {
			return "", "", nil, errors.New("некорректный SHA-256 отпечаток сертификата Xbox")
		}
		tok := strings.TrimSpace(c.Token)
		if tok == "" {
			return "", "", nil, errors.New("отсутствует токен доверенного ПК — выполните xbox pair")
		}
		return c.Address, tok, func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) != 1 {
				return errors.New("сертификат Xbox не прошёл проверку")
			}
			got := CertSHA256Hex(cs.PeerCertificates[0].Raw)
			if subtle.ConstantTimeCompare([]byte(got), []byte(fp)) != 1 {
				return errors.New("сертификат Xbox изменился и не совпадает с доверенным отпечатком")
			}
			return nil
		}, nil
	}

	key := strings.ToUpper(strings.TrimSpace(c.Key))
	if _, err := base32.StdEncoding.DecodeString(key); err != nil || len(key) != 32 || strings.ContainsAny(key, "=\r\n") {
		return "", "", nil, errors.New("нужен 32-значный RUBYBOX_KEY с экрана приложения")
	}
	wantPin := key[:16]
	return c.Address, key[16:], func(cs tls.ConnectionState) error {
		if len(cs.PeerCertificates) != 1 || pin(cs.PeerCertificates[0].Raw) != wantPin {
			return errors.New("сертификат не соответствует ключу на экране Xbox")
		}
		return nil
	}, nil
}

func newPinnedClient(verify func(tls.ConnectionState) error, clientTimeout time.Duration) *http.Client {
	return &http.Client{
		Timeout:       clientTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{
			DisableKeepAlives: true,
			TLSClientConfig: &tls.Config{
				// Self-signed Xbox certificate is verified strictly via VerifyConnection pin.
				InsecureSkipVerify: true,
				MinVersion:         tls.VersionTLS13,
				VerifyConnection:   verify,
			},
		},
	}
}

// Ask sends a task to legacy POST /ruby and returns the complete Ruby response.
func Ask(ctx context.Context, address, key, task string) (string, error) {
	cfg := AuthConfig{Address: address, Key: key}
	addr, bearer, verify, err := cfg.validated()
	if err != nil {
		return "", err
	}
	if len(task) > MaxBytes {
		return "", ErrTooLong
	}
	client := newPinnedClient(verify, timeout+30*time.Second)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+addr+"/ruby", strings.NewReader(task))
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+bearer)
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, MaxResponseSize+1))
	if err != nil {
		return "", err
	}
	if len(data) > MaxResponseSize {
		return "", errors.New("слишком большой ответ")
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("%s: %s", resp.Status, strings.TrimSpace(string(data)))
	}
	return string(data), nil
}

// AskStream sends a task to POST /ruby/stream, delivers each UTF-8 Ruby delta
// to onDelta as it arrives, and verifies clean completion via the terminal
// "done" event so abrupt disconnects or truncated streams are never treated as valid.
func AskStream(ctx context.Context, cfg AuthConfig, task string, onDelta func(string) error) (StreamStats, error) {
	addr, bearer, verify, err := cfg.validated()
	if err != nil {
		return StreamStats{}, err
	}
	if len(task) > MaxBytes {
		return StreamStats{}, ErrTooLong
	}
	client := newPinnedClient(verify, timeout+30*time.Second)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+addr+"/ruby/stream", strings.NewReader(task))
	if err != nil {
		return StreamStats{}, err
	}
	req.Header.Set("Authorization", "Bearer "+bearer)
	req.Header.Set("Accept", "application/x-ndjson")

	resp, err := client.Do(req)
	if err != nil {
		return StreamStats{}, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		data, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return StreamStats{}, fmt.Errorf("%s: %s", resp.Status, strings.TrimSpace(string(data)))
	}

	scanner := bufio.NewScanner(io.LimitReader(resp.Body, MaxResponseSize*4))
	scanner.Buffer(make([]byte, 0, 8192), MaxResponseSize)

	var totalBytes int
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var ev StreamEvent
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			return StreamStats{}, fmt.Errorf("повреждённый поток ответа: %w", err)
		}
		switch ev.Type {
		case "start":
			continue
		case "delta":
			totalBytes += len(ev.Text)
			if totalBytes > MaxResponseSize {
				return StreamStats{}, errors.New("слишком большой ответ")
			}
			if onDelta != nil && ev.Text != "" {
				if err := onDelta(ev.Text); err != nil {
					return StreamStats{}, err
				}
			}
		case "done":
			return StreamStats{
				Tokens:    ev.Tokens,
				ElapsedMS: ev.ElapsedMS,
				TokPerSec: ev.TokPerSec,
			}, nil
		case "error":
			switch ev.Code {
			case "no_model":
				return StreamStats{}, ErrNoModel
			case "too_long":
				return StreamStats{}, ErrTooLong
			case "incomplete":
				return StreamStats{}, ErrIncomplete
			case "canceled":
				return StreamStats{}, context.Canceled
			default:
				if ev.Message != "" {
					return StreamStats{}, errors.New(ev.Message)
				}
				return StreamStats{}, errors.New("ошибка генерации на Xbox")
			}
		}
	}

	if err := scanner.Err(); err != nil {
		if ctx.Err() != nil {
			return StreamStats{}, ctx.Err()
		}
		return StreamStats{}, fmt.Errorf("соединение прервано до завершения ответа: %w", err)
	}
	if ctx.Err() != nil {
		return StreamStats{}, ctx.Err()
	}
	return StreamStats{}, errors.New("соединение прервано до завершения ответа")
}

// FetchStatus queries GET /status on the authenticated Xbox server.
func FetchStatus(ctx context.Context, cfg AuthConfig) (StatusResponse, error) {
	addr, bearer, verify, err := cfg.validated()
	if err != nil {
		return StatusResponse{}, err
	}
	client := newPinnedClient(verify, 10*time.Second)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+addr+"/status", nil)
	if err != nil {
		return StatusResponse{}, err
	}
	req.Header.Set("Authorization", "Bearer "+bearer)
	resp, err := client.Do(req)
	if err != nil {
		return StatusResponse{}, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, MaxResponseSize*2))
	if err != nil {
		return StatusResponse{}, err
	}
	if resp.StatusCode != http.StatusOK {
		return StatusResponse{}, fmt.Errorf("%s: %s", resp.Status, strings.TrimSpace(string(data)))
	}
	var out StatusResponse
	if err := json.Unmarshal(data, &out); err != nil {
		return StatusResponse{}, err
	}
	return out, nil
}

// ListDevices queries GET /devices on the authenticated Xbox server.
func ListDevices(ctx context.Context, cfg AuthConfig) ([]PublicDevice, error) {
	addr, bearer, verify, err := cfg.validated()
	if err != nil {
		return nil, err
	}
	client := newPinnedClient(verify, 10*time.Second)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+addr+"/devices", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+bearer)
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 32768))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: %s", resp.Status, strings.TrimSpace(string(data)))
	}
	var wrap struct {
		Devices []PublicDevice `json:"devices"`
	}
	if err := json.Unmarshal(data, &wrap); err != nil {
		return nil, err
	}
	return wrap.Devices, nil
}

// RevokeDevice revokes either a single device (or caller's own device when
// deviceID is empty) or all trusted devices when all is true.
func RevokeDevice(ctx context.Context, cfg AuthConfig, deviceID string, all bool) (int, error) {
	addr, bearer, verify, err := cfg.validated()
	if err != nil {
		return 0, err
	}
	client := newPinnedClient(verify, 10*time.Second)
	path := "/devices/revoke"
	var body io.Reader
	if all {
		path = "/devices/revoke-all"
	} else {
		payload, _ := json.Marshal(revokeRequest{DeviceID: deviceID})
		body = bytes.NewReader(payload)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+addr+path, body)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", "Bearer "+bearer)
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 8192))
	if err != nil {
		return 0, err
	}
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("%s: %s", resp.Status, strings.TrimSpace(string(data)))
	}
	var out struct {
		Revoked int `json:"revoked"`
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return 0, err
	}
	return out.Revoked, nil
}

// PairSession represents an active pairing handshake bound to the exact Xbox
// TLS 1.3 leaf certificate received during StartPair.
type PairSession struct {
	Address      string
	PairID       string
	SAS          string
	CertSHA256   string
	ExpiresInSec int
	pollSecret   string
	certDER      []byte
}

// PairResult is returned by PairSession.Poll.
type PairResult struct {
	Status   string // "pending", "approved", "denied", "expired"
	DeviceID string
	Token    string
}

// StartPair initiates pairing with Xbox, captures its TLS 1.3 certificate, and
// independently verifies the TLS-bound 6-digit SAS code before showing it to the user.
func StartPair(ctx context.Context, address, clientName string) (*PairSession, error) {
	ip, _, err := net.SplitHostPort(address)
	if err != nil || !local(ip) {
		return nil, errors.New("укажите локальный IPv4 консоли")
	}
	clientNonce, err := randomHex(16)
	if err != nil {
		return nil, err
	}
	pollSecret, err := randomHex(24)
	if err != nil {
		return nil, err
	}

	var capturedDER []byte
	client := newPinnedClient(func(cs tls.ConnectionState) error {
		if len(cs.PeerCertificates) != 1 {
			return errors.New("ожидался один сертификат Xbox")
		}
		capturedDER = append([]byte(nil), cs.PeerCertificates[0].Raw...)
		return nil
	}, 10*time.Second)

	payload, _ := json.Marshal(pairStartRequest{
		ClientName:  SanitizeClientName(clientName),
		ClientNonce: clientNonce,
		PollSecret:  pollSecret,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+address+"/pair/start", bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: %s", resp.Status, strings.TrimSpace(string(data)))
	}
	var out pairStartResponse
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, err
	}
	if len(capturedDER) == 0 {
		return nil, errors.New("не получен сертификат Xbox")
	}
	expectedSAS := ComputeSAS(capturedDER, clientNonce, out.ServerNonce)
	if subtle.ConstantTimeCompare([]byte(expectedSAS), []byte(out.SAS)) != 1 {
		return nil, errors.New("код подтверждения не совпадает с сертификатом Xbox (возможен перехват)")
	}
	return &PairSession{
		Address:      address,
		PairID:       out.PairID,
		SAS:          expectedSAS,
		CertSHA256:   CertSHA256Hex(capturedDER),
		ExpiresInSec: out.ExpiresInSec,
		pollSecret:   pollSecret,
		certDER:      capturedDER,
	}, nil
}

// Poll checks whether the user approved or rejected the pairing on Xbox.
// Every poll strictly pins the exact certificate captured in StartPair.
func (p *PairSession) Poll(ctx context.Context) (PairResult, error) {
	wantFP := p.CertSHA256
	client := newPinnedClient(func(cs tls.ConnectionState) error {
		if len(cs.PeerCertificates) != 1 || subtle.ConstantTimeCompare([]byte(CertSHA256Hex(cs.PeerCertificates[0].Raw)), []byte(wantFP)) != 1 {
			return errors.New("сертификат Xbox изменился во время сопряжения")
		}
		return nil
	}, 10*time.Second)

	payload, _ := json.Marshal(pairPollRequest{
		PairID:     p.PairID,
		PollSecret: p.pollSecret,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+p.Address+"/pair/poll", bytes.NewReader(payload))
	if err != nil {
		return PairResult{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return PairResult{}, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return PairResult{}, err
	}
	if resp.StatusCode != http.StatusOK {
		return PairResult{}, fmt.Errorf("%s: %s", resp.Status, strings.TrimSpace(string(data)))
	}
	var out pairPollResponse
	if err := json.Unmarshal(data, &out); err != nil {
		return PairResult{}, err
	}
	return PairResult{
		Status:   out.Status,
		DeviceID: out.DeviceID,
		Token:    out.Token,
	}, nil
}

// ListModels queries GET /models on the authenticated Xbox server.
func ListModels(ctx context.Context, cfg AuthConfig) (ModelListResponse, error) {
	addr, bearer, verify, err := cfg.validated()
	if err != nil {
		return ModelListResponse{}, err
	}
	client := newPinnedClient(verify, 10*time.Second)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+addr+"/models", nil)
	if err != nil {
		return ModelListResponse{}, err
	}
	req.Header.Set("Authorization", "Bearer "+bearer)
	resp, err := client.Do(req)
	if err != nil {
		return ModelListResponse{}, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 65536))
	if err != nil {
		return ModelListResponse{}, err
	}
	if resp.StatusCode != http.StatusOK {
		return ModelListResponse{}, fmt.Errorf("%s: %s", resp.Status, strings.TrimSpace(string(data)))
	}
	var out ModelListResponse
	if err := json.Unmarshal(data, &out); err != nil {
		return ModelListResponse{}, err
	}
	return out, nil
}

type progressReader struct {
	r          io.Reader
	total      int64
	read       int64
	onProgress func(sent, total int64)
}

func (p *progressReader) Read(b []byte) (int, error) {
	n, err := p.r.Read(b)
	if n > 0 {
		p.read += int64(n)
		if p.onProgress != nil {
			p.onProgress(p.read, p.total)
		}
	}
	return n, err
}

// UploadModel verifies a local GGUF file, computes its SHA-256, and streams it
// over pinned TLS 1.3 to PUT /models/<remoteName> on Xbox.
func UploadModel(ctx context.Context, cfg AuthConfig, localPath, remoteName string, activate bool, onProgress func(sent, total int64)) (ModelInfo, error) {
	addr, bearer, verify, err := cfg.validated()
	if err != nil {
		return ModelInfo{}, err
	}
	if remoteName == "" {
		remoteName = filepath.Base(localPath)
	}
	cleanName, err := ValidateModelName(remoteName)
	if err != nil {
		return ModelInfo{}, err
	}
	fi, err := os.Stat(localPath)
	if err != nil {
		return ModelInfo{}, err
	}
	if fi.IsDir() || fi.Size() < minModelBytes {
		return ModelInfo{}, ErrInvalidModel
	}
	if fi.Size() > MaxModelBytes {
		return ModelInfo{}, ErrModelTooBig
	}

	// Older servers only supported the original 850 MiB limit.
	if fi.Size() > AppModelBytes {
		st, err := FetchStatus(ctx, cfg)
		if err != nil {
			return ModelInfo{}, err
		}
		if st.MaxModelMiB == 0 {
			return ModelInfo{}, errors.New("для больших моделей обновите RubyBox до 0.4.0.0 и включите Game")
		}
		if fi.Size() > st.MaxModelMiB<<20 {
			return ModelInfo{}, modelSizeError(st.MaxModelMiB << 20)
		}
	}
	// Verify GGUF magic header and compute SHA-256 locally before uploading.
	f, err := os.Open(localPath)
	if err != nil {
		return ModelInfo{}, err
	}
	var magic [4]byte
	if _, err := io.ReadFull(f, magic[:]); err != nil || string(magic[:]) != "GGUF" {
		_ = f.Close()
		return ModelInfo{}, ErrInvalidModel
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		_ = f.Close()
		return ModelInfo{}, err
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		_ = f.Close()
		return ModelInfo{}, err
	}
	sumHex := hex.EncodeToString(h.Sum(nil))
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		_ = f.Close()
		return ModelInfo{}, err
	}
	defer f.Close()

	client := newPinnedClient(verify, 25*time.Minute)
	body := &progressReader{r: f, total: fi.Size(), onProgress: onProgress}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, "https://"+addr+"/models/"+cleanName, body)
	if err != nil {
		return ModelInfo{}, err
	}
	req.ContentLength = fi.Size()
	req.Header.Set("Authorization", "Bearer "+bearer)
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("X-Model-SHA256", sumHex)
	if !activate {
		req.Header.Set("X-Model-Activate", "false")
	}

	resp, err := client.Do(req)
	if err != nil {
		return ModelInfo{}, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 16384))
	if err != nil {
		return ModelInfo{}, err
	}
	if resp.StatusCode != http.StatusOK {
		return ModelInfo{}, fmt.Errorf("%s: %s", resp.Status, strings.TrimSpace(string(data)))
	}
	var out ModelInfo
	if err := json.Unmarshal(data, &out); err != nil {
		return ModelInfo{}, err
	}
	return out, nil
}

// SelectModel activates an already-stored GGUF model on Xbox.
func SelectModel(ctx context.Context, cfg AuthConfig, name string) (ModelInfo, error) {
	addr, bearer, verify, err := cfg.validated()
	if err != nil {
		return ModelInfo{}, err
	}
	cleanName, err := ValidateModelName(name)
	if err != nil {
		return ModelInfo{}, err
	}
	client := newPinnedClient(verify, 5*time.Minute)
	payload, _ := json.Marshal(modelSelectRequest{Name: cleanName})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+addr+"/models/select", bytes.NewReader(payload))
	if err != nil {
		return ModelInfo{}, err
	}
	req.Header.Set("Authorization", "Bearer "+bearer)
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return ModelInfo{}, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 16384))
	if err != nil {
		return ModelInfo{}, err
	}
	if resp.StatusCode != http.StatusOK {
		return ModelInfo{}, fmt.Errorf("%s: %s", resp.Status, strings.TrimSpace(string(data)))
	}
	var out ModelInfo
	if err := json.Unmarshal(data, &out); err != nil {
		return ModelInfo{}, err
	}
	return out, nil
}

// DeleteModel removes a stored GGUF model from Xbox LocalFolder.
func DeleteModel(ctx context.Context, cfg AuthConfig, name string) error {
	addr, bearer, verify, err := cfg.validated()
	if err != nil {
		return err
	}
	cleanName, err := ValidateModelName(name)
	if err != nil {
		return err
	}
	client := newPinnedClient(verify, 30*time.Second)
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, "https://"+addr+"/models/"+cleanName, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+bearer)
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 8192))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: %s", resp.Status, strings.TrimSpace(string(data)))
	}
	return nil
}
