package lan

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	Version        = "0.3.0.0"
	ModelName      = "Qwen2.5-Coder-0.5B-Instruct Q4_K_M"
	PairTTL        = 90 * time.Second
	MaxTrusted     = 16
	MaxClientName  = 64
	DeviceTokenPfx = "rbx1_"
)

// TrustedDevice is persisted on the Xbox server with only the SHA-256 hash of
// the client's bearer token.
type TrustedDevice struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	IP        string    `json:"ip"`
	TokenHash string    `json:"token_hash"`
	PairedAt  time.Time `json:"paired_at"`
	LastSeen  time.Time `json:"last_seen"`
}

// PublicDevice is the safe representation returned by GET /devices.
type PublicDevice struct {
	ID       string    `json:"id"`
	Name     string    `json:"name"`
	IP       string    `json:"ip"`
	PairedAt time.Time `json:"paired_at"`
	LastSeen time.Time `json:"last_seen"`
}

// PendingPairView describes an active pairing confirmation request shown on TV.
type PendingPairView struct {
	ID           string `json:"id"`
	ClientName   string `json:"client_name"`
	ClientIP     string `json:"client_ip"`
	SAS          string `json:"sas"`
	RemainingSec int    `json:"remaining_sec"`
}

type pendingPair struct {
	ID             string
	ClientName     string
	ClientIP       string
	ClientNonce    string
	ServerNonce    string
	SAS            string
	PollSecretHash string
	Status         string // "pending", "approved", "denied", "expired"
	CreatedAt      time.Time
	ExpiresAt      time.Time
	IssuedDeviceID string
	IssuedToken    string
}

type trustedFile struct {
	Devices []TrustedDevice `json:"devices"`
}

// CertSHA256Hex returns the full lowercase 64-char hex SHA-256 of DER bytes.
func CertSHA256Hex(der []byte) string {
	h := sha256.Sum256(der)
	return hex.EncodeToString(h[:])
}

// FormatFingerprint formats a 64-char hex SHA-256 into compact uppercase groups.
func FormatFingerprint(sha256Hex string) string {
	s := strings.ToUpper(strings.TrimSpace(sha256Hex))
	if len(s) > 16 {
		s = s[:16]
	}
	var out []string
	for i := 0; i < len(s); i += 4 {
		end := min(i+4, len(s))
		out = append(out, s[i:end])
	}
	return strings.Join(out, "-")
}

// ComputeSAS derives a 6-digit Short Authentication String bound to the server
// TLS certificate DER and both pairing nonces. A MITM presenting a different
// certificate produces a different SAS on the client than on the Xbox TV.
func ComputeSAS(certDER []byte, clientNonce, serverNonce string) string {
	h := sha256.New()
	h.Write([]byte("rubybox-pair-v1\x00"))
	h.Write(certDER)
	h.Write([]byte{0})
	h.Write([]byte(clientNonce))
	h.Write([]byte{0})
	h.Write([]byte(serverNonce))
	sum := h.Sum(nil)
	n := binary.BigEndian.Uint32(sum[:4]) % 1000000
	return fmt.Sprintf("%03d-%03d", n/1000, n%1000)
}

func sha256HexString(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

func randomHex(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func randomSessionSecret() (string, error) {
	var secret [10]byte
	if _, err := rand.Read(secret[:]); err != nil {
		return "", err
	}
	return base32.StdEncoding.EncodeToString(secret[:]), nil
}

func randomDeviceToken() (string, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return DeviceTokenPfx + base64.RawURLEncoding.EncodeToString(raw[:]), nil
}

// LoadOrCreateIdentity returns a persistent self-signed ECDSA P-256 TLS
// certificate when stateDir is non-empty, or an ephemeral certificate when
// stateDir is empty, along with a fresh 32-char RUBYBOX_KEY pairing string.
func LoadOrCreateIdentity(stateDir string) (tls.Certificate, string, error) {
	if stateDir != "" {
		cert, err := loadPersistedCert(stateDir)
		if err == nil {
			secret, serr := randomSessionSecret()
			if serr != nil {
				return tls.Certificate{}, "", serr
			}
			return cert, pin(cert.Certificate[0]) + secret, nil
		}
	}
	cert, key, err := generatePersistentIdentity(stateDir)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	return cert, key, nil
}

func loadPersistedCert(stateDir string) (tls.Certificate, error) {
	certPath := filepath.Join(stateDir, "server-cert.pem")
	keyPath := filepath.Join(stateDir, "server-key.pem")
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return tls.Certificate{}, err
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return tls.Certificate{}, err
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, err
	}
	if len(cert.Certificate) == 0 {
		return tls.Certificate{}, errors.New("empty certificate")
	}
	parsed, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return tls.Certificate{}, err
	}
	now := time.Now()
	if now.Before(parsed.NotBefore) || now.Add(30*24*time.Hour).After(parsed.NotAfter) {
		return tls.Certificate{}, errors.New("certificate expired or near expiry")
	}
	return cert, nil
}

func generatePersistentIdentity(stateDir string) (tls.Certificate, string, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	validity := 24 * time.Hour
	if stateDir != "" {
		validity = 5 * 365 * 24 * time.Hour
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(validity),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	if stateDir != "" {
		if err := os.MkdirAll(stateDir, 0o700); err != nil {
			return tls.Certificate{}, "", err
		}
		keyDER, err := x509.MarshalECPrivateKey(key)
		if err != nil {
			return tls.Certificate{}, "", err
		}
		certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
		if err := writeFileAtomic(filepath.Join(stateDir, "server-cert.pem"), certPEM, 0o600); err != nil {
			return tls.Certificate{}, "", err
		}
		if err := writeFileAtomic(filepath.Join(stateDir, "server-key.pem"), keyPEM, 0o600); err != nil {
			return tls.Certificate{}, "", err
		}
	}
	secret, err := randomSessionSecret()
	if err != nil {
		return tls.Certificate{}, "", err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, pin(der) + secret, nil
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	ok = true
	return nil
}

// TrustStore manages the session secret, persistent trusted PCs, and active
// Xbox pairing confirmation requests.
type TrustStore struct {
	mu            sync.Mutex
	stateDir      string
	certDER       []byte
	sessionSecret string
	devices       []TrustedDevice
	pending       *pendingPair
	lastPairStart time.Time
	nowFunc       func() time.Time
	onChange      func()
}

// NewTrustStore initializes a TrustStore backed by stateDir (optional).
func NewTrustStore(stateDir string, certDER []byte, sessionSecret string) (*TrustStore, error) {
	ts := &TrustStore{
		stateDir:      stateDir,
		certDER:       append([]byte(nil), certDER...),
		sessionSecret: sessionSecret,
		nowFunc:       time.Now,
	}
	if stateDir != "" {
		if err := ts.loadLocked(); err != nil {
			return nil, err
		}
	}
	return ts, nil
}

// SetOnChange registers a callback invoked whenever pairing or trust state changes.
func (ts *TrustStore) SetOnChange(fn func()) {
	ts.mu.Lock()
	ts.onChange = fn
	ts.mu.Unlock()
}

func (ts *TrustStore) notify() {
	ts.mu.Lock()
	fn := ts.onChange
	ts.mu.Unlock()
	if fn != nil {
		fn()
	}
}

func (ts *TrustStore) now() time.Time {
	if ts.nowFunc != nil {
		return ts.nowFunc()
	}
	return time.Now()
}

func (ts *TrustStore) trustedPath() string {
	return filepath.Join(ts.stateDir, "trusted.json")
}

func (ts *TrustStore) loadLocked() error {
	if ts.stateDir == "" {
		return nil
	}
	data, err := os.ReadFile(ts.trustedPath())
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var tf trustedFile
	if err := json.Unmarshal(data, &tf); err != nil {
		return err
	}
	ts.devices = tf.Devices
	return nil
}

func (ts *TrustStore) saveLocked() error {
	if ts.stateDir == "" {
		return nil
	}
	data, err := json.MarshalIndent(trustedFile{Devices: ts.devices}, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(ts.trustedPath(), data, 0o600)
}

// SessionKey returns the current 32-character RUBYBOX_KEY (16-char cert pin + 16-char secret).
func (ts *TrustStore) SessionKey() string {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	return pin(ts.certDER) + ts.sessionSecret
}

// CertSHA256 returns the full 64-char hex SHA-256 of the server certificate.
func (ts *TrustStore) CertSHA256() string {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	return CertSHA256Hex(ts.certDER)
}

// Authenticate validates a raw Authorization header value ("Bearer ...").
func (ts *TrustStore) Authenticate(authHeader string) (clientName, deviceID string, isSession bool, ok bool) {
	const prefix = "Bearer "
	if !strings.HasPrefix(authHeader, prefix) {
		return "", "", false, false
	}
	token := authHeader[len(prefix):]
	if token == "" {
		return "", "", false, false
	}

	ts.mu.Lock()
	defer ts.mu.Unlock()

	if subtle.ConstantTimeCompare([]byte(token), []byte(ts.sessionSecret)) == 1 {
		return "ключ сессии", "", true, true
	}

	gotHash := sha256HexString(token)
	for i := range ts.devices {
		if subtle.ConstantTimeCompare([]byte(gotHash), []byte(ts.devices[i].TokenHash)) == 1 {
			ts.devices[i].LastSeen = ts.now().UTC()
			_ = ts.saveLocked()
			return ts.devices[i].Name, ts.devices[i].ID, false, true
		}
	}
	return "", "", false, false
}

// TrustedCount returns how many trusted PCs are currently paired.
func (ts *TrustStore) TrustedCount() int {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	return len(ts.devices)
}

// ListDevices returns all trusted devices without secret hashes.
func (ts *TrustStore) ListDevices() []PublicDevice {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	out := make([]PublicDevice, 0, len(ts.devices))
	for _, d := range ts.devices {
		out = append(out, PublicDevice{
			ID:       d.ID,
			Name:     d.Name,
			IP:       d.IP,
			PairedAt: d.PairedAt,
			LastSeen: d.LastSeen,
		})
	}
	return out
}

// SanitizeClientName validates and cleans a human-readable PC name for TV display.
func SanitizeClientName(name string) string {
	name = strings.TrimSpace(name)
	if !utf8.ValidString(name) {
		return "PC"
	}
	var b strings.Builder
	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			continue
		}
		b.WriteRune(r)
		if b.Len() >= MaxClientName {
			break
		}
	}
	cleaned := strings.TrimSpace(b.String())
	if cleaned == "" {
		return "PC"
	}
	return cleaned
}

func (ts *TrustStore) expirePendingLocked() {
	if ts.pending != nil && ts.pending.Status == "pending" && ts.now().After(ts.pending.ExpiresAt) {
		ts.pending.Status = "expired"
	}
}

var hexNonceRE = regexp.MustCompile(`^[0-9a-fA-F]{16,128}$`)

// StartPairing creates a new pending pairing request that must be confirmed on Xbox.
func (ts *TrustStore) StartPairing(clientName, clientIP, clientNonce, pollSecret string) (pairID, serverNonce, sas string, expiresSec int, err error) {
	if !hexNonceRE.MatchString(clientNonce) || !hexNonceRE.MatchString(pollSecret) {
		return "", "", "", 0, errors.New("некорректные параметры сопряжения")
	}
	cleanName := SanitizeClientName(clientName)

	ts.mu.Lock()
	ts.expirePendingLocked()
	now := ts.now()
	if ts.pending != nil && ts.pending.Status == "pending" {
		ts.mu.Unlock()
		return "", "", "", 0, errors.New("на Xbox уже открыт другой запрос сопряжения")
	}
	if !ts.lastPairStart.IsZero() && now.Sub(ts.lastPairStart) < time.Second {
		ts.mu.Unlock()
		return "", "", "", 0, errors.New("слишком частые попытки сопряжения, подождите секунду")
	}
	if len(ts.devices) >= MaxTrusted {
		ts.mu.Unlock()
		return "", "", "", 0, errors.New("достигнут лимит доверенных ПК — отзовите старые устройства")
	}
	pairID, err = randomHex(12)
	if err != nil {
		ts.mu.Unlock()
		return "", "", "", 0, err
	}
	serverNonce, err = randomHex(16)
	if err != nil {
		ts.mu.Unlock()
		return "", "", "", 0, err
	}
	sas = ComputeSAS(ts.certDER, clientNonce, serverNonce)
	ts.lastPairStart = now
	ts.pending = &pendingPair{
		ID:             pairID,
		ClientName:     cleanName,
		ClientIP:       clientIP,
		ClientNonce:    clientNonce,
		ServerNonce:    serverNonce,
		SAS:            sas,
		PollSecretHash: sha256HexString(pollSecret),
		Status:         "pending",
		CreatedAt:      now,
		ExpiresAt:      now.Add(PairTTL),
	}
	ts.mu.Unlock()
	ts.notify()
	return pairID, serverNonce, sas, int(PairTTL.Seconds()), nil
}

// PendingSnapshot returns the currently active pending pairing request for TV UI.
func (ts *TrustStore) PendingSnapshot() *PendingPairView {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	ts.expirePendingLocked()
	if ts.pending == nil || ts.pending.Status != "pending" {
		return nil
	}
	rem := int(time.Until(ts.pending.ExpiresAt).Seconds())
	if ts.nowFunc != nil {
		rem = int(ts.pending.ExpiresAt.Sub(ts.now()).Seconds())
	}
	if rem < 0 {
		rem = 0
	}
	return &PendingPairView{
		ID:           ts.pending.ID,
		ClientName:   ts.pending.ClientName,
		ClientIP:     ts.pending.ClientIP,
		SAS:          ts.pending.SAS,
		RemainingSec: rem,
	}
}

// ApprovePairing approves the active pending pairing request from Xbox UI.
func (ts *TrustStore) ApprovePairing(pairID string) (TrustedDevice, error) {
	ts.mu.Lock()
	ts.expirePendingLocked()
	if ts.pending == nil || ts.pending.Status != "pending" {
		ts.mu.Unlock()
		return TrustedDevice{}, errors.New("нет активного запроса сопряжения")
	}
	if pairID != "" && ts.pending.ID != pairID {
		ts.mu.Unlock()
		return TrustedDevice{}, errors.New("идентификатор сопряжения устарел")
	}
	devID, err := randomHex(8)
	if err != nil {
		ts.mu.Unlock()
		return TrustedDevice{}, err
	}
	token, err := randomDeviceToken()
	if err != nil {
		ts.mu.Unlock()
		return TrustedDevice{}, err
	}
	now := ts.now().UTC()
	dev := TrustedDevice{
		ID:        "dev_" + devID,
		Name:      ts.pending.ClientName,
		IP:        ts.pending.ClientIP,
		TokenHash: sha256HexString(token),
		PairedAt:  now,
		LastSeen:  now,
	}
	ts.devices = append(ts.devices, dev)
	if err := ts.saveLocked(); err != nil {
		ts.devices = ts.devices[:len(ts.devices)-1]
		ts.mu.Unlock()
		return TrustedDevice{}, err
	}
	ts.pending.Status = "approved"
	ts.pending.IssuedDeviceID = dev.ID
	ts.pending.IssuedToken = token
	ts.mu.Unlock()
	ts.notify()
	return dev, nil
}

// RejectPairing denies the active pending pairing request from Xbox UI.
func (ts *TrustStore) RejectPairing(pairID string) error {
	ts.mu.Lock()
	ts.expirePendingLocked()
	if ts.pending == nil || ts.pending.Status != "pending" {
		ts.mu.Unlock()
		return errors.New("нет активного запроса сопряжения")
	}
	if pairID != "" && ts.pending.ID != pairID {
		ts.mu.Unlock()
		return errors.New("идентификатор сопряжения устарел")
	}
	ts.pending.Status = "denied"
	ts.mu.Unlock()
	ts.notify()
	return nil
}

// PollPairing checks the status of an initiated pairing request. When approved,
// the newly issued device token is returned once and immediately scrubbed from memory.
func (ts *TrustStore) PollPairing(pairID, pollSecret string) (status, deviceID, token string, err error) {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	ts.expirePendingLocked()
	if ts.pending == nil || ts.pending.ID != pairID {
		return "", "", "", errors.New("запрос сопряжения не найден")
	}
	gotHash := sha256HexString(pollSecret)
	if subtle.ConstantTimeCompare([]byte(gotHash), []byte(ts.pending.PollSecretHash)) != 1 {
		return "", "", "", errors.New("неверный секрет опроса сопряжения")
	}
	switch ts.pending.Status {
	case "pending":
		return "pending", "", "", nil
	case "denied":
		ts.pending = nil
		return "denied", "", "", nil
	case "expired":
		ts.pending = nil
		return "expired", "", "", nil
	case "approved":
		devID := ts.pending.IssuedDeviceID
		tok := ts.pending.IssuedToken
		ts.pending = nil
		return "approved", devID, tok, nil
	default:
		ts.pending = nil
		return "expired", "", "", nil
	}
}

// RevokeDevice removes a single trusted device by ID.
func (ts *TrustStore) RevokeDevice(deviceID string) (bool, error) {
	ts.mu.Lock()
	idx := -1
	for i, d := range ts.devices {
		if d.ID == deviceID {
			idx = i
			break
		}
	}
	if idx < 0 {
		ts.mu.Unlock()
		return false, nil
	}
	prev := append([]TrustedDevice(nil), ts.devices...)
	ts.devices = append(ts.devices[:idx], ts.devices[idx+1:]...)
	if err := ts.saveLocked(); err != nil {
		ts.devices = prev
		ts.mu.Unlock()
		return false, err
	}
	ts.mu.Unlock()
	ts.notify()
	return true, nil
}

// RevokeAll removes all trusted devices, cancels any pending pairing, and
// rotates the session secret so previously shared keys stop working.
func (ts *TrustStore) RevokeAll() (int, error) {
	ts.mu.Lock()
	count := len(ts.devices)
	prev := append([]TrustedDevice(nil), ts.devices...)
	ts.devices = nil
	ts.pending = nil
	if err := ts.saveLocked(); err != nil {
		ts.devices = prev
		ts.mu.Unlock()
		return 0, err
	}
	if newSecret, err := randomSessionSecret(); err == nil {
		ts.sessionSecret = newSecret
	}
	ts.mu.Unlock()
	ts.notify()
	return count, nil
}

var (
	deviceTokenRE = regexp.MustCompile(`rbx1_[A-Za-z0-9_-]{16,}`)
	base32KeyRE   = regexp.MustCompile(`\b[A-Z2-7]{32}\b`)
)

// RedactSecrets scrubs device tokens, 32-char pairing keys, and any explicit
// secrets from a text message (such as logs or mailbox error replies).
func RedactSecrets(text string, explicit ...string) string {
	out := text
	for _, s := range explicit {
		s = strings.TrimSpace(s)
		if len(s) >= 8 {
			out = strings.ReplaceAll(out, s, "[REDACTED]")
		}
	}
	out = deviceTokenRE.ReplaceAllString(out, "[REDACTED]")
	out = base32KeyRE.ReplaceAllString(out, "[REDACTED]")
	return out
}
