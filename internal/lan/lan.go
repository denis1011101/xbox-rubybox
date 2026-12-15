// Package lan implements the one-request RubyBox protocol. A pairing key
// contains a certificate pin and an independent secret for authenticating clients.
package lan

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base32"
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

const Port = "8743"
const MaxBytes = 4096
const timeout = 5 * time.Minute

var ErrTooLong = errors.New("задание слишком длинное для контекста модели")
var ErrIncomplete = errors.New("модель не закончила ответ, попробуйте упростить задачу")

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
	rand.Read(secret[:])
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, pin(der) + base32.StdEncoding.EncodeToString(secret[:]), nil
}

type Generate func(context.Context, string) (string, error)

func handler(secret string, generate Generate) http.Handler {
	active := make(chan struct{}, 1)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, _ := net.SplitHostPort(r.RemoteAddr)
		if !local(host) || subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+secret)) != 1 {
			http.Error(w, "Проверьте ключ с экрана Xbox", http.StatusUnauthorized)
			return
		}
		if r.Method != "POST" || r.URL.Path != "/ruby" {
			http.NotFound(w, r)
			return
		}
		data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxBytes))
		if err != nil {
			http.Error(w, "Максимум 4096 байт", http.StatusRequestEntityTooLarge)
			return
		}
		task := strings.TrimSpace(string(data))
		if task == "" || !utf8.Valid(data) || strings.Contains(task, "<|") || strings.ContainsRune(task, 0) {
			http.Error(w, "Нужно задание в UTF-8 без служебных токенов", 400)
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
		code, err := generate(ctx, task)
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
		fmt.Fprintln(w, code)
	})
}

// Serve binds one private interface only. ready is called after the bind succeeds.
func Serve(ip, port string, generate Generate, ready func(string, string)) error {
	if !local(ip) {
		return errors.New("нужен локальный IPv4")
	}
	cert, key, err := identity()
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp4", net.JoinHostPort(ip, port))
	if err != nil {
		return err
	}
	defer ln.Close()
	server := &http.Server{
		Handler:        handler(key[16:], generate),
		ReadTimeout:    10 * time.Second,
		WriteTimeout:   timeout + 20*time.Second,
		IdleTimeout:    15 * time.Second,
		MaxHeaderBytes: 8192,
	}
	ready(ln.Addr().String(), key)
	return server.Serve(tls.NewListener(ln, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}))
}

func Ask(ctx context.Context, address, key, task string) (string, error) {
	ip, _, err := net.SplitHostPort(address)
	if err != nil || !local(ip) {
		return "", errors.New("укажите локальный IPv4 консоли")
	}
	key = strings.ToUpper(strings.TrimSpace(key))
	if _, err := base32.StdEncoding.DecodeString(key); err != nil || len(key) != 32 || strings.ContainsAny(key, "=\r\n") {
		return "", errors.New("нужен 32-значный RUBYBOX_KEY с экрана приложения")
	}
	if len(task) > MaxBytes {
		return "", ErrTooLong
	}
	client := http.Client{
		Timeout:       timeout + 30*time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{
			// A new self-signed certificate is pinned from the TV on each launch.
			InsecureSkipVerify: true, MinVersion: tls.VersionTLS13,
			VerifyConnection: func(cs tls.ConnectionState) error {
				if len(cs.PeerCertificates) != 1 || pin(cs.PeerCertificates[0].Raw) != key[:16] {
					return errors.New("сертификат не соответствует ключу на экране Xbox")
				}
				return nil
			},
		}},
	}
	req, err := http.NewRequestWithContext(ctx, "POST", "https://"+address+"/ruby", strings.NewReader(task))
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+key[16:])
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 65537))
	if err != nil {
		return "", err
	}
	if len(data) > 65536 {
		return "", errors.New("слишком большой ответ")
	}
	if resp.StatusCode != 200 {
		return "", fmt.Errorf("%s: %s", resp.Status, strings.TrimSpace(string(data)))
	}
	return string(data), nil
}
