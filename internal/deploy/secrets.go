package deploy

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
)

var (
	// ErrKeyringUnavailable indicates the Linux Secret Service CLI (secret-tool)
	// is missing or unreachable. We intentionally never fall back to plaintext storage.
	ErrKeyringUnavailable = errors.New("системное хранилище секретов Linux недоступно (не найден secret-tool из пакета libsecret-tools); пароль в открытом виде не сохраняется")

	// ErrSecretNotFound indicates no password is stored for this host/user.
	ErrSecretNotFound = errors.New("пароль Xbox Device Portal не найден в системном хранилище секретов")
)

// SecretStore manages Xbox Device Portal passwords in the OS keyring.
type SecretStore interface {
	Available() bool
	Store(ctx context.Context, host, port, username, password string) error
	Lookup(ctx context.Context, host, port, username string) (string, error)
	Clear(ctx context.Context, host, port, username string) error
}

// SecretToolStore integrates with GNOME Keyring / KDE Secret Service via `secret-tool`.
// Passwords are passed strictly on stdin, never via CLI arguments.
type SecretToolStore struct {
	Binary string
}

// DefaultSecretStore returns the standard Linux secret-tool backed SecretStore.
func DefaultSecretStore() *SecretToolStore {
	return &SecretToolStore{Binary: "secret-tool"}
}

func (s *SecretToolStore) bin() string {
	if s != nil && s.Binary != "" {
		return s.Binary
	}
	return "secret-tool"
}

// Available reports whether secret-tool is installed in PATH.
func (s *SecretToolStore) Available() bool {
	_, err := exec.LookPath(s.bin())
	return err == nil
}

func secretAttrs(host, port, username string) []string {
	return []string{
		"service", "xbox-rubybox-wdp",
		"host", host,
		"port", port,
		"username", username,
	}
}

// Store saves password into the Linux keyring via stdin (never argv).
func (s *SecretToolStore) Store(ctx context.Context, host, port, username, password string) error {
	if !s.Available() {
		return ErrKeyringUnavailable
	}
	args := append([]string{"store", "--label", fmt.Sprintf("Xbox RubyBox Device Portal (%s:%s)", host, port)}, secretAttrs(host, port, username)...)
	cmd := exec.CommandContext(ctx, s.bin(), args...)
	cmd.Stdin = strings.NewReader(password)
	var errBuf bytes.Buffer
	cmd.Stderr = &errBuf
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(errBuf.String())
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Errorf("не удалось сохранить пароль в keyring (secret-tool): %s", msg)
	}
	return nil
}

// Lookup retrieves the stored WDP password from the Linux keyring.
func (s *SecretToolStore) Lookup(ctx context.Context, host, port, username string) (string, error) {
	if !s.Available() {
		return "", ErrKeyringUnavailable
	}
	args := append([]string{"lookup"}, secretAttrs(host, port, username)...)
	cmd := exec.CommandContext(ctx, s.bin(), args...)
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	if err := cmd.Run(); err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) && exitErr.ExitCode() == 1 && strings.TrimSpace(errBuf.String()) == "" {
			return "", ErrSecretNotFound
		}
		msg := strings.TrimSpace(errBuf.String())
		if msg == "" {
			msg = err.Error()
		}
		return "", fmt.Errorf("ошибка чтения keyring (secret-tool): %s", msg)
	}
	pw := strings.TrimRight(outBuf.String(), "\r\n")
	if pw == "" {
		return "", ErrSecretNotFound
	}
	return pw, nil
}

// Clear removes the stored WDP password from the Linux keyring.
func (s *SecretToolStore) Clear(ctx context.Context, host, port, username string) error {
	if !s.Available() {
		return ErrKeyringUnavailable
	}
	args := append([]string{"clear"}, secretAttrs(host, port, username)...)
	cmd := exec.CommandContext(ctx, s.bin(), args...)
	return cmd.Run()
}
