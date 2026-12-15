// Package client manages local trusted-PC configuration and authentication
// resolution for the xbox and xbox-mailbox CLI tools.
package client

import (
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"rubybox/internal/lan"
)

// Config stores a paired Xbox endpoint, pinned TLS certificate SHA-256, and
// device bearer token in a 0600 file under the user's XDG config directory.
type Config struct {
	Host       string    `json:"host"`
	Port       string    `json:"port"`
	CertSHA256 string    `json:"cert_sha256"`
	DeviceID   string    `json:"device_id"`
	DeviceName string    `json:"device_name"`
	Token      string    `json:"token"`
	PairedAt   time.Time `json:"paired_at"`
}

// DefaultConfigPath returns the config file path honoring XBOX_RUBYBOX_CONFIG
// and XDG_CONFIG_HOME.
func DefaultConfigPath() (string, error) {
	if p := strings.TrimSpace(os.Getenv("XBOX_RUBYBOX_CONFIG")); p != "" {
		return p, nil
	}
	if xdg := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME")); xdg != "" {
		return filepath.Join(xdg, "xbox-rubybox", "config.json"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".config", "xbox-rubybox", "config.json"), nil
}

// Load reads Config from path.
func Load(path string) (*Config, error) {
	if path == "" {
		var err error
		path, err = DefaultConfigPath()
		if err != nil {
			return nil, err
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, err
	}
	if cfg.Port == "" {
		cfg.Port = lan.Port
	}
	return &cfg, nil
}

// Save writes Config atomically with 0700 directory and 0600 file permissions.
func Save(path string, cfg *Config) error {
	if path == "" {
		var err error
		path, err = DefaultConfigPath()
		if err != nil {
			return err
		}
	}
	if cfg.Port == "" {
		cfg.Port = lan.Port
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	tmp, err := os.CreateTemp(dir, ".config-*")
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
	if err := tmp.Chmod(0o600); err != nil {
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

// Remove deletes the local config file if it exists.
func Remove(path string) error {
	if path == "" {
		var err error
		path, err = DefaultConfigPath()
		if err != nil {
			return err
		}
	}
	err := os.Remove(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// ResolveAuth builds a pinned lan.AuthConfig from explicit overrides,
// RUBYBOX_KEY, or the saved trusted-PC config file.
func ResolveAuth(configPath, hostOverride, portOverride, envKey string) (lan.AuthConfig, *Config, error) {
	saved, loadErr := Load(configPath)
	if loadErr != nil && !errors.Is(loadErr, os.ErrNotExist) {
		return lan.AuthConfig{}, nil, loadErr
	}

	host := strings.TrimSpace(hostOverride)
	port := strings.TrimSpace(portOverride)
	if saved != nil {
		if host == "" {
			host = saved.Host
		}
		if port == "" {
			port = saved.Port
		}
	}
	if port == "" {
		port = lan.Port
	}

	key := strings.TrimSpace(envKey)
	if key != "" {
		if host == "" {
			return lan.AuthConfig{}, saved, errors.New("укажите --host <IP Xbox> или выполните xbox pair <IP>")
		}
		return lan.AuthConfig{
			Address: net.JoinHostPort(host, port),
			Key:     key,
		}, saved, nil
	}

	if saved == nil || saved.Host == "" || saved.CertSHA256 == "" || saved.Token == "" {
		return lan.AuthConfig{}, nil, errors.New("Xbox не сопряжён. Выполните: xbox pair <IP-адрес Xbox>")
	}
	return lan.AuthConfig{
		Address:    net.JoinHostPort(host, port),
		CertSHA256: saved.CertSHA256,
		Token:      saved.Token,
	}, saved, nil
}
