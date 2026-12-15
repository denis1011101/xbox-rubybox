package client

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestSaveLoadAndPermissions(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "xbox-rubybox", "config.json")
	cfg := &Config{
		Host:       "192.168.1.55",
		Port:       "8743",
		CertSHA256: strings.Repeat("a", 64),
		DeviceID:   "dev_1234",
		DeviceName: "denis-pc",
		Token:      "rbx1_secret_token_value",
		PairedAt:   time.Now().UTC().Truncate(time.Second),
	}
	if err := Save(path, cfg); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("config perm = %o, want 0600", fi.Mode().Perm())
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Host != cfg.Host || loaded.CertSHA256 != cfg.CertSHA256 || loaded.Token != cfg.Token {
		t.Fatalf("loaded mismatch: %+v", loaded)
	}

	// Host override keeps pinned cert & token.
	auth, _, err := ResolveAuth(path, "192.168.1.99", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if auth.Address != "192.168.1.99:8743" || auth.CertSHA256 != cfg.CertSHA256 || auth.Token != cfg.Token {
		t.Fatalf("unexpected resolved auth: %+v", auth)
	}

	// Explicit RUBYBOX_KEY takes precedence when provided.
	envKey := "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
	auth2, _, err := ResolveAuth(path, "", "", envKey)
	if err != nil {
		t.Fatal(err)
	}
	if auth2.Key != envKey || auth2.Token != "" {
		t.Fatalf("expected RUBYBOX_KEY mode, got %+v", auth2)
	}

	if err := Remove(path); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ResolveAuth(path, "", "", ""); err == nil {
		t.Fatal("expected error when unpaired")
	}
}
