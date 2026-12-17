package deploy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	DefaultPortalPort   = "11443"
	DefaultRepo         = "denis1011101/xbox-rubybox"
	DefaultWorkflow     = ".github/workflows/rubybox.yml"
	DefaultBranch       = "main"
	DefaultArtifactName = "Xbox-RubyBox-x64"
	PackageName         = "XboxRubyBox"
	PackagePublisher    = "CN=XboxRubyBox"
	PackageArch         = "x64"

	BackendNone          = "none"
	BackendSecretService = "secret-service"
)

// LastDeployment records the last verified artifact installed on the console.
type LastDeployment struct {
	RunID          int64     `json:"run_id,omitempty"`
	ArtifactID     int64     `json:"artifact_id,omitempty"`
	ArtifactSHA256 string    `json:"artifact_sha256,omitempty"`
	HeadSHA        string    `json:"head_sha,omitempty"`
	PackageVersion string    `json:"package_version,omitempty"`
	DeployedAt     time.Time `json:"deployed_at,omitempty"`
}

// Config stores non-secret deploy settings for one Xbox console.
// Passwords are NEVER stored in this file.
type Config struct {
	Host             string          `json:"host"`
	PortalPort       string          `json:"portal_port"`
	PortalCertSHA256 string          `json:"portal_cert_sha256"`
	PortalCertSHA1   string          `json:"portal_cert_sha1,omitempty"`
	PortalUsername   string          `json:"portal_username,omitempty"`
	SecretBackend    string          `json:"secret_backend,omitempty"` // "none" or "secret-service"
	Repo             string          `json:"repo"`
	Workflow         string          `json:"workflow"`
	Branch           string          `json:"branch"`
	ArtifactName     string          `json:"artifact_name"`
	ModelPath        string          `json:"model_path,omitempty"`
	SourcesPath      string          `json:"sources_path,omitempty"`
	CacheDir         string          `json:"cache_dir,omitempty"`
	PendingInstall   *LastDeployment `json:"pending_install,omitempty"`
	LastDeployed     *LastDeployment `json:"last_deployed,omitempty"`
}

// DefaultConfigPath returns ~/.config/xbox-rubybox/deploy.json (or XDG / env override).
func DefaultConfigPath() (string, error) {
	if p := strings.TrimSpace(os.Getenv("XBOX_RUBYBOX_DEPLOY_CONFIG")); p != "" {
		return p, nil
	}
	if xdg := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME")); xdg != "" {
		return filepath.Join(xdg, "xbox-rubybox", "deploy.json"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".config", "xbox-rubybox", "deploy.json"), nil
}

// DefaultCacheDir returns ~/.cache/xbox-rubybox/artifacts (or XDG override).
func DefaultCacheDir() (string, error) {
	if xdg := strings.TrimSpace(os.Getenv("XDG_CACHE_HOME")); xdg != "" {
		return filepath.Join(xdg, "xbox-rubybox", "artifacts"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".cache", "xbox-rubybox", "artifacts"), nil
}

// ApplyDefaults fills missing standard source/port/cache fields.
func (c *Config) ApplyDefaults() {
	if c.PortalPort == "" {
		c.PortalPort = DefaultPortalPort
	}
	if c.Repo == "" {
		c.Repo = DefaultRepo
	}
	if c.Workflow == "" {
		c.Workflow = DefaultWorkflow
	}
	if c.Branch == "" {
		c.Branch = DefaultBranch
	}
	if c.ArtifactName == "" {
		c.ArtifactName = DefaultArtifactName
	}
	if c.SecretBackend == "" {
		c.SecretBackend = BackendNone
	}
	if c.CacheDir == "" {
		if dir, err := DefaultCacheDir(); err == nil {
			c.CacheDir = dir
		}
	}
}

// LoadConfig reads a deploy Config from disk.
func LoadConfig(path string) (*Config, error) {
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
	cfg.ApplyDefaults()
	return &cfg, nil
}

// SaveConfig atomically writes Config with 0700 dir and 0600 file permissions.
func SaveConfig(path string, cfg *Config) error {
	if path == "" {
		var err error
		path, err = DefaultConfigPath()
		if err != nil {
			return err
		}
	}
	cfg.ApplyDefaults()
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	tmp, err := os.CreateTemp(dir, ".deploy-cfg-*")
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

// FileSHA256 computes the lowercase hex SHA-256 of a local file.
func FileSHA256(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

// OfficialModelSHA256 reads the expected SHA-256 of model.gguf from sources.json.
func OfficialModelSHA256(sourcesPath string) (string, error) {
	if strings.TrimSpace(sourcesPath) == "" {
		return "", os.ErrNotExist
	}
	data, err := os.ReadFile(sourcesPath)
	if err != nil {
		return "", err
	}
	var doc struct {
		Model struct {
			SHA256 string `json:"sha256"`
		} `json:"model"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return "", err
	}
	sum := strings.ToLower(strings.TrimSpace(doc.Model.SHA256))
	if len(sum) != 64 {
		return "", errors.New("в sources.json отсутствует корректный model.sha256")
	}
	return sum, nil
}
