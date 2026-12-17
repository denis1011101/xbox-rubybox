package deploy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strings"
	"time"
)

const (
	DefaultGitHubAPI    = "https://api.github.com"
	MaxArtifactZipBytes = 700 << 20 // 700 MiB ceiling (supports both slim 0.3+ and legacy 0.2 zips)
)

var (
	ErrGitHubAuthRequired = errors.New("GitHub не авторизован; выполните: gh auth login --hostname github.com --web")
	ErrLatestRunFailed    = errors.New("последний запуск workflow на main завершился с ошибкой; используйте --run ID для явного выбора старой сборки")
	ErrArtifactExpired    = errors.New("артефакт GitHub Actions устарел (expired); перезапустите workflow")
	ErrDigestMismatch     = errors.New("контрольная сумма SHA-256 скачанного ZIP не совпадает с метаданными")
)

// WorkflowRun models the trusted subset of a GitHub Actions workflow run.
type WorkflowRun struct {
	ID             int64  `json:"id"`
	Name           string `json:"name"`
	Path           string `json:"path"`
	HeadBranch     string `json:"head_branch"`
	HeadSHA        string `json:"head_sha"`
	Event          string `json:"event"`
	Status         string `json:"status"`
	Conclusion     string `json:"conclusion"`
	HTMLURL        string `json:"html_url"`
	CreatedAt      string `json:"created_at"`
	Repository     ghRepo `json:"repository"`
	HeadRepository ghRepo `json:"head_repository"`
}

type ghRepo struct {
	FullName string `json:"full_name"`
}

// Artifact models one GitHub Actions artifact entry.
type Artifact struct {
	ID                 int64  `json:"id"`
	Name               string `json:"name"`
	SizeInBytes        int64  `json:"size_in_bytes"`
	ArchiveDownloadURL string `json:"archive_download_url"`
	Expired            bool   `json:"expired"`
	Digest             string `json:"digest"`
	CreatedAt          string `json:"created_at"`
	ExpiresAt          string `json:"expires_at"`
}

// SHA256Hex extracts the lowercase 64-hex digest from GitHub's "sha256:..." field.
func (a Artifact) SHA256Hex() string {
	d := strings.TrimSpace(a.Digest)
	if strings.HasPrefix(strings.ToLower(d), "sha256:") {
		d = d[len("sha256:"):]
	}
	d = strings.ToLower(strings.TrimSpace(d))
	if len(d) != 64 {
		return ""
	}
	if _, err := hex.DecodeString(d); err != nil {
		return ""
	}
	return d
}

// GitHubClient queries GitHub Actions runs/artifacts and downloads verified ZIPs
// without ever forwarding GitHub tokens across redirect hosts.
type GitHubClient struct {
	APIBaseURL        string
	TokenProvider     func(ctx context.Context) (string, error)
	HTTPClient        *http.Client
	PollInterval      time.Duration
	AllowLoopbackHTTP bool // test-only: permit http://127.0.0.1 in httptest servers
}

// NewGitHubClient creates a production GitHubClient backed by `gh auth token` / GH_TOKEN.
func NewGitHubClient() *GitHubClient {
	c := &GitHubClient{
		APIBaseURL:    DefaultGitHubAPI,
		TokenProvider: DefaultGitHubToken,
		PollInterval:  15 * time.Second,
	}
	c.HTTPClient = c.newHTTPClient()
	return c
}

func (c *GitHubClient) baseURL() string {
	if c.APIBaseURL != "" {
		return strings.TrimRight(c.APIBaseURL, "/")
	}
	return DefaultGitHubAPI
}

func (c *GitHubClient) pollInterval() time.Duration {
	if c.PollInterval > 0 {
		return c.PollInterval
	}
	return 15 * time.Second
}

func (c *GitHubClient) httpClient() *http.Client {
	if c.HTTPClient != nil {
		return c.HTTPClient
	}
	return c.newHTTPClient()
}

func (c *GitHubClient) newHTTPClient() *http.Client {
	return &http.Client{
		Timeout: 10 * time.Minute,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return errors.New("слишком много редиректов при обращении к GitHub")
			}
			// Never allow downgrade from HTTPS to plain HTTP (except loopback in unit tests).
			if req.URL.Scheme != "https" {
				if !(c.AllowLoopbackHTTP && req.URL.Scheme == "http" && (req.URL.Hostname() == "127.0.0.1" || req.URL.Hostname() == "localhost")) {
					return errors.New("запрещён редирект не по HTTPS")
				}
			}
			// CRITICAL: strip GitHub Bearer token and cookies on every redirect so
			// credentials never reach Azure Blob Storage or any third-party host.
			req.Header.Del("Authorization")
			req.Header.Del("Cookie")
			return nil
		},
	}
}

// DefaultGitHubToken obtains a GitHub token from GH_TOKEN / GITHUB_TOKEN or `gh auth token`.
func DefaultGitHubToken(ctx context.Context) (string, error) {
	for _, env := range []string{"GH_TOKEN", "GITHUB_TOKEN"} {
		if tok := strings.TrimSpace(os.Getenv(env)); tok != "" {
			return tok, nil
		}
	}
	ghBin, err := exec.LookPath("gh")
	if err != nil {
		return "", ErrGitHubAuthRequired
	}
	cmd := exec.CommandContext(ctx, ghBin, "auth", "token", "--hostname", "github.com")
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	if err := cmd.Run(); err != nil {
		return "", ErrGitHubAuthRequired
	}
	tok := strings.TrimSpace(outBuf.String())
	if tok == "" {
		return "", ErrGitHubAuthRequired
	}
	return tok, nil
}

func (c *GitHubClient) token(ctx context.Context) (string, error) {
	if c.TokenProvider == nil {
		return "", ErrGitHubAuthRequired
	}
	return c.TokenProvider(ctx)
}

func (c *GitHubClient) apiGetJSON(ctx context.Context, apiPath string, out any) error {
	tok, err := c.token(ctx)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL()+apiPath, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "xbox-rubybox-deploy")

	resp, err := c.httpClient().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return fmt.Errorf("%w (HTTP %d)", ErrGitHubAuthRequired, resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GitHub API %s: %s", apiPath, resp.Status)
	}
	return json.Unmarshal(data, out)
}

// CheckAccess verifies GitHub authentication and read access to the workflow runs endpoint.
func (c *GitHubClient) CheckAccess(ctx context.Context, repo, workflow string) error {
	wfFile := path.Base(workflow)
	var resp struct {
		TotalCount int `json:"total_count"`
	}
	return c.apiGetJSON(ctx, fmt.Sprintf("/repos/%s/actions/workflows/%s/runs?per_page=1", repo, url.PathEscape(wfFile)), &resp)
}

// ValidateTrustedRun enforces repository, non-fork, workflow, branch, and event rules.
func ValidateTrustedRun(run WorkflowRun, repo, workflow, branch string) error {
	if !strings.EqualFold(run.Repository.FullName, repo) {
		return fmt.Errorf("запуск %d принадлежит чужому репозиторию %q (ожидался %q)", run.ID, run.Repository.FullName, repo)
	}
	if !strings.EqualFold(run.HeadRepository.FullName, repo) {
		return fmt.Errorf("запуск %d выполнен из форка %q (форки запрещены)", run.ID, run.HeadRepository.FullName)
	}
	if run.HeadBranch != branch {
		return fmt.Errorf("запуск %d относится к ветке %q (ожидалась %q)", run.ID, run.HeadBranch, branch)
	}
	if run.Event != "push" && run.Event != "workflow_dispatch" {
		return fmt.Errorf("запуск %d имеет недопустимый триггер %q (разрешены только push и workflow_dispatch)", run.ID, run.Event)
	}
	if workflow == "" || run.Path != workflow {
		return fmt.Errorf("запуск %d относится к workflow %q (ожидался %q)", run.ID, run.Path, workflow)
	}
	if run.HeadSHA == "" {
		return fmt.Errorf("у запуска %d отсутствует head_sha", run.ID)
	}
	return nil
}

func (c *GitHubClient) branchHead(ctx context.Context, repo, branch string) (string, error) {
	var commit struct {
		SHA string `json:"sha"`
	}
	if err := c.apiGetJSON(ctx, fmt.Sprintf("/repos/%s/commits/%s", repo, url.PathEscape(branch)), &commit); err != nil {
		return "", err
	}
	if commit.SHA == "" {
		return "", errors.New("GitHub не вернул SHA ветки")
	}
	return commit.SHA, nil
}

// ResolveRun selects either an explicit runID or the newest trusted run on branch.
// If the selected run is still queued/in_progress, it waits up to waitTimeout.
// If the newest run on main failed, it returns ErrLatestRunFailed instead of
// silently falling back to an older successful run.
func (c *GitHubClient) ResolveRun(ctx context.Context, repo, workflow, branch string, runID int64, waitTimeout time.Duration, onWait func(WorkflowRun)) (WorkflowRun, error) {
	var run WorkflowRun
	if runID > 0 {
		if err := c.apiGetJSON(ctx, fmt.Sprintf("/repos/%s/actions/runs/%d", repo, runID), &run); err != nil {
			return WorkflowRun{}, err
		}
		if err := ValidateTrustedRun(run, repo, workflow, branch); err != nil {
			return WorkflowRun{}, err
		}
	} else {
		head, err := c.branchHead(ctx, repo, branch)
		if err != nil {
			return WorkflowRun{}, err
		}
		wfFile := path.Base(workflow)
		var list struct {
			WorkflowRuns []WorkflowRun `json:"workflow_runs"`
		}
		q := fmt.Sprintf("/repos/%s/actions/workflows/%s/runs?branch=%s&per_page=20", repo, url.PathEscape(wfFile), url.QueryEscape(branch))
		if err := c.apiGetJSON(ctx, q, &list); err != nil {
			return WorkflowRun{}, err
		}
		found := false
		for _, candidate := range list.WorkflowRuns {
			if candidate.HeadSHA == head && ValidateTrustedRun(candidate, repo, workflow, branch) == nil {
				run = candidate
				found = true
				break
			}
		}
		if !found {
			return WorkflowRun{}, fmt.Errorf("не найдено доверенных запусков %s на ветке %s в %s", workflow, branch, repo)
		}
	}

	deadline := time.Now().Add(waitTimeout)
	for run.Status != "completed" {
		if waitTimeout <= 0 || time.Now().After(deadline) {
			return run, fmt.Errorf("сборка #%d ещё не завершилась (status=%s); истёк таймаут ожидания", run.ID, run.Status)
		}
		if onWait != nil {
			onWait(run)
		}
		select {
		case <-ctx.Done():
			return run, ctx.Err()
		case <-time.After(c.pollInterval()):
		}
		if err := c.apiGetJSON(ctx, fmt.Sprintf("/repos/%s/actions/runs/%d", repo, run.ID), &run); err != nil {
			return WorkflowRun{}, err
		}
		if err := ValidateTrustedRun(run, repo, workflow, branch); err != nil {
			return WorkflowRun{}, err
		}
	}

	if run.Conclusion != "success" {
		return run, fmt.Errorf("%w (run #%d, head=%s, conclusion=%s)", ErrLatestRunFailed, run.ID, shortSHA(run.HeadSHA), run.Conclusion)
	}
	return run, nil
}

// ResolveArtifact finds the named non-expired artifact for a completed run.
func (c *GitHubClient) ResolveArtifact(ctx context.Context, repo string, runID int64, artifactName string) (Artifact, error) {
	var resp struct {
		Artifacts []Artifact `json:"artifacts"`
	}
	if err := c.apiGetJSON(ctx, fmt.Sprintf("/repos/%s/actions/runs/%d/artifacts?per_page=50", repo, runID), &resp); err != nil {
		return Artifact{}, err
	}
	for _, a := range resp.Artifacts {
		if a.Name == artifactName {
			if a.Expired {
				return a, fmt.Errorf("%w (artifact %d из run %d)", ErrArtifactExpired, a.ID, runID)
			}
			return a, nil
		}
	}
	return Artifact{}, fmt.Errorf("артефакт %q не найден в запуске #%d", artifactName, runID)
}

// DownloadVerifiedArtifact caches the artifact ZIP by expectedSHA256, verifies
// SHA-256 both on cache hits and fresh downloads, and strips auth headers on redirect.
func (c *GitHubClient) DownloadVerifiedArtifact(ctx context.Context, cacheDir string, art Artifact, expectedSHA256 string, onProgress func(done, total int64)) (zipPath, sha256Hex string, fromCache bool, err error) {
	want := strings.ToLower(strings.TrimSpace(expectedSHA256))
	if want == "" {
		want = art.SHA256Hex()
	}
	if len(want) != 64 {
		return "", "", false, errors.New("у артефакта отсутствует SHA-256 digest; укажите --sha256 явно")
	}
	if _, decErr := hex.DecodeString(want); decErr != nil {
		return "", "", false, errors.New("некорректный SHA-256 digest артефакта")
	}
	if cacheDir == "" {
		cacheDir, err = DefaultCacheDir()
		if err != nil {
			return "", "", false, err
		}
	}
	if err := os.MkdirAll(cacheDir, 0o700); err != nil {
		return "", "", false, err
	}

	finalPath := filepath.Join(cacheDir, want+".zip")
	if got, _, serr := FileSHA256(finalPath); serr == nil {
		if subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1 {
			return finalPath, want, true, nil
		}
		_ = os.Remove(finalPath)
	}

	if art.ArchiveDownloadURL == "" {
		return "", "", false, errors.New("отсутствует URL скачивания артефакта")
	}
	tok, err := c.token(ctx)
	if err != nil {
		return "", "", false, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, art.ArchiveDownloadURL, nil)
	if err != nil {
		return "", "", false, err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "xbox-rubybox-deploy")

	resp, err := c.httpClient().Do(req)
	if err != nil {
		return "", "", false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return "", "", false, fmt.Errorf("%w (HTTP %d при скачивании артефакта)", ErrGitHubAuthRequired, resp.StatusCode)
	}
	if resp.StatusCode == http.StatusGone {
		return "", "", false, ErrArtifactExpired
	}
	if resp.StatusCode != http.StatusOK {
		return "", "", false, fmt.Errorf("ошибка скачивания артефакта: %s", resp.Status)
	}

	tmp, err := os.CreateTemp(cacheDir, ".dl-*.part")
	if err != nil {
		return "", "", false, err
	}
	tmpName := tmp.Name()
	committed := false
	defer func() {
		if !committed {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		return "", "", false, err
	}

	total := resp.ContentLength
	if total <= 0 {
		total = art.SizeInBytes
	}
	h := sha256.New()
	buf := make([]byte, 64*1024)
	var written int64
	for {
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			written += int64(n)
			if written > MaxArtifactZipBytes {
				return "", "", false, fmt.Errorf("артефакт превышает лимит %d МиБ", MaxArtifactZipBytes>>20)
			}
			if _, werr := tmp.Write(buf[:n]); werr != nil {
				return "", "", false, werr
			}
			_, _ = h.Write(buf[:n])
			if onProgress != nil {
				onProgress(written, total)
			}
		}
		if errors.Is(rerr, io.EOF) {
			break
		}
		if rerr != nil {
			return "", "", false, fmt.Errorf("загрузка артефакта прервана: %w", rerr)
		}
	}

	got := hex.EncodeToString(h.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(got), []byte(want)) != 1 {
		return "", "", false, fmt.Errorf("%w: получено %s, ожидалось %s", ErrDigestMismatch, got, want)
	}
	if err := tmp.Sync(); err != nil {
		return "", "", false, err
	}
	if err := tmp.Close(); err != nil {
		return "", "", false, err
	}
	if err := os.Rename(tmpName, finalPath); err != nil {
		return "", "", false, err
	}
	committed = true
	return finalPath, want, false, nil
}

func shortSHA(sha string) string {
	if len(sha) > 7 {
		return sha[:7]
	}
	return sha
}
