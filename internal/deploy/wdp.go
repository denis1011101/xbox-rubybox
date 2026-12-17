package deploy

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

var (
	ErrPortalCertChanged = errors.New("сертификат Xbox Device Portal изменился; пароль не отправлен")
	ErrPortalAuthFailed  = errors.New("ошибка авторизации Xbox Device Portal (HTTP 401): проверьте логин и пароль")
)

// PortalCertInfo holds fingerprints of an Xbox Device Portal TLS certificate.
type PortalCertInfo struct {
	SHA256    string
	SHA1Colon string
	Subject   string
	NotAfter  time.Time
}

// InstalledPackage describes one installed UWP package returned by WDP.
type InstalledPackage struct {
	PackageFullName   string  `json:"PackageFullName"`
	PackageFamilyName string  `json:"PackageFamilyName"`
	PackageRelativeId string  `json:"PackageRelativeId"`
	Name              string  `json:"Name"`
	Version           Version `json:"-"`
	Arch              string  `json:"-"`
}

// RunningProcess models one process entry from WDP /api/resourcemanager/processes.
type RunningProcess struct {
	ImageName       string `json:"ImageName"`
	PackageFullName string `json:"PackageFullName"`
	AppName         string `json:"AppName"`
	IsRunning       bool   `json:"IsRunning"`
}

// LaunchError indicates package installation succeeded, but remote launch via WDP failed.
type LaunchError struct {
	StatusCode int
	Detail     string
}

func (e *LaunchError) Error() string {
	if e.Detail != "" {
		return fmt.Sprintf("автозапуск через Xbox Device Portal вернул HTTP %d: %s", e.StatusCode, e.Detail)
	}
	return fmt.Sprintf("автозапуск через Xbox Device Portal вернул HTTP %d", e.StatusCode)
}

func isPrivateOrLoopbackIPv4(host string) bool {
	addr, err := netip.ParseAddr(strings.TrimSpace(host))
	return err == nil && addr.Is4() && (addr.IsPrivate() || addr.IsLoopback())
}

func formatSHA1Colon(der []byte) string {
	sum := sha1.Sum(der)
	parts := make([]string, len(sum))
	for i, b := range sum {
		parts[i] = fmt.Sprintf("%02X", b)
	}
	return strings.Join(parts, ":")
}

func sha256HexBytes(der []byte) string {
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

// ProbePortalCert connects to Xbox Device Portal over TLS without sending any
// credentials and returns the peer certificate's SHA-256 and SHA-1 fingerprints
// so the user can verify the SHA-1 thumbprint shown in Dev Home -> Remote Access.
func ProbePortalCert(ctx context.Context, host, port string) (PortalCertInfo, error) {
	if !isPrivateOrLoopbackIPv4(host) {
		return PortalCertInfo{}, errors.New("укажите локальный приватный IPv4-адрес Xbox")
	}
	if port == "" {
		port = DefaultPortalPort
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	rawConn, err := dialer.DialContext(ctx, "tcp4", net.JoinHostPort(host, port))
	if err != nil {
		return PortalCertInfo{}, fmt.Errorf("не удалось подключиться к Xbox Device Portal %s:%s: %w", host, port, err)
	}
	tlsConn := tls.Client(rawConn, &tls.Config{
		// First-contact probe intentionally verifies cert out-of-band via user comparison with Dev Home.
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS12,
	})
	defer tlsConn.Close()
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return PortalCertInfo{}, fmt.Errorf("TLS-рукопожатие с Xbox Device Portal не удалось: %w", err)
	}
	certs := tlsConn.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return PortalCertInfo{}, errors.New("Xbox Device Portal не предоставил сертификат")
	}
	leaf := certs[0]
	return PortalCertInfo{
		SHA256:    sha256HexBytes(leaf.Raw),
		SHA1Colon: formatSHA1Colon(leaf.Raw),
		Subject:   leaf.Subject.String(),
		NotAfter:  leaf.NotAfter,
	}, nil
}

// WDPClient talks to Xbox Device Portal (port 11443) with strict SHA-256
// certificate pinning verified BEFORE any Basic Auth credentials are sent.
type WDPClient struct {
	Host         string
	Port         string
	CertSHA256   string
	Username     string
	Password     string
	PollInterval time.Duration

	mu      sync.Mutex
	cookies map[string]string
}

// NewWDPClient constructs a strictly pinned Xbox Device Portal client.
func NewWDPClient(host, port, certSHA256, username, password string) (*WDPClient, error) {
	if !isPrivateOrLoopbackIPv4(host) {
		return nil, errors.New("укажите локальный приватный IPv4-адрес Xbox")
	}
	if port == "" {
		port = DefaultPortalPort
	}
	fp := strings.ToLower(strings.TrimSpace(certSHA256))
	if len(fp) != 64 {
		return nil, errors.New("отсутствует корректный SHA-256 отпечаток сертификата Xbox Device Portal")
	}
	if _, err := hex.DecodeString(fp); err != nil {
		return nil, errors.New("некорректный SHA-256 отпечаток сертификата Xbox Device Portal")
	}
	return &WDPClient{
		Host:         host,
		Port:         port,
		CertSHA256:   fp,
		Username:     username,
		Password:     password,
		PollInterval: 2 * time.Second,
		cookies:      make(map[string]string),
	}, nil
}

func (c *WDPClient) baseURL() string {
	return "https://" + net.JoinHostPort(c.Host, c.Port)
}

func (c *WDPClient) pollInterval() time.Duration {
	if c.PollInterval > 0 {
		return c.PollInterval
	}
	return 2 * time.Second
}

func (c *WDPClient) newClient(reqTimeout time.Duration) *http.Client {
	wantFP := c.CertSHA256
	return &http.Client{
		Timeout:       reqTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{
			DisableKeepAlives: true,
			TLSClientConfig: &tls.Config{
				// Self-signed Xbox Device Portal certificate is strictly pinned in VerifyConnection
				// BEFORE HTTP headers (including Basic Auth) are transmitted.
				InsecureSkipVerify: true,
				MinVersion:         tls.VersionTLS12,
				VerifyConnection: func(cs tls.ConnectionState) error {
					if len(cs.PeerCertificates) == 0 {
						return ErrPortalCertChanged
					}
					leaf := cs.PeerCertificates[0]
					got := sha256HexBytes(leaf.Raw)
					if subtle.ConstantTimeCompare([]byte(got), []byte(wantFP)) != 1 {
						return fmt.Errorf("%w (новый SHA-1: %s, SHA-256: %s)", ErrPortalCertChanged, formatSHA1Colon(leaf.Raw), got)
					}
					return nil
				},
			},
		},
	}
}

func (c *WDPClient) applyAuthAndCookies(req *http.Request) {
	if c.Username != "" || c.Password != "" {
		raw := c.Username + ":" + c.Password
		req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(raw)))
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.cookies) > 0 {
		pairs := make([]string, 0, len(c.cookies))
		for k, v := range c.cookies {
			pairs = append(pairs, k+"="+v)
		}
		req.Header.Set("Cookie", strings.Join(pairs, "; "))
		if csrf, ok := c.cookies["CSRF-Token"]; ok && csrf != "" {
			req.Header.Set("X-CSRF-Token", csrf)
		}
	}
	if req.Method == http.MethodPost || req.Method == http.MethodDelete {
		origin := c.baseURL()
		req.Header.Set("Origin", origin)
		req.Header.Set("Referer", origin+"/")
	}
}

func (c *WDPClient) captureCookies(resp *http.Response) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, ck := range resp.Cookies() {
		if ck.Name != "" {
			c.cookies[ck.Name] = ck.Value
		}
	}
}

func (c *WDPClient) doRequest(ctx context.Context, method, pathAndQuery string, body io.Reader, contentLen int64, contentType string, reqTimeout time.Duration) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL()+pathAndQuery, body)
	if err != nil {
		return 0, nil, err
	}
	if contentLen >= 0 {
		req.ContentLength = contentLen
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	c.applyAuthAndCookies(req)

	resp, err := c.newClient(reqTimeout).Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	c.captureCookies(resp)
	data, rerr := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if rerr != nil {
		return resp.StatusCode, nil, rerr
	}
	if resp.StatusCode == http.StatusUnauthorized {
		return resp.StatusCode, data, ErrPortalAuthFailed
	}
	return resp.StatusCode, data, nil
}

// ParsePackageFullName extracts (name, version, arch) from a UWP PackageFullName
// like "XboxRubyBox_0.3.0.0_x64__abc123".
func ParsePackageFullName(fullName string) (name string, ver Version, arch string, ok bool) {
	parts := strings.Split(fullName, "_")
	if len(parts) < 3 {
		return "", Version{}, "", false
	}
	v, err := ParseVersion(parts[1])
	if err != nil {
		return "", Version{}, "", false
	}
	return parts[0], v, parts[2], true
}

// ListPackages returns all UWP packages installed on Xbox.
func (c *WDPClient) ListPackages(ctx context.Context) ([]InstalledPackage, error) {
	status, data, err := c.doRequest(ctx, http.MethodGet, "/api/app/packagemanager/packages", nil, -1, "", 20*time.Second)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("Xbox Device Portal /packages вернул HTTP %d", status)
	}
	var raw struct {
		InstalledPackages []struct {
			PackageFullName   string `json:"PackageFullName"`
			PackageFamilyName string `json:"PackageFamilyName"`
			PackageRelativeId string `json:"PackageRelativeId"`
			Name              string `json:"Name"`
			Version           *struct {
				Major    uint16 `json:"Major"`
				Minor    uint16 `json:"Minor"`
				Build    uint16 `json:"Build"`
				Revision uint16 `json:"Revision"`
			} `json:"Version"`
		} `json:"InstalledPackages"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("не удалось разобрать список пакетов Xbox: %w", err)
	}
	out := make([]InstalledPackage, 0, len(raw.InstalledPackages))
	for _, p := range raw.InstalledPackages {
		item := InstalledPackage{
			PackageFullName:   p.PackageFullName,
			PackageFamilyName: p.PackageFamilyName,
			PackageRelativeId: p.PackageRelativeId,
			Name:              p.Name,
		}
		if parsedName, parsedVer, parsedArch, ok := ParsePackageFullName(p.PackageFullName); ok {
			if item.Name == "" {
				item.Name = parsedName
			}
			item.Version = parsedVer
			item.Arch = parsedArch
		}
		if p.Version != nil && (p.Version.Major != 0 || p.Version.Minor != 0 || p.Version.Build != 0 || p.Version.Revision != 0) {
			item.Version = Version{p.Version.Major, p.Version.Minor, p.Version.Build, p.Version.Revision}
		}
		out = append(out, item)
	}
	return out, nil
}

// FindRubyBoxPackages returns all installed packages belonging to XboxRubyBox.
func FindRubyBoxPackages(installed []InstalledPackage) []InstalledPackage {
	var hits []InstalledPackage
	for _, p := range installed {
		if strings.HasPrefix(p.PackageFullName, PackageName+"_") || p.Name == PackageName {
			hits = append(hits, p)
		}
	}
	return hits
}

// SelectMissingDependencies returns only x64 dependencies not already satisfied
// by an equal-or-newer x64 package installed on Xbox.
func SelectMissingDependencies(deps []DependencyPackage, installed []InstalledPackage) []DependencyPackage {
	var needed []DependencyPackage
	for _, d := range deps {
		satisfied := false
		for _, inst := range installed {
			if !strings.EqualFold(inst.Arch, PackageArch) {
				continue
			}
			if strings.EqualFold(inst.Name, d.Name) || strings.HasPrefix(inst.PackageFullName, d.Name+"_") {
				if inst.Version.Compare(d.Version) >= 0 {
					satisfied = true
					break
				}
			}
		}
		if !satisfied {
			needed = append(needed, d)
		}
	}
	return needed
}

// RunningProcesses queries WDP for currently running processes/apps.
func (c *WDPClient) RunningProcesses(ctx context.Context) ([]RunningProcess, error) {
	status, data, err := c.doRequest(ctx, http.MethodGet, "/api/resourcemanager/processes", nil, -1, "", 10*time.Second)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("список процессов Xbox недоступен (HTTP %d)", status)
	}
	var resp struct {
		Processes []RunningProcess `json:"Processes"`
	}
	if err := json.Unmarshal(data, &resp); err != nil {
		return nil, err
	}
	return resp.Processes, nil
}

// ForeignRunningApps lists user apps/games running on Xbox other than RubyBox
// and standard Dev Home / Windows system shells.
func ForeignRunningApps(procs []RunningProcess) []string {
	var apps []string
	seen := map[string]bool{}
	for _, p := range procs {
		if !p.IsRunning || p.PackageFullName == "" {
			continue
		}
		lower := strings.ToLower(p.PackageFullName)
		if strings.HasPrefix(lower, strings.ToLower(PackageName)+"_") {
			continue
		}
		name, _, _ := strings.Cut(lower, "_")
		switch name {
		case "microsoft.xbox.devhome", "microsoft.devhome", "microsoft.xbox.shell", "microsoft.windows.shellexperiencehost":
			continue
		}
		label := p.AppName
		if label == "" {
			label = p.PackageFullName
		}
		if !seen[label] {
			seen[label] = true
			apps = append(apps, label)
		}
	}
	return apps
}

type uploadFilePart struct {
	name string
	path string
	size int64
}

// UploadAndInstall uploads the main MSIX and missing x64 dependencies via
// multipart/form-data and polls /api/app/packagemanager/state until completion.
// It never treats HTTP 202 as final success.
func (c *WDPClient) UploadAndInstall(ctx context.Context, mainPath, mainName string, deps []DependencyPackage, onProgress func(sent, total int64)) error {
	var parts []uploadFilePart
	fi, err := os.Stat(mainPath)
	if err != nil {
		return err
	}
	parts = append(parts, uploadFilePart{name: mainName, path: mainPath, size: fi.Size()})
	for _, d := range deps {
		dfi, err := os.Stat(d.Path)
		if err != nil {
			return err
		}
		parts = append(parts, uploadFilePart{name: d.File, path: d.Path, size: dfi.Size()})
	}

	var randBytes [12]byte
	_, _ = rand.Read(randBytes[:])
	boundary := "----RubyBox" + hex.EncodeToString(randBytes[:])

	var totalLen int64
	headers := make([][]byte, len(parts))
	for i, p := range parts {
		h := fmt.Sprintf("--%s\r\nContent-Disposition: form-data; name=%q; filename=%q\r\nContent-Type: application/octet-stream\r\n\r\n",
			boundary, p.name, p.name)
		headers[i] = []byte(h)
		totalLen += int64(len(headers[i])) + p.size + 2 // +\r\n
	}
	closing := []byte("--" + boundary + "--\r\n")
	totalLen += int64(len(closing))

	pr, pw := io.Pipe()
	go func() {
		var sent int64
		buf := make([]byte, 64*1024)
		for i, p := range parts {
			if _, werr := pw.Write(headers[i]); werr != nil {
				_ = pw.CloseWithError(werr)
				return
			}
			f, oerr := os.Open(p.path)
			if oerr != nil {
				_ = pw.CloseWithError(oerr)
				return
			}
			for {
				n, rerr := f.Read(buf)
				if n > 0 {
					if _, werr := pw.Write(buf[:n]); werr != nil {
						_ = f.Close()
						_ = pw.CloseWithError(werr)
						return
					}
					sent += int64(n)
					if onProgress != nil {
						onProgress(sent, totalLen)
					}
				}
				if errors.Is(rerr, io.EOF) {
					break
				}
				if rerr != nil {
					_ = f.Close()
					_ = pw.CloseWithError(rerr)
					return
				}
			}
			_ = f.Close()
			if _, werr := pw.Write([]byte("\r\n")); werr != nil {
				_ = pw.CloseWithError(werr)
				return
			}
		}
		if _, werr := pw.Write(closing); werr != nil {
			_ = pw.CloseWithError(werr)
			return
		}
		_ = pw.Close()
	}()

	uploadPath := "/api/app/packagemanager/package?package=" + url.QueryEscape(mainName)
	status, data, err := c.doRequest(ctx, http.MethodPost, uploadPath, pr, totalLen, "multipart/form-data; boundary="+boundary, 15*time.Minute)
	if err != nil {
		return err
	}
	if status < 200 || status >= 300 {
		return fmt.Errorf("Xbox Device Portal отклонил загрузку пакета (HTTP %d): %s", status, truncateSnippet(string(data), 300))
	}

	// Poll /api/app/packagemanager/state until installation finishes (HTTP 204 means in-progress).
	deadline := time.Now().Add(8 * time.Minute)
	for {
		if time.Now().After(deadline) {
			return errors.New("истекло время ожидания установки пакета на Xbox")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(c.pollInterval()):
		}

		stStatus, stData, stErr := c.doRequest(ctx, http.MethodGet, "/api/app/packagemanager/state", nil, -1, "", 20*time.Second)
		if stErr != nil {
			return fmt.Errorf("потеряна связь с Xbox Device Portal во время установки: %w", stErr)
		}
		if stStatus == http.StatusNoContent {
			continue
		}
		if stStatus != http.StatusOK {
			return diagnoseInstallFailure(stStatus, string(stData))
		}
		var stateResp struct {
			Code     int    `json:"Code"`
			CodeText string `json:"CodeText"`
			Reason   string `json:"Reason"`
			Success  *bool  `json:"Success"`
		}
		if len(bytes.TrimSpace(stData)) > 0 && json.Unmarshal(stData, &stateResp) == nil {
			failed := (stateResp.Success != nil && !*stateResp.Success) || (stateResp.Code != 0 && stateResp.Success == nil)
			if failed {
				detail := strings.TrimSpace(stateResp.Reason)
				if stateResp.CodeText != "" {
					if detail != "" {
						detail += " (" + stateResp.CodeText + ")"
					} else {
						detail = stateResp.CodeText
					}
				}
				return diagnoseInstallFailure(stStatus, detail)
			}
		}
		return nil
	}
}

func diagnoseInstallFailure(status int, detail string) error {
	clean := truncateSnippet(strings.TrimSpace(detail), 400)
	lower := strings.ToLower(clean)
	hint := ""
	if strings.Contains(lower, "cert") || strings.Contains(lower, "sign") || strings.Contains(lower, "publisher") ||
		strings.Contains(lower, "0x800b0109") || strings.Contains(lower, "0x80073cf3") || strings.Contains(lower, "0x80073cfd") ||
		strings.Contains(lower, "0x80073cfb") {
		hint = " Подсказка: build.ps1 сейчас создаёт новый тестовый сертификат на каждый запуск сборки; при смене сертификата подписи UWP-обновление поверх старой версии может отклоняться (не удаляйте приложение вслепую — иначе потеряется LocalFolder с моделью и ключами)."
	}
	if clean == "" {
		return fmt.Errorf("установка пакета на Xbox завершилась ошибкой (HTTP %d).%s", status, hint)
	}
	return fmt.Errorf("установка пакета на Xbox завершилась ошибкой (HTTP %d): %s.%s", status, clean, hint)
}

// LaunchApp attempts to launch the installed RubyBox UWP app via WDP.
// On Xbox Dev Mode, POST /api/taskmanager/app expects base64+URL-encoded
// PackageRelativeId in `appid` (some WDP builds also expect `package`).
func (c *WDPClient) LaunchApp(ctx context.Context, pkg InstalledPackage) error {
	praid := strings.TrimSpace(pkg.PackageRelativeId)
	if praid == "" && pkg.PackageFamilyName != "" {
		praid = pkg.PackageFamilyName + "!App"
	}
	if praid == "" {
		return &LaunchError{StatusCode: 0, Detail: "в метаданных установленного пакета отсутствует PackageRelativeId"}
	}
	if !strings.HasPrefix(praid, PackageName+"_") {
		return &LaunchError{StatusCode: 0, Detail: fmt.Sprintf("неожиданный PackageRelativeId %q (отказ запускать чужое приложение)", praid)}
	}

	b64AppID := base64.StdEncoding.EncodeToString([]byte(praid))
	primaryPath := "/api/taskmanager/app?appid=" + url.QueryEscape(b64AppID)
	status, data, err := c.doRequest(ctx, http.MethodPost, primaryPath, http.NoBody, 0, "", 20*time.Second)
	if err != nil {
		return err
	}
	if status >= 200 && status < 300 {
		return nil
	}

	// Fallback: some Windows Device Portal versions require both appid and package.
	if status == http.StatusBadRequest && pkg.PackageFullName != "" {
		b64Pkg := base64.StdEncoding.EncodeToString([]byte(pkg.PackageFullName))
		fallbackPath := "/api/taskmanager/app?appid=" + url.QueryEscape(b64AppID) + "&package=" + url.QueryEscape(b64Pkg)
		st2, data2, err2 := c.doRequest(ctx, http.MethodPost, fallbackPath, http.NoBody, 0, "", 20*time.Second)
		if err2 != nil {
			return err2
		}
		if st2 >= 200 && st2 < 300 {
			return nil
		}
		return &LaunchError{StatusCode: st2, Detail: truncateSnippet(string(data2), 200)}
	}

	return &LaunchError{StatusCode: status, Detail: truncateSnippet(string(data), 200)}
}

func truncateSnippet(s string, maxLen int) string {
	s = strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(s, "\r", " "), "\n", " "))
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "…"
}
