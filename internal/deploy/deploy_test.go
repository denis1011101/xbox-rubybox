package deploy

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"rubybox/internal/client"
	"rubybox/internal/lan"
)

type memSecretStore struct {
	available bool
	mu        sync.Mutex
	values    map[string]string
}

func (m *memSecretStore) Available() bool { return m.available }
func (m *memSecretStore) key(h, p, u string) string {
	return h + "|" + p + "|" + u
}
func (m *memSecretStore) Store(_ context.Context, h, p, u, pw string) error {
	if !m.available {
		return ErrKeyringUnavailable
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.values == nil {
		m.values = map[string]string{}
	}
	m.values[m.key(h, p, u)] = pw
	return nil
}
func (m *memSecretStore) Lookup(_ context.Context, h, p, u string) (string, error) {
	if !m.available {
		return "", ErrKeyringUnavailable
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	pw, ok := m.values[m.key(h, p, u)]
	if !ok {
		return "", ErrSecretNotFound
	}
	return pw, nil
}
func (m *memSecretStore) Clear(_ context.Context, h, p, u string) error {
	if !m.available {
		return ErrKeyringUnavailable
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.values, m.key(h, p, u))
	return nil
}

func makeSelfSignedCert(t *testing.T) (tls.Certificate, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, sha256HexBytes(der)
}

func buildTestMSIXBytes(t *testing.T, name, publisher, version, arch string, withSig bool) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	manifest := fmt.Sprintf(`<Package><Identity Name="%s" Publisher="%s" Version="%s" ProcessorArchitecture="%s"/></Package>`, name, publisher, version, arch)
	add := func(fname, body string) {
		w, err := zw.Create(fname)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write([]byte(body))
	}
	add("AppxManifest.xml", manifest)
	if withSig {
		add("AppxSignature.p7x", "SIGDATA")
	}
	add("RubyBox.exe", "MZ-FAKE-EXE")
	add("rubybox.dll", "MZ-FAKE-DLL")
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func buildTestDepBytes(t *testing.T, name, version, arch string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.Create("AppxManifest.xml")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fmt.Fprintf(w, `<Package><Identity Name="%s" Publisher="CN=Microsoft" Version="%s" ProcessorArchitecture="%s"/></Package>`, name, version, arch)
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func buildArtifactZip(t *testing.T, version string, extraEntries map[string][]byte) (zipBytes []byte, shaHex string) {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	folder := fmt.Sprintf("RubyBox_%s_x64_Debug_Test/", version)
	entries := map[string][]byte{
		folder + fmt.Sprintf("RubyBox_%s_x64_Debug.msix", version):        buildTestMSIXBytes(t, PackageName, PackagePublisher, version, "x64", true),
		folder + "Dependencies/x64/Microsoft.VCLibs.x64.Debug.14.00.appx": buildTestDepBytes(t, "Microsoft.VCLibs.140.00.Debug", "14.0.30704.0", "x64"),
		folder + "Dependencies/arm/Microsoft.VCLibs.arm.Debug.14.00.appx": buildTestDepBytes(t, "Microsoft.VCLibs.140.00.Debug", "14.0.30704.0", "arm"),
	}
	for k, v := range extraEntries {
		entries[k] = v
	}
	for name, data := range entries {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write(data)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	raw := buf.Bytes()
	sum := sha256.Sum256(raw)
	return raw, hex.EncodeToString(sum[:])
}

func TestArchiveValidationAndSecurity(t *testing.T) {
	dir := t.TempDir()
	raw, sha := buildArtifactZip(t, "0.3.0.0", nil)
	zipPath := filepath.Join(dir, "ok.zip")
	if err := os.WriteFile(zipPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	pkg, err := InspectAndExtractArtifact(zipPath, sha)
	if err != nil {
		t.Fatalf("InspectAndExtractArtifact valid: %v", err)
	}
	defer pkg.Cleanup()
	if pkg.Version.String() != "0.3.0.0" || len(pkg.Dependencies) != 1 || pkg.Dependencies[0].Arch != "x64" {
		t.Fatalf("unexpected extracted pkg: %+v", pkg)
	}

	// Wrong digest rejected.
	if _, err := InspectAndExtractArtifact(zipPath, strings.Repeat("0", 64)); !errors.Is(err, ErrDigestMismatch) {
		t.Fatalf("expected ErrDigestMismatch, got %v", err)
	}

	// Zip Slip rejected.
	badRaw, badSHA := buildArtifactZip(t, "0.3.0.0", map[string][]byte{"../evil.msix": []byte("x")})
	badPath := filepath.Join(dir, "slip.zip")
	_ = os.WriteFile(badPath, badRaw, 0o600)
	if _, err := InspectAndExtractArtifact(badPath, badSHA); err == nil || !strings.Contains(err.Error(), "выхода за пределы") {
		t.Fatalf("expected zip slip error, got %v", err)
	}

	// Ambiguous multiple main MSIX rejected.
	ambRaw, ambSHA := buildArtifactZip(t, "0.3.0.0", map[string][]byte{"extra.msix": buildTestMSIXBytes(t, PackageName, PackagePublisher, "0.3.0.0", "x64", true)})
	ambPath := filepath.Join(dir, "amb.zip")
	_ = os.WriteFile(ambPath, ambRaw, 0o600)
	if _, err := InspectAndExtractArtifact(ambPath, ambSHA); err == nil || !strings.Contains(err.Error(), "несколько основных") {
		t.Fatalf("expected ambiguous error, got %v", err)
	}

	// Unsigned MSIX rejected.
	var unsigBuf bytes.Buffer
	zw := zip.NewWriter(&unsigBuf)
	w, _ := zw.Create("RubyBox_0.3.0.0_x64_Debug.msix")
	_, _ = w.Write(buildTestMSIXBytes(t, PackageName, PackagePublisher, "0.3.0.0", "x64", false))
	_ = zw.Close()
	uSum := sha256.Sum256(unsigBuf.Bytes())
	uPath := filepath.Join(dir, "unsigned.zip")
	_ = os.WriteFile(uPath, unsigBuf.Bytes(), 0o600)
	if _, err := InspectAndExtractArtifact(uPath, hex.EncodeToString(uSum[:])); err == nil || !strings.Contains(err.Error(), "appxsignature.p7x") {
		t.Fatalf("expected missing signature error, got %v", err)
	}
}

func TestGitHubRedirectStripsTokenAndRejectsUntrusted(t *testing.T) {
	zipBytes, zipSHA := buildArtifactZip(t, "0.3.0.0", nil)

	// Separate "Azure Blob" download server that MUST NOT receive Authorization header!
	var blobSawAuth string
	blobSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		blobSawAuth = r.Header.Get("Authorization")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(zipBytes)
	}))
	defer blobSrv.Close()

	// Mock GitHub API server redirecting artifact zip download to blobSrv.
	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer gh-secret-token" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch {
		case strings.HasSuffix(r.URL.Path, "/commits/main"):
			_ = json.NewEncoder(w).Encode(map[string]string{"sha": "ccc3333"})
		case strings.HasSuffix(r.URL.Path, "/workflows/rubybox.yml/runs"):
			// Return a PR run, a fork run, a failed main run, and an older green run.
			_ = json.NewEncoder(w).Encode(map[string]any{
				"workflow_runs": []WorkflowRun{
					{ID: 101, Path: DefaultWorkflow, HeadBranch: "main", HeadSHA: "aaa1111", Event: "pull_request", Status: "completed", Conclusion: "success", Repository: ghRepo{DefaultRepo}, HeadRepository: ghRepo{DefaultRepo}},
					{ID: 102, Path: DefaultWorkflow, HeadBranch: "main", HeadSHA: "bbb2222", Event: "push", Status: "completed", Conclusion: "success", Repository: ghRepo{DefaultRepo}, HeadRepository: ghRepo{"attacker/xbox-rubybox"}},
					{ID: 103, Path: DefaultWorkflow, HeadBranch: "main", HeadSHA: "ccc3333", Event: "push", Status: "completed", Conclusion: "failure", Repository: ghRepo{DefaultRepo}, HeadRepository: ghRepo{DefaultRepo}},
					{ID: 104, Path: DefaultWorkflow, HeadBranch: "main", HeadSHA: "ddd4444", Event: "push", Status: "completed", Conclusion: "success", Repository: ghRepo{DefaultRepo}, HeadRepository: ghRepo{DefaultRepo}},
				},
			})
		case strings.HasSuffix(r.URL.Path, "/runs/104"):
			_ = json.NewEncoder(w).Encode(WorkflowRun{
				ID: 104, Path: DefaultWorkflow, HeadBranch: "main", HeadSHA: "ddd4444", Event: "push", Status: "completed", Conclusion: "success", Repository: ghRepo{DefaultRepo}, HeadRepository: ghRepo{DefaultRepo},
			})
		case strings.HasSuffix(r.URL.Path, "/runs/104/artifacts"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"artifacts": []Artifact{{
					ID:                 16911147288,
					Name:               DefaultArtifactName,
					SizeInBytes:        int64(len(zipBytes)),
					ArchiveDownloadURL: apiSrvURL(r) + "/download/16911147288",
					Digest:             "sha256:" + zipSHA,
				}},
			})
		case strings.HasSuffix(r.URL.Path, "/download/16911147288"):
			http.Redirect(w, r, blobSrv.URL+"/signed-blob.zip", http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	}))
	defer apiSrv.Close()

	gh := &GitHubClient{
		APIBaseURL:        apiSrv.URL,
		TokenProvider:     func(context.Context) (string, error) { return "gh-secret-token", nil },
		AllowLoopbackHTTP: true,
		PollInterval:      10 * time.Millisecond,
	}
	gh.HTTPClient = gh.newHTTPClient()

	// Latest trusted run on main (103) failed -> MUST NOT silently fall back to 104!
	if _, err := gh.ResolveRun(t.Context(), DefaultRepo, DefaultWorkflow, DefaultBranch, 0, time.Second, nil); !errors.Is(err, ErrLatestRunFailed) {
		t.Fatalf("expected ErrLatestRunFailed instead of silent fallback, got %v", err)
	}

	// Explicit --run 104 succeeds, redirects to blobSrv WITHOUT leaking Authorization header, and caches by digest!
	run, err := gh.ResolveRun(t.Context(), DefaultRepo, DefaultWorkflow, DefaultBranch, 104, time.Second, nil)
	if err != nil || run.ID != 104 {
		t.Fatalf("ResolveRun 104: %+v, %v", run, err)
	}
	art, err := gh.ResolveArtifact(t.Context(), DefaultRepo, 104, DefaultArtifactName)
	if err != nil {
		t.Fatal(err)
	}
	cacheDir := t.TempDir()
	zipPath, gotSHA, fromCache, err := gh.DownloadVerifiedArtifact(t.Context(), cacheDir, art, "", nil)
	if err != nil || gotSHA != zipSHA || fromCache {
		t.Fatalf("DownloadVerifiedArtifact: path=%q sha=%q cache=%v err=%v", zipPath, gotSHA, fromCache, err)
	}
	if blobSawAuth != "" {
		t.Fatalf("GitHub Authorization token leaked to redirect host: %q", blobSawAuth)
	}

	// Second call hits digest cache without re-downloading.
	_, _, fromCache2, err := gh.DownloadVerifiedArtifact(t.Context(), cacheDir, art, "", nil)
	if err != nil || !fromCache2 {
		t.Fatalf("expected cache hit on second download: cache=%v err=%v", fromCache2, err)
	}
}

func apiSrvURL(r *http.Request) string {
	return "http://" + r.Host
}

type mockWDP struct {
	mu                sync.Mutex
	server            *httptest.Server
	certSHA256        string
	expectedBasic     string
	sawBasicAuth      bool
	installed         []InstalledPackage
	processes         []RunningProcess
	installUploads    int
	failInstallReason string
	launchStatus      int
	launchCalls       int
	lastLaunchQuery   string
	onLaunch          func()
}

func startMockWDP(t *testing.T, user, pass string, initial []InstalledPackage) *mockWDP {
	t.Helper()
	cert, sha := makeSelfSignedCert(t)
	m := &mockWDP{
		certSHA256:    sha,
		expectedBasic: "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass)),
		installed:     append([]InstalledPackage(nil), initial...),
		launchStatus:  http.StatusOK,
	}
	statePolls := 0
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		defer m.mu.Unlock()
		if r.Header.Get("Authorization") != "" {
			m.sawBasicAuth = true
		}
		if r.Header.Get("Authorization") != m.expectedBasic {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "CSRF-Token", Value: "csrf-ok"})
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/app/packagemanager/packages":
			_ = json.NewEncoder(w).Encode(map[string]any{"InstalledPackages": m.installed})
		case r.Method == http.MethodGet && r.URL.Path == "/api/resourcemanager/processes":
			_ = json.NewEncoder(w).Encode(map[string]any{"Processes": m.processes})
		case r.Method == http.MethodPost && r.URL.Path == "/api/app/packagemanager/package":
			_, _ = io.Copy(io.Discard, r.Body)
			m.installUploads++
			statePolls = 0
			w.WriteHeader(http.StatusAccepted) // 202 — must poll /state!
		case r.Method == http.MethodGet && r.URL.Path == "/api/app/packagemanager/state":
			statePolls++
			if statePolls == 1 {
				w.WriteHeader(http.StatusNoContent)
				return
			}
			if m.failInstallReason != "" {
				_ = json.NewEncoder(w).Encode(map[string]any{"Success": false, "Code": -2147009293, "Reason": m.failInstallReason})
				return
			}
			// Replace old XboxRubyBox entry with current version.
			var kept []InstalledPackage
			for _, p := range m.installed {
				if !strings.HasPrefix(p.PackageFullName, PackageName+"_") {
					kept = append(kept, p)
				}
			}
			kept = append(kept, InstalledPackage{
				PackageFullName:   "XboxRubyBox_" + lan.Version + "_x64__testpub",
				PackageFamilyName: "XboxRubyBox_testpub",
				PackageRelativeId: "XboxRubyBox_testpub!App",
				Name:              PackageName,
			})
			m.installed = kept
			_ = json.NewEncoder(w).Encode(map[string]any{"Success": true, "Code": 0})
		case r.Method == http.MethodPost && r.URL.Path == "/api/taskmanager/app":
			m.launchCalls++
			m.lastLaunchQuery = r.URL.RawQuery
			if m.launchStatus >= 200 && m.launchStatus < 300 {
				if m.onLaunch != nil {
					go m.onLaunch()
				}
				w.WriteHeader(m.launchStatus)
				return
			}
			http.Error(w, "launch rejected", m.launchStatus)
		default:
			http.NotFound(w, r)
		}
	}))
	s.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	s.StartTLS()
	t.Cleanup(s.Close)
	m.server = s
	return m
}

func (m *mockWDP) hostPort() (string, string) {
	h, p, _ := net.SplitHostPort(m.server.Listener.Addr().String())
	return h, p
}

type mockRubyBox struct {
	server    *httptest.Server
	state     *lan.StateStore
	models    *lan.ModelStore
	cfgPath   string
	host      string
	port      string
	activated []string
	mu        sync.Mutex
}

func startMockRubyBox(t *testing.T, modelLoaded bool, busy bool) *mockRubyBox {
	t.Helper()
	stateDir := t.TempDir()
	cert, key, err := lan.LoadOrCreateIdentity(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	ts, err := lan.NewTrustStore(stateDir, cert.Certificate[0], key[16:])
	if err != nil {
		t.Fatal(err)
	}
	ms, err := lan.NewModelStore(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	st := lan.NewStateStore()
	st.AttachTrust(ts)
	if modelLoaded {
		st.SetModel("Qwen2.5-Coder 0.5B", "model.gguf", true)
	} else {
		st.SetNeedsModel()
	}

	rb := &mockRubyBox{state: st, models: ms}
	act := &testActivator{onActivate: func(name string) {
		rb.mu.Lock()
		rb.activated = append(rb.activated, name)
		rb.mu.Unlock()
	}}

	s := httptest.NewUnstartedServer(lan.NewHandlerWithModels(ts, st, ms, act, func(ctx context.Context, task string, onDelta func(string, int) error) (lan.StreamStats, error) {
		_ = onDelta("def square(n)\n  n * n\nend", 8)
		return lan.StreamStats{Tokens: 8, ElapsedMS: 100, TokPerSec: 80}, nil
	}))
	s.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}
	s.StartTLS()
	st.SetReady(s.Listener.Addr().String(), key)
	if busy {
		st.StartTask("running task", "pc")
	}
	t.Cleanup(s.Close)

	// Pair a trusted client config.
	sess, err := lan.StartPair(t.Context(), s.Listener.Addr().String(), "test-pc")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ts.ApprovePairing(sess.PairID); err != nil {
		t.Fatal(err)
	}
	res, err := sess.Poll(t.Context())
	if err != nil || res.Status != "approved" {
		t.Fatalf("pair mock rubybox: %+v, %v", res, err)
	}
	host, port, _ := net.SplitHostPort(s.Listener.Addr().String())
	cfgPath := filepath.Join(t.TempDir(), "config.json")
	if err := client.Save(cfgPath, &client.Config{
		Host:       host,
		Port:       port,
		CertSHA256: sess.CertSHA256,
		DeviceID:   res.DeviceID,
		DeviceName: "test-pc",
		Token:      res.Token,
	}); err != nil {
		t.Fatal(err)
	}
	rb.server = s
	rb.cfgPath = cfgPath
	rb.host = host
	rb.port = port
	return rb
}

type testActivator struct {
	onActivate func(name string)
}

func (a *testActivator) ActivateModel(_, name string) (string, error) {
	if a.onActivate != nil {
		a.onActivate(name)
	}
	return "Loaded " + name, nil
}
func (a *testActivator) UnloadModel() {}

func TestWDPPortalCertChangeBlocksBeforeSendingPassword(t *testing.T) {
	wdpSrv := startMockWDP(t, "dev", "super-secret-pw", nil)
	host, port := wdpSrv.hostPort()

	// Pin a DIFFERENT SHA-256 than wdpSrv's real cert.
	wrongPin := strings.Repeat("a", 64)
	c, err := NewWDPClient(host, port, wrongPin, "dev", "super-secret-pw")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.ListPackages(t.Context()); !errors.Is(err, ErrPortalCertChanged) {
		t.Fatalf("expected ErrPortalCertChanged, got %v", err)
	}
	if wdpSrv.sawBasicAuth {
		t.Fatal("CRITICAL: Basic Auth password was sent despite changed portal certificate!")
	}
}

func TestDeployEndToEndUpgradeIdempotencyAndModelPreserve(t *testing.T) {
	zipBytes, zipSHA := buildArtifactZip(t, lan.Version, nil)
	zipPath := filepath.Join(t.TempDir(), "Xbox-RubyBox-x64.zip")
	if err := os.WriteFile(zipPath, zipBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	// Start mock WDP with 0.2.0.0 already installed + VCLibs already satisfied.
	wdpSrv := startMockWDP(t, "dev", "pw123", []InstalledPackage{
		{PackageFullName: "XboxRubyBox_0.2.0.0_x64__testpub", PackageFamilyName: "XboxRubyBox_testpub", PackageRelativeId: "XboxRubyBox_testpub!App", Name: PackageName},
		{PackageFullName: "Microsoft.VCLibs.140.00.Debug_14.0.30704.0_x64__8wekyb3d8bbwe", Name: "Microsoft.VCLibs.140.00.Debug"},
	})
	host, portalPort := wdpSrv.hostPort()

	// Start mock RubyBox with model ALREADY loaded (must preserve it without re-uploading!).
	rb := startMockRubyBox(t, true, false)

	secrets := &memSecretStore{available: true}
	_ = secrets.Store(t.Context(), host, portalPort, "dev", "pw123")

	deployCfgPath := filepath.Join(t.TempDir(), "deploy.json")
	cfg := &Config{
		Host:             host,
		PortalPort:       portalPort,
		PortalCertSHA256: wdpSrv.certSHA256,
		PortalUsername:   "dev",
		SecretBackend:    BackendSecretService,
		CacheDir:         t.TempDir(),
	}
	cfg.ApplyDefaults()

	var logBuf bytes.Buffer
	deps := &Dependencies{
		Secrets:       secrets,
		Out:           &logBuf,
		ReadyPollStep: 20 * time.Millisecond,
		NewWDP: func(h, p, fp, u, pw string) (*WDPClient, error) {
			c, err := NewWDPClient(h, p, fp, u, pw)
			if err != nil {
				return nil, err
			}
			c.PollInterval = 15 * time.Millisecond
			return c, nil
		},
	}

	opts := DeployOptions{
		DeployConfigPath: deployCfgPath,
		RubyConfigPath:   rb.cfgPath,
		RubyPort:         rb.port,
		ZipPath:          zipPath,
		ExpectedSHA256:   zipSHA,
		Smoke:            true,
		LockDir:          t.TempDir(),
		ReadyWaitTimeout: 2 * time.Second,
	}

	// 1. Dry-run makes zero changes to Xbox.
	dryOpts := opts
	dryOpts.DryRun = true
	if _, err := RunOnce(t.Context(), cfg, dryOpts, deps); err != nil {
		t.Fatalf("dry-run failed: %v\n%s", err, logBuf.String())
	}
	if wdpSrv.installUploads != 0 || wdpSrv.launchCalls != 0 {
		t.Fatalf("dry-run mutated console: uploads=%d launches=%d", wdpSrv.installUploads, wdpSrv.launchCalls)
	}

	// 2. Real upgrade 0.2.0.0 -> current version + smoke check + model preserved.
	logBuf.Reset()
	rep, err := RunOnce(t.Context(), cfg, opts, deps)
	if err != nil {
		t.Fatalf("RunOnce upgrade failed: %v\n%s", err, logBuf.String())
	}
	if wdpSrv.installUploads != 1 {
		t.Fatalf("installUploads=%d want 1", wdpSrv.installUploads)
	}
	if !strings.Contains(rep.Model, "сохранена активная модель") || !strings.Contains(rep.Ready, "smoke OK") {
		t.Fatalf("unexpected report: %+v", rep)
	}
	if strings.Contains(logBuf.String(), "pw123") {
		t.Fatal("WDP password leaked into deploy logs")
	}

	// 3. Re-running the same deploy skips installation completely (idempotent!).
	logBuf.Reset()
	rep2, err := RunOnce(t.Context(), cfg, opts, deps)
	if err != nil {
		t.Fatalf("second RunOnce failed: %v", err)
	}
	if wdpSrv.installUploads != 1 {
		t.Fatalf("expected skip on second run, uploads=%d", wdpSrv.installUploads)
	}
	if !strings.Contains(rep2.Install, "пропущена") {
		t.Fatalf("expected skipped install report, got %+v", rep2)
	}
}

func TestDeployFailureScenarios(t *testing.T) {
	zipBytes, zipSHA := buildArtifactZip(t, lan.Version, nil)
	zipPath := filepath.Join(t.TempDir(), "Xbox-RubyBox-x64.zip")
	_ = os.WriteFile(zipPath, zipBytes, 0o600)

	makeEnv := func(wdpSrv *mockWDP, rb *mockRubyBox) (*Config, DeployOptions, *Dependencies, *bytes.Buffer) {
		host, portalPort := wdpSrv.hostPort()
		secrets := &memSecretStore{available: true}
		_ = secrets.Store(t.Context(), host, portalPort, "dev", "pw")
		cfg := &Config{
			Host:             host,
			PortalPort:       portalPort,
			PortalCertSHA256: wdpSrv.certSHA256,
			PortalUsername:   "dev",
			SecretBackend:    BackendSecretService,
			CacheDir:         t.TempDir(),
		}
		cfg.ApplyDefaults()
		var buf bytes.Buffer
		deps := &Dependencies{
			Secrets:       secrets,
			Out:           &buf,
			ReadyPollStep: 20 * time.Millisecond,
			NewWDP: func(h, p, fp, u, pw string) (*WDPClient, error) {
				c, err := NewWDPClient(h, p, fp, u, pw)
				if err != nil {
					return nil, err
				}
				c.PollInterval = 15 * time.Millisecond
				return c, nil
			},
		}
		opts := DeployOptions{
			DeployConfigPath: filepath.Join(t.TempDir(), "deploy.json"),
			RubyConfigPath:   rb.cfgPath,
			RubyPort:         rb.port,
			ZipPath:          zipPath,
			ExpectedSHA256:   zipSHA,
			LockDir:          t.TempDir(),
			ReadyWaitTimeout: 120 * time.Millisecond,
		}
		return cfg, opts, deps, &buf
	}

	t.Run("watch defers unpaired active RubyBox and foreign games", func(t *testing.T) {
		for _, pkg := range []string{"Microsoft.SomeGame_1.0.0.0_x64__vendor", "XboxRubyBox_0.2.0.0_x64__testpub"} {
			wdp := startMockWDP(t, "dev", "pw", nil)
			wdp.processes = []RunningProcess{{PackageFullName: pkg, IsRunning: true}}
			rb := startMockRubyBox(t, true, true)
			cfg, opts, deps, _ := makeEnv(wdp, rb)
			opts.Watch = true
			opts.RubyConfigPath = filepath.Join(t.TempDir(), "absent")
			_, err := RunOnce(t.Context(), cfg, opts, deps)
			if (!errors.Is(err, ErrConsoleBusy) && !errors.Is(err, ErrForeignAppRunning)) || wdp.installUploads != 0 {
				t.Fatalf("unguarded install for %s: %v", pkg, err)
			}
		}
	})
	t.Run("busy console deferred", func(t *testing.T) {
		wdpSrv := startMockWDP(t, "dev", "pw", nil)
		rb := startMockRubyBox(t, true, true) // busy=true!
		cfg, opts, deps, _ := makeEnv(wdpSrv, rb)
		if _, err := RunOnce(t.Context(), cfg, opts, deps); !errors.Is(err, ErrConsoleBusy) {
			t.Fatalf("expected ErrConsoleBusy, got %v", err)
		}
		if wdpSrv.installUploads != 0 {
			t.Fatal("must not install while RubyBox is busy")
		}
	})

	t.Run("install failure diagnosed without claiming success on 202", func(t *testing.T) {
		wdpSrv := startMockWDP(t, "dev", "pw", nil)
		wdpSrv.failInstallReason = "0x800B0109 certificate signature mismatch"
		rb := startMockRubyBox(t, true, false)
		cfg, opts, deps, _ := makeEnv(wdpSrv, rb)
		_, err := RunOnce(t.Context(), cfg, opts, deps)
		if err == nil || !strings.Contains(err.Error(), "build.ps1") {
			t.Fatalf("expected cert diagnostic install error, got %v", err)
		}
	})

	t.Run("launch HTTP 400 reports install succeeded and asks manual launch", func(t *testing.T) {
		wdpSrv := startMockWDP(t, "dev", "pw", nil)
		wdpSrv.launchStatus = http.StatusBadRequest
		rb := startMockRubyBox(t, true, false)
		rb.server.Close() // simulate RubyBox not running after install
		cfg, opts, deps, _ := makeEnv(wdpSrv, rb)
		_, err := RunOnce(t.Context(), cfg, opts, deps)
		var manual *ManualActionError
		if !errors.As(err, &manual) || !strings.Contains(manual.Message, "Dev Home") {
			t.Fatalf("expected ManualActionError guiding Dev Home launch, got %v", err)
		}
		// Should have tried primary (appid only) + fallback (appid+package) = 2 calls!
		if wdpSrv.launchCalls != 2 {
			t.Fatalf("launchCalls=%d want 2 (primary + fallback)", wdpSrv.launchCalls)
		}
	})

	t.Run("unpaired launch waits for listener before requesting a code", func(t *testing.T) {
		wdp := startMockWDP(t, "dev", "pw", nil)
		wdp.launchStatus = http.StatusBadRequest
		rb := startMockRubyBox(t, false, false)
		rb.server.Close()
		cfg, opts, deps, _ := makeEnv(wdp, rb)
		opts.RubyConfigPath = filepath.Join(t.TempDir(), "missing.json")
		opts.InteractiveTTY = true
		deps.OfferPair = func(context.Context, string, string, string) error {
			t.Fatal("pair requested before app started")
			return nil
		}
		start := time.Now()
		_, err := RunOnce(t.Context(), cfg, opts, deps)
		var manual *ManualActionError
		if !errors.As(err, &manual) || manual.Key != "manual-launch-required" || time.Since(start) < opts.ReadyWaitTimeout {
			t.Fatalf("expected launch wait and manual action, got %v", err)
		}
	})

	t.Run("missing configured sources file stops model upload", func(t *testing.T) {
		wdp := startMockWDP(t, "dev", "pw", nil)
		rb := startMockRubyBox(t, false, false)
		cfg, opts, deps, _ := makeEnv(wdp, rb)
		cfg.ModelPath = filepath.Join(t.TempDir(), "model.gguf")
		cfg.SourcesPath = filepath.Join(t.TempDir(), "sources.json")
		if err := os.WriteFile(cfg.ModelPath, append([]byte("GGUF"), make([]byte, 4096)...), 0600); err != nil {
			t.Fatal(err)
		}
		_, err := RunOnce(t.Context(), cfg, opts, deps)
		var manual *ManualActionError
		if !errors.As(err, &manual) || manual.Key != "model-sources-unavailable" || len(rb.activated) != 0 {
			t.Fatalf("expected failure before upload, got %v", err)
		}
	})

	t.Run("existing model on xbox selected without re-upload", func(t *testing.T) {
		wdpSrv := startMockWDP(t, "dev", "pw", []InstalledPackage{
			{PackageFullName: "XboxRubyBox_" + lan.Version + "_x64__testpub", PackageRelativeId: "XboxRubyBox_testpub!App", Name: PackageName},
		})
		rb := startMockRubyBox(t, false, false) // needs_model!
		// Pre-populate model.gguf inside Xbox LocalFolder AND matching local model.gguf.
		modelData := append([]byte("GGUF"), bytes.Repeat([]byte{0x42}, 4096)...)
		localModel := filepath.Join(t.TempDir(), "model.gguf")
		_ = os.WriteFile(localModel, modelData, 0o600)
		localSHA, _, _ := FileSHA256(localModel)
		if _, _, err := rb.models.SaveStream("model.gguf", bytes.NewReader(modelData), localSHA, int64(len(modelData)), nil); err != nil {
			t.Fatal(err)
		}

		cfg, opts, deps, _ := makeEnv(wdpSrv, rb)
		cfg.ModelPath = localModel
		rep, err := RunOnce(t.Context(), cfg, opts, deps)
		if err != nil {
			t.Fatalf("RunOnce select existing model: %v", err)
		}
		if cfg.LastDeployed != nil {
			t.Fatal("unverified archive recorded as installed")
		}
		if !strings.Contains(rep.Model, "без повторной передачи") {
			t.Fatalf("expected reuse without re-upload, got %q", rep.Model)
		}
	})

	t.Run("refuses downgrade", func(t *testing.T) {
		wdpSrv := startMockWDP(t, "dev", "pw", []InstalledPackage{
			{PackageFullName: "XboxRubyBox_99.0.0.0_x64__testpub", PackageRelativeId: "XboxRubyBox_testpub!App", Name: PackageName},
		})
		rb := startMockRubyBox(t, true, false)
		cfg, opts, deps, _ := makeEnv(wdpSrv, rb)
		if _, err := RunOnce(t.Context(), cfg, opts, deps); !errors.Is(err, ErrDowngrade) {
			t.Fatalf("expected ErrDowngrade, got %v", err)
		}
	})
}

func TestWatchSkipsAlreadyDeployedAndStopsCleanly(t *testing.T) {
	zipBytes, zipSHA := buildArtifactZip(t, "0.3.0.0", nil)
	var apiHits int
	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		apiHits++
		switch {
		case strings.HasSuffix(r.URL.Path, "/commits/main"):
			_ = json.NewEncoder(w).Encode(map[string]string{"sha": "098fa833d99786df333ac5df1e15553337b3fe75"})
		case strings.HasSuffix(r.URL.Path, "/workflows/rubybox.yml/runs"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"workflow_runs": []WorkflowRun{{
					ID: 49604759855, Path: DefaultWorkflow, HeadBranch: "main", HeadSHA: "098fa833d99786df333ac5df1e15553337b3fe75",
					Event: "push", Status: "completed", Conclusion: "success",
					Repository: ghRepo{DefaultRepo}, HeadRepository: ghRepo{DefaultRepo},
				}},
			})
		case strings.HasSuffix(r.URL.Path, "/runs/49604759855/artifacts"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"artifacts": []Artifact{{
					ID: 16911147288, Name: DefaultArtifactName, SizeInBytes: int64(len(zipBytes)),
					ArchiveDownloadURL: "http://" + r.Host + "/unused", Digest: "sha256:" + zipSHA,
				}},
			})
		}
	}))
	defer apiSrv.Close()

	ctx, cancel := context.WithTimeout(t.Context(), 120*time.Millisecond)
	defer cancel()

	cfg := &Config{
		Host:             "127.0.0.1",
		PortalPort:       "11443",
		PortalCertSHA256: strings.Repeat("b", 64),
		LastDeployed:     &LastDeployment{ArtifactSHA256: zipSHA, PackageVersion: "0.3.0.0"},
		CacheDir:         t.TempDir(),
	}
	cfg.ApplyDefaults()
	gh := &GitHubClient{APIBaseURL: apiSrv.URL, TokenProvider: func(context.Context) (string, error) { return "tok", nil }, AllowLoopbackHTTP: true}
	gh.HTTPClient = gh.newHTTPClient()

	wdpCalled := false
	var buf bytes.Buffer
	deps := &Dependencies{
		GitHub: gh,
		Out:    &buf,
		NewWDP: func(string, string, string, string, string) (*WDPClient, error) {
			wdpCalled = true
			return nil, errors.New("should not touch WDP when artifact already deployed")
		},
	}

	if err := Watch(ctx, cfg, DeployOptions{WatchInterval: 30 * time.Millisecond}, deps); err != nil {
		t.Fatalf("Watch returned error on cancel: %v", err)
	}
	if apiHits < 2 {
		t.Fatalf("expected watch to poll GitHub, hits=%d", apiHits)
	}
	if wdpCalled {
		t.Fatal("watch must not re-deploy already deployed artifact")
	}
}

func TestRunSetupCertPinningAndNoPlaintextFallback(t *testing.T) {
	wdpSrv := startMockWDP(t, "dev", "my-top-secret-pw", nil)
	host, port := wdpSrv.hostPort()
	deployCfgPath := filepath.Join(t.TempDir(), "deploy.json")

	// 1. User rejects fingerprint -> aborts BEFORE asking password or hitting WDP!
	var buf bytes.Buffer
	_, err := RunSetup(t.Context(), SetupOptions{
		Host:             host,
		PortalPort:       port,
		DeployConfigPath: deployCfgPath,
	}, &Dependencies{
		Out:     &buf,
		Secrets: &memSecretStore{available: false},
		PromptLine: func(string) (string, error) {
			return "n", nil
		},
		PromptHidden: func(string) (string, error) {
			t.Fatal("must not ask for password before fingerprint is confirmed")
			return "", nil
		},
	})
	if err == nil || !strings.Contains(err.Error(), "не подтверждён") {
		t.Fatalf("expected unconfirmed cert error, got %v", err)
	}
	if wdpSrv.sawBasicAuth {
		t.Fatal("sent Basic Auth despite user rejecting cert")
	}

	// 2. User confirms fingerprint, keyring unavailable -> saves deploy.json (0600) with ZERO password!
	answers := []string{"y", "dev"}
	ansIdx := 0
	buf.Reset()
	cfg, err := RunSetup(t.Context(), SetupOptions{
		Host:             host,
		PortalPort:       port,
		DeployConfigPath: deployCfgPath,
		RubyConfigPath:   filepath.Join(t.TempDir(), "missing-ruby.json"),
		StorePassword:    true,
	}, &Dependencies{
		Out:     &buf,
		Secrets: &memSecretStore{available: false},
		GitHub: &GitHubClient{
			TokenProvider: func(context.Context) (string, error) { return "", ErrGitHubAuthRequired },
		},
		PromptLine: func(string) (string, error) {
			a := answers[ansIdx]
			ansIdx++
			return a, nil
		},
		PromptHidden: func(string) (string, error) {
			return "my-top-secret-pw", nil
		},
	})
	if err != nil {
		t.Fatalf("RunSetup failed: %v\n%s", err, buf.String())
	}
	if cfg.SecretBackend != BackendNone {
		t.Fatalf("expected SecretBackend=%q when keyring missing, got %q", BackendNone, cfg.SecretBackend)
	}
	rawCfg, err := os.ReadFile(deployCfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawCfg), "my-top-secret-pw") || strings.Contains(buf.String(), "my-top-secret-pw") {
		t.Fatal("CRITICAL: WDP password leaked into deploy.json or logs!")
	}
	if !strings.Contains(buf.String(), "gh auth login") {
		t.Fatalf("expected gh auth login guidance when gh unauthenticated, got:\n%s", buf.String())
	}

	// 3. Re-running setup against a changed cert WITHOUT --reverify-cert must stop!
	wdpSrv2 := startMockWDP(t, "dev", "my-top-secret-pw", nil)
	host2, port2 := wdpSrv2.hostPort()
	cfg.PortalPort = port2
	cfg.Host = host2
	_ = SaveConfig(deployCfgPath, cfg)

	_, err = RunSetup(t.Context(), SetupOptions{
		Host:             host2,
		PortalPort:       port2,
		DeployConfigPath: deployCfgPath,
	}, &Dependencies{
		Out:     &buf,
		Secrets: &memSecretStore{available: false},
		PromptLine: func(string) (string, error) {
			t.Fatal("must stop before prompting when cert changed without --reverify-cert")
			return "", nil
		},
		PromptHidden: func(string) (string, error) { return "", nil },
	})
	if !errors.Is(err, ErrPortalCertChanged) {
		t.Fatalf("expected ErrPortalCertChanged without --reverify-cert, got %v", err)
	}
}
