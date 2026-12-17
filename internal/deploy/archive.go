package deploy

import (
	"archive/zip"
	"crypto/subtle"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

const (
	maxArtifactEntries    = 128
	maxManifestXMLBytes   = 1 << 20
	maxTotalExtractBytes  = 700 << 20
	maxSingleExtractBytes = 650 << 20
)

// DependencyPackage holds metadata and extracted path of one x64 MSIX/APPX dependency.
type DependencyPackage struct {
	Name    string
	Version Version
	Arch    string
	File    string // basename
	Path    string // extracted path on disk
	Size    int64
}

// ExtractedPackage holds the verified main RubyBox MSIX and x64 dependencies.
type ExtractedPackage struct {
	ZipSHA256    string
	MainName     string
	MainPath     string
	MainSize     int64
	PackageName  string
	Publisher    string
	Arch         string
	Version      Version
	Dependencies []DependencyPackage
	StageDir     string
}

// Cleanup removes the temporary extraction directory.
func (e *ExtractedPackage) Cleanup() {
	if e != nil && e.StageDir != "" {
		_ = os.RemoveAll(e.StageDir)
		e.StageDir = ""
	}
}

type appxManifestXML struct {
	Identity struct {
		Name                  string `xml:"Name,attr"`
		Publisher             string `xml:"Publisher,attr"`
		Version               string `xml:"Version,attr"`
		ProcessorArchitecture string `xml:"ProcessorArchitecture,attr"`
	} `xml:"Identity"`
}

func normalizeZipEntryPath(raw string) (string, error) {
	if raw == "" || strings.ContainsRune(raw, 0) {
		return "", errors.New("пустое или некорректное имя файла в архиве")
	}
	p := strings.ReplaceAll(raw, `\`, "/")
	if strings.HasPrefix(p, "/") {
		return "", fmt.Errorf("запрещённый абсолютный путь в архиве: %q", raw)
	}
	if strings.Contains(p, ":") {
		return "", fmt.Errorf("запрещённый путь в архиве: %q", raw)
	}
	cleaned := path.Clean(p)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return "", fmt.Errorf("попытка выхода за пределы каталога в архиве: %q", raw)
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return "", fmt.Errorf("попытка выхода за пределы каталога в архиве: %q", raw)
		}
	}
	return cleaned, nil
}

func isPackageExt(name string) bool {
	lower := strings.ToLower(name)
	return strings.HasSuffix(lower, ".msix") || strings.HasSuffix(lower, ".appx")
}

// InspectAndExtractArtifact verifies zipPath's SHA-256, guards against zip slip
// and zip bombs, extracts ONLY the single RubyBox x64 package and Dependencies/x64,
// and validates AppxManifest.xml + AppxSignature.p7x + RubyBox.exe + rubybox.dll.
func InspectAndExtractArtifact(zipPath, expectedSHA256 string) (*ExtractedPackage, error) {
	want := strings.ToLower(strings.TrimSpace(expectedSHA256))
	if len(want) != 64 {
		return nil, errors.New("для проверки архива требуется SHA-256 (64 hex-символа)")
	}
	gotSHA, _, err := FileSHA256(zipPath)
	if err != nil {
		return nil, err
	}
	if subtle.ConstantTimeCompare([]byte(gotSHA), []byte(want)) != 1 {
		return nil, fmt.Errorf("%w: файл %s имеет SHA-256 %s, ожидалось %s", ErrDigestMismatch, filepath.Base(zipPath), gotSHA, want)
	}

	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return nil, fmt.Errorf("не удалось открыть ZIP-артефакт: %w", err)
	}
	defer zr.Close()

	if len(zr.File) > maxArtifactEntries {
		return nil, fmt.Errorf("в архиве слишком много записей (%d > %d)", len(zr.File), maxArtifactEntries)
	}

	var mainEntries []*zip.File
	var depEntries []*zip.File
	var totalUncompressed uint64

	for _, f := range zr.File {
		if f.FileInfo().IsDir() {
			continue
		}
		if f.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("запрещена символическая ссылка в архиве: %q", f.Name)
		}
		clean, err := normalizeZipEntryPath(f.Name)
		if err != nil {
			return nil, err
		}
		if !isPackageExt(clean) {
			continue
		}
		totalUncompressed += f.UncompressedSize64
		if f.UncompressedSize64 > maxSingleExtractBytes || totalUncompressed > maxTotalExtractBytes {
			return nil, errors.New("архив превышает допустимый размер распаковки")
		}

		lower := strings.ToLower(clean)
		switch {
		case strings.Contains(lower, "/dependencies/x64/") || strings.HasPrefix(lower, "dependencies/x64/"):
			depEntries = append(depEntries, f)
		case strings.Contains(lower, "/dependencies/") || strings.HasPrefix(lower, "dependencies/"):
			// Explicitly ignore non-x64 dependencies (arm/arm64/x86) if present in older zips.
			continue
		default:
			mainEntries = append(mainEntries, f)
		}
	}

	if len(mainEntries) == 0 {
		return nil, errors.New("в архиве не найден основной пакет .msix/.appx")
	}
	if len(mainEntries) > 1 {
		names := make([]string, len(mainEntries))
		for i, e := range mainEntries {
			names[i] = e.Name
		}
		return nil, fmt.Errorf("в архиве найдено несколько основных пакетов (%s) — неоднозначный артефакт", strings.Join(names, ", "))
	}

	stageDir, err := os.MkdirTemp("", "rubybox-stage-*")
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(stageDir, 0o700); err != nil {
		_ = os.RemoveAll(stageDir)
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			_ = os.RemoveAll(stageDir)
		}
	}()

	var extractedTotal int64
	extractOne := func(zf *zip.File, subDir string) (string, string, int64, error) {
		base := path.Base(strings.ReplaceAll(zf.Name, `\`, "/"))
		if base == "" || base == "." || base == ".." {
			return "", "", 0, fmt.Errorf("некорректное имя файла %q", zf.Name)
		}
		targetDir := stageDir
		if subDir != "" {
			targetDir = filepath.Join(stageDir, subDir)
			if err := os.MkdirAll(targetDir, 0o700); err != nil {
				return "", "", 0, err
			}
		}
		dest := filepath.Join(targetDir, base)
		if _, err := os.Stat(dest); err == nil {
			return "", "", 0, fmt.Errorf("дублирующийся файл %q в архиве", base)
		}
		rc, err := zf.Open()
		if err != nil {
			return "", "", 0, err
		}
		defer rc.Close()

		out, err := os.OpenFile(dest, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			return "", "", 0, err
		}
		n, copyErr := io.Copy(out, io.LimitReader(rc, maxSingleExtractBytes+1))
		closeErr := out.Close()
		if copyErr != nil {
			return "", "", 0, copyErr
		}
		if closeErr != nil {
			return "", "", 0, closeErr
		}
		if n > maxSingleExtractBytes {
			return "", "", 0, fmt.Errorf("файл %q превышает лимит размера при распаковке", base)
		}
		extractedTotal += n
		if extractedTotal > maxTotalExtractBytes {
			return "", "", 0, errors.New("общий размер распакованных файлов превышает лимит")
		}
		return dest, base, n, nil
	}

	mainPath, mainBase, mainSize, err := extractOne(mainEntries[0], "")
	if err != nil {
		return nil, err
	}

	ident, err := validateMainMSIX(mainPath)
	if err != nil {
		return nil, err
	}

	deps := make([]DependencyPackage, 0, len(depEntries))
	for _, df := range depEntries {
		depPath, depBase, depSize, err := extractOne(df, "deps-x64")
		if err != nil {
			return nil, err
		}
		depIdent, err := readPackageIdentity(depPath)
		if err != nil {
			return nil, fmt.Errorf("зависимость %s: %w", depBase, err)
		}
		if !strings.EqualFold(depIdent.Arch, PackageArch) {
			return nil, fmt.Errorf("зависимость %s имеет архитектуру %q вместо x64", depBase, depIdent.Arch)
		}
		deps = append(deps, DependencyPackage{
			Name:    depIdent.Name,
			Version: depIdent.Version,
			Arch:    depIdent.Arch,
			File:    depBase,
			Path:    depPath,
			Size:    depSize,
		})
	}
	sort.Slice(deps, func(i, j int) bool { return deps[i].File < deps[j].File })

	ok = true
	return &ExtractedPackage{
		ZipSHA256:    want,
		MainName:     mainBase,
		MainPath:     mainPath,
		MainSize:     mainSize,
		PackageName:  ident.Name,
		Publisher:    ident.Publisher,
		Arch:         ident.Arch,
		Version:      ident.Version,
		Dependencies: deps,
		StageDir:     stageDir,
	}, nil
}

type parsedIdentity struct {
	Name      string
	Publisher string
	Arch      string
	Version   Version
}

func readPackageIdentity(pkgPath string) (parsedIdentity, error) {
	zr, err := zip.OpenReader(pkgPath)
	if err != nil {
		return parsedIdentity{}, fmt.Errorf("не удалось открыть пакет: %w", err)
	}
	defer zr.Close()
	for _, f := range zr.File {
		if strings.EqualFold(f.Name, "AppxManifest.xml") {
			rc, err := f.Open()
			if err != nil {
				return parsedIdentity{}, err
			}
			data, rerr := io.ReadAll(io.LimitReader(rc, maxManifestXMLBytes+1))
			_ = rc.Close()
			if rerr != nil {
				return parsedIdentity{}, rerr
			}
			if len(data) > maxManifestXMLBytes {
				return parsedIdentity{}, errors.New("AppxManifest.xml слишком большой")
			}
			var doc appxManifestXML
			if err := xml.Unmarshal(data, &doc); err != nil {
				return parsedIdentity{}, fmt.Errorf("ошибка разбора AppxManifest.xml: %w", err)
			}
			ver, err := ParseVersion(doc.Identity.Version)
			if err != nil {
				return parsedIdentity{}, err
			}
			return parsedIdentity{
				Name:      doc.Identity.Name,
				Publisher: doc.Identity.Publisher,
				Arch:      doc.Identity.ProcessorArchitecture,
				Version:   ver,
			}, nil
		}
	}
	return parsedIdentity{}, errors.New("в пакете отсутствует AppxManifest.xml")
}

func validateMainMSIX(pkgPath string) (parsedIdentity, error) {
	ident, err := readPackageIdentity(pkgPath)
	if err != nil {
		return parsedIdentity{}, err
	}
	if ident.Name != PackageName {
		return parsedIdentity{}, fmt.Errorf("неожиданное имя пакета %q (ожидалось %q)", ident.Name, PackageName)
	}
	if ident.Publisher != PackagePublisher {
		return parsedIdentity{}, fmt.Errorf("неожиданный издатель пакета %q (ожидался %q)", ident.Publisher, PackagePublisher)
	}
	if !strings.EqualFold(ident.Arch, PackageArch) {
		return parsedIdentity{}, fmt.Errorf("неожиданная архитектура пакета %q (ожидалась x64)", ident.Arch)
	}

	zr, err := zip.OpenReader(pkgPath)
	if err != nil {
		return parsedIdentity{}, err
	}
	defer zr.Close()

	required := map[string]bool{
		"appxsignature.p7x": false,
		"rubybox.exe":       false,
		"rubybox.dll":       false,
	}
	for _, f := range zr.File {
		key := strings.ToLower(strings.ReplaceAll(f.Name, `\`, "/"))
		if _, wanted := required[key]; wanted && f.UncompressedSize64 > 0 {
			required[key] = true
		}
	}
	for name, present := range required {
		if !present {
			return parsedIdentity{}, fmt.Errorf("в пакете MSIX отсутствует обязательный непустой файл %s", name)
		}
	}
	return ident, nil
}
