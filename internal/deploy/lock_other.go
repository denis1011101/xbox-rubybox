//go:build !unix

package deploy

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
)

var lockSafeRE = regexp.MustCompile(`[^A-Za-z0-9._-]`)

// HostLock holds a best-effort lock file on non-Unix platforms.
type HostLock struct {
	file *os.File
	path string
}

// Close releases and removes the lock file.
func (l *HostLock) Close() error {
	if l == nil || l.file == nil {
		return nil
	}
	err := l.file.Close()
	_ = os.Remove(l.path)
	l.file = nil
	return err
}

// AcquireHostLock creates an exclusive lock file for host.
func AcquireHostLock(lockDir, host string) (*HostLock, error) {
	if lockDir == "" {
		lockDir = filepath.Join(os.TempDir(), "xbox-rubybox-deploy")
	}
	if err := os.MkdirAll(lockDir, 0o700); err != nil {
		return nil, err
	}
	name := "deploy-" + lockSafeRE.ReplaceAllString(host, "_") + ".lock"
	path := filepath.Join(lockDir, name)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return nil, errors.New("на эту консоль уже выполняется другой деплой")
		}
		return nil, err
	}
	return &HostLock{file: f, path: path}, nil
}
