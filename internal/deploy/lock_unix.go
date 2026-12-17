//go:build unix

package deploy

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"syscall"
)

var lockSafeRE = regexp.MustCompile(`[^A-Za-z0-9._-]`)

// HostLock ensures only one deploy runs against a given Xbox host at a time.
type HostLock struct {
	file *os.File
}

// Close releases the exclusive advisory lock.
func (l *HostLock) Close() error {
	if l == nil || l.file == nil {
		return nil
	}
	_ = syscall.Flock(int(l.file.Fd()), syscall.LOCK_UN)
	err := l.file.Close()
	l.file = nil
	return err
}

// AcquireHostLock takes a non-blocking exclusive lock for host under lockDir.
func AcquireHostLock(lockDir, host string) (*HostLock, error) {
	if lockDir == "" {
		lockDir = filepath.Join(os.TempDir(), "xbox-rubybox-deploy")
	}
	if err := os.MkdirAll(lockDir, 0o700); err != nil {
		return nil, err
	}
	name := "deploy-" + lockSafeRE.ReplaceAllString(host, "_") + ".lock"
	f, err := os.OpenFile(filepath.Join(lockDir, name), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		return nil, errors.New("на эту консоль уже выполняется другой деплой")
	}
	return &HostLock{file: f}, nil
}
