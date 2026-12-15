//go:build unix

package agterm

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
)

// PaneLock holds an exclusive advisory lock for one agterm pane listener.
type PaneLock struct {
	file *os.File
}

// Close releases the flock and closes the underlying descriptor.
func (l *PaneLock) Close() error {
	if l == nil || l.file == nil {
		return nil
	}
	_ = syscall.Flock(int(l.file.Fd()), syscall.LOCK_UN)
	err := l.file.Close()
	l.file = nil
	return err
}

// AcquirePaneLock ensures only one xbox-mailbox listener runs on a pane.
func (c *Client) AcquirePaneLock() (*PaneLock, error) {
	if c.Env.PaneID == "" {
		return nil, errors.New("AGTERM_PANE_ID не задан")
	}
	if err := os.MkdirAll(c.StateDir, 0o700); err != nil {
		return nil, err
	}
	lockPath := filepath.Join(c.StateDir, "xbox-pane-"+safeKey(c.Env.PaneID)+".lock")
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		return nil, errors.New("другой экземпляр xbox-mailbox уже слушает эту панель")
	}
	return &PaneLock{file: f}, nil
}
