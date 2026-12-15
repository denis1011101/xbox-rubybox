//go:build !unix

package agterm

import (
	"errors"
	"os"
	"path/filepath"
)

// PaneLock holds a best-effort lock file on non-Unix platforms so the package
// compiles cleanly everywhere (agterm itself is Linux/macOS).
type PaneLock struct {
	file *os.File
	path string
}

// Close closes and removes the lock file.
func (l *PaneLock) Close() error {
	if l == nil || l.file == nil {
		return nil
	}
	err := l.file.Close()
	_ = os.Remove(l.path)
	l.file = nil
	return err
}

// AcquirePaneLock creates an exclusive lock file for one pane.
func (c *Client) AcquirePaneLock() (*PaneLock, error) {
	if c.Env.PaneID == "" {
		return nil, errors.New("AGTERM_PANE_ID не задан")
	}
	if err := os.MkdirAll(c.StateDir, 0o700); err != nil {
		return nil, err
	}
	lockPath := filepath.Join(c.StateDir, "xbox-pane-"+safeKey(c.Env.PaneID)+".lock")
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return nil, errors.New("другой экземпляр xbox-mailbox уже слушает эту панель")
		}
		return nil, err
	}
	return &PaneLock{file: f, path: lockPath}, nil
}
