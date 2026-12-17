//go:build !linux

package deploy

import (
	"errors"
	"io"
)

// ReadHiddenLine is only supported on Linux TTYs in this stdlib-only build.
func ReadHiddenLine(_ string, _ io.Writer) (string, error) {
	return "", errors.New("скрытый ввод пароля в терминале поддерживается на Linux")
}
