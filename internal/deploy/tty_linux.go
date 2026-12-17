//go:build linux

package deploy

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"
	"unsafe"
)

// ReadHiddenLine prompts on out and reads a single line from /dev/tty with
// terminal echo disabled via TCGETS/TCSETS so secrets never appear on screen.
func ReadHiddenLine(prompt string, out io.Writer) (string, error) {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return "", errors.New("нет интерактивного терминала (/dev/tty) для скрытого ввода пароля")
	}
	defer tty.Close()

	if out != nil && prompt != "" {
		_, _ = fmt.Fprint(out, prompt)
	}

	var oldState syscall.Termios
	if _, _, errno := syscall.Syscall6(
		syscall.SYS_IOCTL,
		tty.Fd(),
		uintptr(syscall.TCGETS),
		uintptr(unsafe.Pointer(&oldState)),
		0, 0, 0,
	); errno != 0 {
		return "", fmt.Errorf("не удалось отключить эхо терминала: %w", errno)
	}

	newState := oldState
	newState.Lflag &^= syscall.ECHO
	if _, _, errno := syscall.Syscall6(
		syscall.SYS_IOCTL,
		tty.Fd(),
		uintptr(syscall.TCSETS),
		uintptr(unsafe.Pointer(&newState)),
		0, 0, 0,
	); errno != 0 {
		return "", fmt.Errorf("не удалось отключить эхо терминала: %w", errno)
	}
	defer func() {
		_, _, _ = syscall.Syscall6(
			syscall.SYS_IOCTL,
			tty.Fd(),
			uintptr(syscall.TCSETS),
			uintptr(unsafe.Pointer(&oldState)),
			0, 0, 0,
		)
		if out != nil {
			_, _ = fmt.Fprintln(out)
		}
	}()

	reader := bufio.NewReader(tty)
	line, err := reader.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}
