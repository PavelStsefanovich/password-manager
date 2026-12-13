//go:build windows

package cli

import (
	"os"
	"syscall"
)

const (
	enableProcessedInput uint32 = 0x0001
	enableLineInput      uint32 = 0x0002
	enableEchoInput      uint32 = 0x0004
)

var procSetConsoleMode = syscall.NewLazyDLL("kernel32.dll").NewProc("SetConsoleMode")

func setConsoleMode(h syscall.Handle, mode uint32) error {
	r1, _, err := procSetConsoleMode.Call(uintptr(h), uintptr(mode))
	if r1 == 0 {
		if err != nil && err != syscall.Errno(0) {
			return err
		}
		return syscall.EINVAL
	}
	return nil
}

func isTerminal(fd uintptr) bool {
	var st uint32
	return syscall.GetConsoleMode(syscall.Handle(fd), &st) == nil
}

func readPasswordTerminal(fd uintptr) ([]byte, error) {
	h := syscall.Handle(fd)
	var oldMode uint32
	if err := syscall.GetConsoleMode(h, &oldMode); err != nil {
		return nil, err
	}

	newMode := (oldMode &^ (enableEchoInput | enableLineInput)) | enableProcessedInput
	if err := setConsoleMode(h, newMode); err != nil {
		return nil, err
	}
	defer setConsoleMode(h, oldMode)

	proc, err := syscall.GetCurrentProcess()
	if err != nil {
		return nil, err
	}
	var dup syscall.Handle
	if err := syscall.DuplicateHandle(proc, h, proc, &dup, 0, false, syscall.DUPLICATE_SAME_ACCESS); err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(dup), "stdin")
	defer f.Close()
	return readWindowsPasswordLine(f)
}
