//go:build !windows

package cli

import "golang.org/x/term"

func isTerminal(fd uintptr) bool {
	return term.IsTerminal(int(fd))
}

func readPasswordTerminal(fd uintptr) ([]byte, error) {
	return term.ReadPassword(int(fd))
}
