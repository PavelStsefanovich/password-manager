//go:build !windows

package main

import (
	"os"
	"strings"

	"github.com/PavelStsefanovich/password-manager/internal/cli"
	"github.com/PavelStsefanovich/password-manager/internal/gui"
)

func main() {
	// Filter out macOS Finder launch process serial number arguments (-psn_0_...).
	args := make([]string, 0, len(os.Args)-1)
	for _, a := range os.Args[1:] {
		if strings.HasPrefix(a, "-psn_") {
			continue
		}
		args = append(args, a)
	}

	if len(args) > 0 {
		os.Exit(cli.Run(args, cli.DefaultEnv()))
	}
	gui.Run()
}
