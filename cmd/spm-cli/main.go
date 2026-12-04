package main

import (
	"os"

	"github.com/PavelStsefanovich/password-manager/internal/cli"
)

func main() {
	os.Exit(cli.Run(os.Args[1:], cli.DefaultEnv()))
}
