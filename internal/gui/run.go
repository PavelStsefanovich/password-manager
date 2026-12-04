package gui

import (
	"embed"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/PavelStsefanovich/password-manager/internal/assets"
	"github.com/PavelStsefanovich/password-manager/internal/config"
	"github.com/PavelStsefanovich/password-manager/internal/version"
	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
	"github.com/wailsapp/wails/v2/pkg/options/linux"
	"github.com/wailsapp/wails/v2/pkg/options/mac"
	"github.com/wailsapp/wails/v2/pkg/options/windows"
)

//go:embed all:frontend
var embeddedFrontend embed.FS

// Run launches the Wails v2 Desktop GUI backed by the OS native WebView engine
// locked down with StrictCSP and zero external network capabilities.
func Run() {
	frontendFS, err := fs.Sub(embeddedFrontend, "frontend")
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: failed to initialize embedded UI assets: %v\n", err)
		os.Exit(1)
	}

	backend := NewBackend()

	webviewDataDir := ""
	if cfgDir, err := config.DefaultDir(); err == nil {
		webviewDataDir = filepath.Join(cfgDir, "webview2")
	}

	err = wails.Run(&options.App{
		Title:                            version.AppDisplayName,
		Width:                            980,
		Height:                           660,
		MinWidth:                         760,
		MinHeight:                        500,
		BackgroundColour:                 &options.RGBA{R: 17, G: 20, B: 28, A: 255},
		EnableDefaultContextMenu:         false,
		EnableFraudulentWebsiteDetection: false,
		AssetServer: &assetserver.Options{
			Assets:     frontendFS,
			Middleware: securityHeadersMiddleware,
		},
		OnStartup:  backend.startup,
		OnShutdown: backend.shutdown,
		Bind: []interface{}{
			backend,
		},
		Windows: &windows.Options{
			WebviewIsTransparent: false,
			WindowIsTranslucent:  false,
			DisableWindowIcon:    false,
			Theme:                windows.SystemDefault,
			WebviewUserDataPath:  webviewDataDir,
		},
		Mac: &mac.Options{
			TitleBar: mac.TitleBarDefault(),
			About: &mac.AboutInfo{
				Title:   version.AppDisplayName,
				Message: fmt.Sprintf("Version %s\nOffline Single-File Encrypted Password Manager\n%s", version.Version, version.HomePage),
				Icon:    assets.AppIconPNG,
			},
		},
		Linux: &linux.Options{
			Icon:        assets.AppIconPNG,
			ProgramName: version.AppDisplayName,
		},
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: failed to start Desktop GUI: %v\n", err)
		os.Exit(1)
	}
}
