package assets

import _ "embed"

//go:embed icons/favicon.png
var AppIconPNG []byte

//go:embed icons/visible-dark.png
var VisibleDarkPNG []byte

//go:embed icons/visible-light.png
var VisibleLightPNG []byte

//go:embed icons/invisible-dark.png
var InvisibleDarkPNG []byte

//go:embed icons/invisible-light.png
var InvisibleLightPNG []byte
