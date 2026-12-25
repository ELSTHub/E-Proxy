package web

import "embed"

// Dist holds the built Vue console assets.
//
//go:embed all:dist
var Dist embed.FS
