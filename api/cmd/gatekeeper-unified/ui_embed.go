package main

import (
	"embed"
	"io/fs"
)

//go:embed ui/index.html
var uiContent embed.FS

var uiFS, _ = fs.Sub(uiContent, "ui")
