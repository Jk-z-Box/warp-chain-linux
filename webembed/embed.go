package webembed

import (
	"embed"
	"io/fs"
)

//go:embed all:dist
var rawFS embed.FS

func DistFS() fs.FS {
	sub, err := fs.Sub(rawFS, "dist")
	if err != nil {
		return rawFS
	}
	return sub
}
