// Package web embeds the dashboard's static assets.
package web

import (
	"embed"
	"io/fs"
)

//go:embed index.html assets
var files embed.FS

// Assets returns the dashboard file system.
func Assets() fs.FS { return files }
