// Package web embeds the MistUI single-page app into the daemon binary so
// the whole UI ships as one static file — no separate webroot to install.
package web

import (
	"embed"
	"io/fs"
)

//go:embed all:public trust
var assets embed.FS

// FS returns the SPA asset tree rooted at the public/ directory.
func FS() fs.FS {
	sub, err := fs.Sub(assets, "public")
	if err != nil {
		panic(err) // embed guarantees public/ exists at build time
	}
	return sub
}

// TrustFS returns the "trust this router" page (served over plain HTTP to
// browsers that do not trust the device CA yet): index.html is a
// html/template, trust.js is static.
func TrustFS() fs.FS {
	sub, err := fs.Sub(assets, "trust")
	if err != nil {
		panic(err)
	}
	return sub
}
