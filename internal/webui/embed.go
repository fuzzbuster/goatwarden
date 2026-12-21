package webui

import "embed"

// staticFS embeds the vendored HTMX script and stylesheet directly into the binary.
//
//go:embed static/htmx.min.js static/style.css static/secrets.js
var staticFS embed.FS

// templateFS embeds all server-rendered HTML templates directly into the binary.
//
//go:embed templates/*.html
var templateFS embed.FS
