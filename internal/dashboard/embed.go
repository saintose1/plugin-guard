package dashboard

import (
	"embed"
	"html"
	"net/http"
	"strconv"
	"strings"
)

//go:embed static/*
var staticFS embed.FS

const (
	TokenPlaceholder      = "__PG_TOKEN__"
	ContentSecurityPolicy = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'; script-src-attr 'none'; worker-src 'none'"
)

type staticAsset struct {
	pattern string
	file    string
	ctype   string
}

var publicAssets = []staticAsset{
	{pattern: "GET /style.css", file: "static/style.css", ctype: "text/css; charset=utf-8"},
	{pattern: "GET /app.js", file: "static/app.js", ctype: "application/javascript; charset=utf-8"},
	{pattern: "GET /icon.svg", file: "static/icon.svg", ctype: "image/svg+xml"},
	{pattern: "GET /manifest.webmanifest", file: "static/manifest.webmanifest", ctype: "application/manifest+json"},
	{pattern: "GET /favicon.ico", file: "static/icon.svg", ctype: "image/svg+xml"},
}

// IsPublicPath reports whether path is one of the static console routes that
// may be fetched with GET or HEAD without a Bearer token.
func IsPublicPath(path string) bool {
	switch path {
	case "/", "/style.css", "/app.js", "/icon.svg", "/manifest.webmanifest", "/favicon.ico":
		return true
	default:
		return false
	}
}

// Handler returns a standalone http.Handler serving the embedded dashboard.
func Handler(token string) http.Handler {
	mux := http.NewServeMux()
	Register(mux, token)
	return mux
}

// Register mounts the embedded console HTML and static assets on mux.
func Register(mux *http.ServeMux, token string) {
	escapedToken := html.EscapeString(token)

	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		raw, err := staticFS.ReadFile("static/index.html")
		if err != nil {
			http.Error(w, "dashboard index not found", http.StatusNotFound)
			return
		}
		body := []byte(strings.ReplaceAll(string(raw), TokenPlaceholder, escapedToken))
		h := w.Header()
		h.Set("Content-Type", "text/html; charset=utf-8")
		h.Set("Content-Security-Policy", ContentSecurityPolicy)
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Cache-Control", "no-store")
		h.Set("Content-Length", strconv.Itoa(len(body)))
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
	})

	for _, asset := range publicAssets {
		asset := asset
		mux.HandleFunc(asset.pattern, func(w http.ResponseWriter, r *http.Request) {
			data, err := staticFS.ReadFile(asset.file)
			if err != nil {
				http.Error(w, "asset not found", http.StatusNotFound)
				return
			}
			h := w.Header()
			h.Set("Content-Type", asset.ctype)
			h.Set("X-Content-Type-Options", "nosniff")
			h.Set("Referrer-Policy", "no-referrer")
			h.Set("Content-Length", strconv.Itoa(len(data)))
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusOK)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(data)
		})
	}
}
