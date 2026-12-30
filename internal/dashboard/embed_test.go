package dashboard

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestIsPublicPath(t *testing.T) {
	allowed := []string{
		"/",
		"/style.css",
		"/app.js",
		"/icon.svg",
		"/manifest.webmanifest",
		"/favicon.ico",
	}
	for _, p := range allowed {
		if !IsPublicPath(p) {
			t.Errorf("IsPublicPath(%q) = false, want true", p)
		}
	}

	denied := []string{
		"",
		"/index.html",
		"/static/style.css",
		"/static/index.html",
		"/style.css/",
		"//style.css",
		"/./style.css",
		"/../style.css",
		"/api",
		"/api/health",
		"/api/artifacts",
		"/api/events",
		"/unknown",
		"/icon.svg?v=1",
	}
	for _, p := range denied {
		if IsPublicPath(p) {
			t.Errorf("IsPublicPath(%q) = true, want false", p)
		}
	}
}

func TestIndexInjectionAndSecurityHeaders(t *testing.T) {
	const rawToken = `tok_<"test">&123`
	const escapedToken = `tok_&lt;&#34;test&#34;&gt;&amp;123`

	h := Handler(rawToken)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("GET / status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}

	checks := map[string]string{
		"Content-Type":            "text/html; charset=utf-8",
		"Content-Security-Policy": ContentSecurityPolicy,
		"Referrer-Policy":         "no-referrer",
		"X-Frame-Options":         "DENY",
		"X-Content-Type-Options":  "nosniff",
	}
	for header, want := range checks {
		if got := rec.Header().Get(header); got != want {
			t.Errorf("header %s = %q, want %q", header, got, want)
		}
	}

	body := rec.Body.String()
	if strings.Contains(body, TokenPlaceholder) {
		t.Error("response still contains raw token placeholder")
	}
	wantMeta := `<meta name="pg-token" content="` + escapedToken + `">`
	if !strings.Contains(body, wantMeta) {
		t.Errorf("GET / body missing expected escaped token meta %q", wantMeta)
	}
	if !strings.Contains(rec.Header().Get("Content-Security-Policy"), "frame-ancestors 'none'") {
		t.Error("CSP missing frame-ancestors 'none'")
	}

	headRec := httptest.NewRecorder()
	h.ServeHTTP(headRec, httptest.NewRequest(http.MethodHead, "/", nil))
	if headRec.Code != http.StatusOK {
		t.Fatalf("HEAD / status = %d, want 200", headRec.Code)
	}
	if headRec.Body.Len() != 0 {
		t.Errorf("HEAD / returned non-empty body (%d bytes)", headRec.Body.Len())
	}
}

func TestStaticAssets(t *testing.T) {
	h := Handler("0123456789abcdef0123456789abcdef")

	cases := []struct {
		path  string
		ctype string
	}{
		{"/style.css", "text/css; charset=utf-8"},
		{"/app.js", "application/javascript; charset=utf-8"},
		{"/icon.svg", "image/svg+xml"},
		{"/manifest.webmanifest", "application/manifest+json"},
		{"/favicon.ico", "image/svg+xml"},
	}

	bodies := map[string][]byte{}
	for _, tc := range cases {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, tc.path, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s status = %d, want 200", tc.path, rec.Code)
		}
		if got := rec.Header().Get("Content-Type"); got != tc.ctype {
			t.Errorf("GET %s Content-Type = %q, want %q", tc.path, got, tc.ctype)
		}
		if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
			t.Errorf("GET %s X-Content-Type-Options = %q, want nosniff", tc.path, got)
		}
		if rec.Body.Len() == 0 {
			t.Errorf("GET %s returned empty body", tc.path)
		}
		bodies[tc.path] = append([]byte(nil), rec.Body.Bytes()...)

		headRec := httptest.NewRecorder()
		h.ServeHTTP(headRec, httptest.NewRequest(http.MethodHead, tc.path, nil))
		if headRec.Code != http.StatusOK || headRec.Body.Len() != 0 {
			t.Errorf("HEAD %s status=%d bodyLen=%d", tc.path, headRec.Code, headRec.Body.Len())
		}
	}

	if !bytes.Equal(bodies["/icon.svg"], bodies["/favicon.ico"]) {
		t.Error("/favicon.ico body differs from /icon.svg")
	}

	svg := string(bodies["/icon.svg"])
	if !strings.Contains(svg, "<svg") || strings.Contains(svg, "Gradient") || strings.Contains(svg, "<filter") {
		t.Errorf("icon.svg must be flat geometric SVG without gradients/filters: %s", svg)
	}

	var manifest struct {
		Name            string `json:"name"`
		ShortName       string `json:"short_name"`
		StartURL        string `json:"start_url"`
		Display         string `json:"display"`
		ThemeColor      string `json:"theme_color"`
		BackgroundColor string `json:"background_color"`
		Icons           []struct {
			Src  string `json:"src"`
			Type string `json:"type"`
		} `json:"icons"`
	}
	if err := json.Unmarshal(bodies["/manifest.webmanifest"], &manifest); err != nil {
		t.Fatalf("manifest.webmanifest invalid JSON: %v", err)
	}
	if manifest.Name != "PluginGuard" || manifest.ShortName != "PluginGuard" || manifest.StartURL != "/" || manifest.Display != "standalone" || manifest.ThemeColor != "#141415" || manifest.BackgroundColor != "#141415" {
		t.Errorf("unexpected manifest fields: %+v", manifest)
	}
	if len(manifest.Icons) == 0 || manifest.Icons[0].Src != "/icon.svg" || manifest.Icons[0].Type != "image/svg+xml" {
		t.Errorf("unexpected manifest icons: %+v", manifest.Icons)
	}
}
