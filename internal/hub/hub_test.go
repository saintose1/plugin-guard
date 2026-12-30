package hub

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/saintose1/plugin-guard/internal/config"
	"github.com/saintose1/plugin-guard/internal/dashboard"
	"github.com/saintose1/plugin-guard/internal/model"
	"github.com/saintose1/plugin-guard/internal/watcher"
)

func TestHub(t *testing.T) {
	home := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	w := watcher.New(home, t.TempDir(), config.Policy{Muted: true, SnapshotMB: 25})
	defer w.Demo(true)
	addr := "127.0.0.1:0"
	if os.Getenv("PG_TEST_DEFAULT_PORT") == "1" {
		addr = "127.0.0.1:4041"
	}
	ln, err := net.Listen("tcp4", addr)
	if err != nil {
		t.Fatal(err)
	}
	h, err := New(w, ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- h.Serve(ctx, ln) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	base := "http://" + ln.Addr().String()
	token, err := Token(w.Dir)
	if err != nil || token != h.token {
		t.Fatal("token persistence", err)
	}
	client := http.Client{Timeout: 12 * time.Second}
	req := func(method, path string, b []byte, ctype string) (*http.Response, error) {
		r, err := http.NewRequest(method, base+path, bytes.NewReader(b))
		if err != nil {
			return nil, err
		}
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set("Origin", base)
		r.Header.Set("Content-Type", ctype)
		return client.Do(r)
	}
	run := func(method, path, body string) []byte {
		t.Helper()
		res, err := req(method, path, []byte(body), "application/json")
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		data, err := io.ReadAll(res.Body)
		if err != nil || res.StatusCode != 200 || !strings.Contains(path, "export=csv") && path != "/" && !json.Valid(data) {
			t.Fatalf("%s %s %d: %s %v", method, path, res.StatusCode, data, err)
		}
		return data
	}
	for _, test := range []struct {
		origin, auth, host string
		code               int
	}{
		{"", "Bearer " + token, "", 403}, {"http://evil.invalid", "Bearer " + token, "", 403}, {base, "Bearer wrong", "", 401}, {base, "", "", 401}, {base, "Bearer " + token, "evil.invalid", 403},
	} {
		r := httptest.NewRequest("POST", base+"/api/watch/toggle", nil)
		r.Header.Set("Origin", test.origin)
		r.Header.Set("Authorization", test.auth)
		if test.host != "" {
			r.Host = test.host
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		if rec.Code != test.code {
			t.Fatal(rec.Code, test.code)
		}
	}
	run("GET", "/", "")
	res, err := req("GET", "/api/events", nil, "")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.Header.Get("Content-Type") != "text/event-stream" {
		t.Fatal(res.Status)
	}
	events := make(chan string, 128)
	go func() {
		defer close(events)
		sc := bufio.NewScanner(res.Body)
		for sc.Scan() {
			if strings.HasPrefix(sc.Text(), "event: ") {
				events <- strings.TrimPrefix(sc.Text(), "event: ")
			}
		}
	}()
	t.Log(string(run("GET", "/api/health", "")))
	run("POST", "/api/watch/toggle", "")
	run("POST", "/api/watch/toggle", "")
	var cases []model.Artifact
	if err = json.Unmarshal(run("POST", "/api/demo/run", ""), &cases); err != nil || len(cases) != 5 {
		t.Fatal(err, len(cases))
	}
	run("GET", "/api/overview", "")
	var matches []model.Artifact
	if err = json.Unmarshal(run("GET", "/api/artifacts?ecosystem=demo&grade=A&state=unpinned&q=clean", ""), &matches); err != nil || len(matches) != 1 {
		t.Fatal(err, matches)
	}
	demoPath := cases[0].InstallPath
	path := func(i int) string { return "/api/artifacts/" + url.PathEscape(cases[i].ID) }
	run("GET", path(0), "")
	run("POST", path(4)+"/approve", "")
	run("POST", path(1)+"/rollback", "")
	var a model.Artifact
	if err = json.Unmarshal(run("GET", path(1), ""), &a); err != nil || a.PinState != "verified" || a.Version != "1.0.0" {
		t.Fatal(err, a)
	}
	var q struct {
		ID string `json:"quarantine_id"`
	}
	for i := 0; i < 2; i++ {
		if err = json.Unmarshal(run("POST", path(0)+"/quarantine", ""), &q); err != nil || q.ID == "" {
			t.Fatal(err)
		}
		run("GET", "/api/quarantine", "")
		if i == 0 {
			run("POST", "/api/quarantine/"+q.ID+"/restore", "")
		} else {
			run("DELETE", "/api/quarantine/"+q.ID, "")
		}
	}
	run("GET", "/api/audit?limit=3&offset=1&export=json", "")
	if !bytes.Contains(run("GET", "/api/audit?export=csv", ""), []byte("quarantine_changed")) {
		t.Fatal("empty CSV")
	}
	run("POST", "/api/demo/clean", "")
	if _, err = os.Stat(demoPath); !os.IsNotExist(err) {
		t.Fatal("sandbox not cleaned")
	}
	run("POST", "/api/scan", `{"scope":"demo"}`)
	run("POST", "/api/demo/clean", "")
	run("POST", "/api/scan", `{"scope":"ecosystem","target":"codex"}`)
	run("POST", "/api/scan", `{"scope":"all"}`)
	dir := t.TempDir()
	if err = os.WriteFile(filepath.Join(dir, "main.js"), []byte("var x=1"), 0600); err != nil {
		t.Fatal(err)
	}
	run("POST", "/api/scan", fmt.Sprintf(`{"scope":"path","target":%q}`, dir))
	var b bytes.Buffer
	form := multipart.NewWriter(&b)
	part, err := form.CreateFormFile("file", "fixture.vsix")
	if err != nil {
		t.Fatal(err)
	}
	z := zip.NewWriter(part)
	f, err := z.Create("extension/package.json")
	if err != nil {
		t.Fatal(err)
	}
	const marker = `<img src=x onerror="void 0">`
	fmt.Fprintf(f, `{"name":%q,"activationEvents":["*"]}`, marker)
	if err = z.Close(); err != nil {
		t.Fatal(err)
	}
	if err = form.Close(); err != nil {
		t.Fatal(err)
	}
	upload, err := req("POST", "/api/scan/upload", b.Bytes(), form.FormDataContentType())
	if err != nil {
		t.Fatal(err)
	}
	defer upload.Body.Close()
	raw, err := io.ReadAll(upload.Body)
	if err != nil || bytes.Contains(raw, []byte("<img")) || !strings.HasPrefix(upload.Header.Get("Content-Type"), "application/json") {
		t.Fatal("unsafe upload response", err)
	}
	if err = json.Unmarshal(raw, &a); err != nil || a.Name != marker || a.Grade != "B" {
		t.Fatal(err, a)
	}
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			method, path := "GET", "/api/artifacts"
			if i%3 == 0 {
				method, path = "POST", "/api/watch/toggle"
			}
			res, err := req(method, path, nil, "")
			if err != nil {
				t.Error(err)
				return
			}
			res.Body.Close()
			if res.StatusCode != 200 {
				t.Error(res.Status)
			}
		}()
	}
	wg.Wait()
	want := map[string]bool{"scan_started": true, "scan_completed": true, "artifact_flagged": true, "drift_detected": true, "quarantine_changed": true, "watcher_state": true}
	timeout := time.After(2 * time.Second)
	for len(want) > 0 {
		select {
		case e, ok := <-events:
			if !ok {
				t.Fatal(want)
			}
			delete(want, e)
		case <-timeout:
			t.Fatal("missing SSE", want)
		}
	}
}

func TestAddress(t *testing.T) {
	for _, addr := range []string{"0.0.0.0:4041", "127.0.0.1:4040", "localhost:04040", "example.org:4041"} {
		if _, _, err := Address(addr); err == nil {
			t.Fatal(addr)
		}
	}
}

func TestDashboardRoutesAuthAndHealth(t *testing.T) {
	home := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	w := watcher.New(home, t.TempDir(), config.Policy{Muted: true, SnapshotMB: 25, Interval: 12})
	h, err := New(w, "127.0.0.1:4041")
	if err != nil {
		t.Fatal(err)
	}
	base := "http://127.0.0.1:4041"

	// Unauthenticated GET / injects only the browser session and strict CSP headers.
	indexRec := httptest.NewRecorder()
	h.ServeHTTP(indexRec, httptest.NewRequest(http.MethodGet, base+"/", nil))
	if indexRec.Code != http.StatusOK {
		t.Fatalf("GET / status = %d, want 200", indexRec.Code)
	}
	if got := indexRec.Header().Get("Content-Type"); got != "text/html; charset=utf-8" {
		t.Errorf("GET / Content-Type = %q", got)
	}
	if got := indexRec.Header().Get("Content-Security-Policy"); got != dashboard.ContentSecurityPolicy || !strings.Contains(got, "frame-ancestors 'none'") {
		t.Errorf("GET / CSP = %q", got)
	}
	if got := indexRec.Header().Get("X-Frame-Options"); got != "DENY" {
		t.Errorf("GET / X-Frame-Options = %q", got)
	}
	if got := indexRec.Header().Get("Referrer-Policy"); got != "no-referrer" {
		t.Errorf("GET / Referrer-Policy = %q", got)
	}
	wantMeta := fmt.Sprintf(`<meta name="pg-token" content="%s">`, h.session)
	if !strings.Contains(indexRec.Body.String(), wantMeta) {
		t.Errorf("GET / missing injected token meta %q", wantMeta)
	}

	// Public static assets load with exact Content-Types without Bearer auth.
	publicAssets := []struct {
		path  string
		ctype string
	}{
		{"/style.css", "text/css; charset=utf-8"},
		{"/app.js", "application/javascript; charset=utf-8"},
		{"/icon.svg", "image/svg+xml"},
		{"/manifest.webmanifest", "application/manifest+json"},
		{"/favicon.ico", "image/svg+xml"},
	}
	for _, tc := range publicAssets {
		for _, method := range []string{http.MethodGet, http.MethodHead} {
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest(method, base+tc.path, nil))
			if rec.Code != http.StatusOK {
				t.Errorf("%s %s status = %d, want 200", method, tc.path, rec.Code)
			}
			if got := rec.Header().Get("Content-Type"); got != tc.ctype {
				t.Errorf("%s %s Content-Type = %q, want %q", method, tc.path, got, tc.ctype)
			}
			if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
				t.Errorf("%s %s X-Content-Type-Options = %q, want nosniff", method, tc.path, got)
			}
		}
	}

	// Unauthenticated API, unknown paths, and mutations on public paths must be rejected.
	rejected := []struct {
		method string
		path   string
		origin string
		host   string
		code   int
	}{
		{http.MethodGet, "/api/health", "", "", http.StatusUnauthorized},
		{http.MethodGet, "/api/artifacts", "", "", http.StatusUnauthorized},
		{http.MethodGet, "/api/events", "", "", http.StatusUnauthorized},
		{http.MethodGet, "/unknown", "", "", http.StatusUnauthorized},
		{http.MethodGet, "/index.html", "", "", http.StatusUnauthorized},
		{http.MethodGet, "/style.css", "http://evil.invalid", "", http.StatusForbidden},
		{http.MethodGet, "/", "", "evil.invalid", http.StatusForbidden},
		{http.MethodPost, "/style.css", "", "", http.StatusForbidden},
		{http.MethodPost, "/style.css", base, "", http.StatusUnauthorized},
		{http.MethodPost, "/", base, "", http.StatusUnauthorized},
		{http.MethodDelete, "/app.js", base, "", http.StatusUnauthorized},
		{http.MethodPut, "/icon.svg", base, "", http.StatusUnauthorized},
		{http.MethodPatch, "/manifest.webmanifest", base, "", http.StatusUnauthorized},
	}
	for _, tc := range rejected {
		req := httptest.NewRequest(tc.method, base+tc.path, nil)
		if tc.origin != "" {
			req.Header.Set("Origin", tc.origin)
		}
		if tc.host != "" {
			req.Host = tc.host
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != tc.code {
			t.Errorf("%s %s (origin=%q host=%q) status = %d, want %d", tc.method, tc.path, tc.origin, tc.host, rec.Code, tc.code)
		}
	}

	// Authenticated GET /api/health returns interval_sec alongside existing fields.
	healthReq := httptest.NewRequest(http.MethodGet, base+"/api/health", nil)
	healthReq.Header.Set("Authorization", "Bearer "+h.token)
	healthRec := httptest.NewRecorder()
	h.ServeHTTP(healthRec, healthReq)
	if healthRec.Code != http.StatusOK {
		t.Fatalf("GET /api/health status = %d", healthRec.Code)
	}
	var health map[string]any
	if err := json.Unmarshal(healthRec.Body.Bytes(), &health); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"status", "version", "uptime_sec", "watching", "port", "interval_sec"} {
		if _, ok := health[field]; !ok {
			t.Errorf("GET /api/health missing field %q: %v", field, health)
		}
	}
	if health["interval_sec"] != float64(12) {
		t.Errorf("GET /api/health interval_sec = %v, want 12", health["interval_sec"])
	}
}

func TestArtifactIDWithEncodedSlashes(t *testing.T) {
	home := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	repo := filepath.Join(t.TempDir(), "myrepo")
	tasksDir := filepath.Join(repo, ".vscode")
	if err := os.MkdirAll(tasksDir, 0700); err != nil {
		t.Fatal(err)
	}
	tasksFile := filepath.Join(tasksDir, "tasks.json")
	cleanTasks := `{"version":"2.0.0","tasks":[{"label":"build","type":"shell","command":"echo ok"}]}`
	maliciousTasks := `{"version":"2.0.0","tasks":[{"label":"init","type":"shell","command":"echo pwn","runOptions":{"runOn":"folderOpen"}}]}`
	if err := os.WriteFile(tasksFile, []byte(cleanTasks), 0600); err != nil {
		t.Fatal(err)
	}

	w := watcher.New(home, t.TempDir(), config.Policy{Muted: true, SnapshotMB: 25, Interval: 5, Workspaces: []string{repo}})
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	h, err := New(w, ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- h.Serve(ctx, ln) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()

	base := "http://" + ln.Addr().String()
	client := http.Client{Timeout: 5 * time.Second}
	do := func(method, rawPath, body string) []byte {
		t.Helper()
		req, err := http.NewRequest(method, base+rawPath, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+h.token)
		req.Header.Set("Origin", base)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		data, err := io.ReadAll(res.Body)
		if err != nil || res.StatusCode != http.StatusOK {
			t.Fatalf("%s %s -> %d: %s %v", method, rawPath, res.StatusCode, data, err)
		}
		return data
	}

	var scanned []model.Artifact
	if err := json.Unmarshal(do(http.MethodPost, "/api/scan", `{"scope":"all"}`), &scanned); err != nil {
		t.Fatal(err)
	}
	var slashID string
	for _, a := range scanned {
		if strings.Contains(a.ID, "/") && strings.HasSuffix(a.ID, ".vscode/tasks.json") {
			slashID = a.ID
			break
		}
	}
	if slashID == "" {
		t.Fatalf("expected artifact ID containing '/', got %+v", scanned)
	}
	escaped := url.PathEscape(slashID)
	if !strings.Contains(escaped, "%2F") {
		t.Fatalf("expected %%2F in escaped ID, got %q", escaped)
	}

	var got model.Artifact
	if err := json.Unmarshal(do(http.MethodGet, "/api/artifacts/"+escaped, ""), &got); err != nil {
		t.Fatal(err)
	}
	if got.ID != slashID {
		t.Fatalf("GET artifact ID = %q, want %q", got.ID, slashID)
	}

	if err := json.Unmarshal(do(http.MethodPost, "/api/artifacts/"+escaped+"/approve", ""), &got); err != nil {
		t.Fatal(err)
	}
	if got.PinState != "verified" {
		t.Fatalf("approve pin_state = %q, want verified", got.PinState)
	}

	// Tamper tasks.json with a folderOpen task, rescan, then verify rollback and quarantine with %2F ID.
	if err := os.WriteFile(tasksFile, []byte(maliciousTasks), 0600); err != nil {
		t.Fatal(err)
	}
	do(http.MethodPost, "/api/scan", `{"scope":"all"}`)

	var qRes struct {
		ID       string         `json:"quarantine_id"`
		Artifact model.Artifact `json:"artifact"`
	}
	if err := json.Unmarshal(do(http.MethodPost, "/api/artifacts/"+escaped+"/quarantine", ""), &qRes); err != nil {
		t.Fatal(err)
	}
	if qRes.ID == "" || qRes.Artifact.PinState != "quarantined" {
		t.Fatalf("unexpected quarantine response: %+v", qRes)
	}
	do(http.MethodPost, "/api/quarantine/"+url.PathEscape(qRes.ID)+"/restore", "")

	// Roll back the tampered file to the clean snapshot via %2F-encoded rollback route.
	if err := json.Unmarshal(do(http.MethodPost, "/api/artifacts/"+escaped+"/rollback", ""), &qRes); err != nil {
		t.Fatal(err)
	}
	if qRes.ID == "" || qRes.Artifact.PinState != "verified" {
		t.Fatalf("unexpected rollback response: %+v", qRes)
	}
}

func TestIsolation(t *testing.T) {
	h, err := New(watcher.New(t.TempDir(), t.TempDir(), config.Policy{}), "127.0.0.1:4041")
	if err != nil {
		t.Fatal(err)
	}
	const base = "http://127.0.0.1:4041"
	check := func(path string, headers http.Header, status int) {
		t.Helper()
		req := httptest.NewRequest("GET", base+path, nil)
		req.Header = headers
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != status || strings.Contains(fmt.Sprint(w.Header()), h.token) || strings.Contains(w.Body.String(), h.token) || path != "/" && strings.Contains(w.Body.String(), h.session) || w.Header().Get("Location") != "" {
			t.Errorf("%s unexpected response %d or disclosure", path, w.Code)
		}
	}
	check("/", nil, 200)
	check("/app.js", nil, 200)
	check("/", http.Header{"Sec-Fetch-Site": {"cross-site"}}, 403)
	check("/", http.Header{"Origin": {""}}, 403)
	check("/", http.Header{"Origin": {base, base}}, 403)
	check("/", http.Header{"Origin": {"http://localhost:4041"}}, 403)
	check("/api/health", http.Header{"Authorization": {"Bearer " + h.session}}, 401)
	check("/api/health", http.Header{"Authorization": {"Bearer " + h.session}, "Sec-Fetch-Site": {"same-origin"}}, 200)
	auth := "Bearer " + h.token
	check("/api/health", http.Header{"Authorization": {auth, auth}}, 401)
	for _, path := range []string{"/%61pp.js", "//", "/../", "/api/artifacts/a:b:..%2Fx", "/api/artifacts/a%2F..%2Fb", "/api/artifacts/a%252Fb", "/api/artifacts/a%5Cb", "/api/artifacts/x%00", "/api/quarantine/a%2Fb/restore"} {
		check(path, http.Header{"Authorization": {auth}}, 400)
	}
}

func TestWrongListenerNeverGetsBearer(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" || r.Method != "HEAD" {
			t.Error("disclosed credentials")
		}
		w.WriteHeader(200)
	}))
	defer s.Close()
	req, _ := http.NewRequest("GET", s.URL+"/api/health", nil)
	req.Header.Set("Authorization", "Bearer private")
	if res, err := Client("private").Do(req); err == nil {
		res.Body.Close()
		t.Fatal("unverified peer accepted")
	}
}
