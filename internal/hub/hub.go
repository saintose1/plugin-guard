package hub

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/saintose1/plugin-guard/internal/analyzer"
	"github.com/saintose1/plugin-guard/internal/audit"
	"github.com/saintose1/plugin-guard/internal/buildinfo"
	"github.com/saintose1/plugin-guard/internal/dashboard"
	"github.com/saintose1/plugin-guard/internal/filetxn"
	"github.com/saintose1/plugin-guard/internal/model"
	"github.com/saintose1/plugin-guard/internal/watcher"
)

type Hub struct {
	w              *watcher.Watcher
	token, session string
	started        time.Time
	port           int
	handler        http.Handler
	uploadMu       sync.Mutex
}

func Token(dir string) (string, error) {
	path := filepath.Join(dir, "hub.token")
	unlock, err := filetxn.Lock(dir)
	if err != nil {
		return "", err
	}
	defer unlock()
	data := make([]byte, 32)
	if _, err := rand.Read(data); err != nil {
		return "", err
	}
	token := hex.EncodeToString(data)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
	if errors.Is(err, os.ErrExist) {
		st, err := os.Lstat(path)
		if err != nil {
			return "", err
		}
		if !st.Mode().IsRegular() || st.Size() > 1024 {
			return "", errors.New("invalid token file")
		}
		if err = os.Chmod(path, 0600); err != nil {
			return "", err
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return "", err
		}
		token = strings.TrimSpace(string(b))
		if len(token) < 32 || strings.ContainsAny(token, " \r\n\t") {
			return "", errors.New("invalid hub token")
		}
		return token, nil
	}
	if err != nil {
		return "", err
	}
	_, err = io.WriteString(f, token+"\n")
	return token, errors.Join(err, f.Close())
}

func Address(addr string) (string, int, error) {
	host, p, err := net.SplitHostPort(addr)
	port, e := strconv.Atoi(p)
	if err != nil || e != nil || port == 4040 || port < 1 || port > 65535 || host != "127.0.0.1" && host != "localhost" {
		return "", 0, errors.New("expected loopback address, port 4040 is reserved")
	}
	return "127.0.0.1:" + strconv.Itoa(port), port, nil
}

func New(w *watcher.Watcher, addr string) (*Hub, error) {
	_, port, err := Address(addr)
	if err != nil {
		return nil, err
	}
	token, err := Token(w.Dir)
	if err != nil {
		return nil, err
	}
	h := &Hub{w: w, token: token, started: time.Now(), port: port}
	mux := http.NewServeMux()
	h.handler = mux
	var session [32]byte
	if _, err = rand.Read(session[:]); err != nil {
		return nil, err
	}
	h.session = hex.EncodeToString(session[:])
	dashboard.Register(mux, h.session)
	mux.HandleFunc("GET /api/health", func(w http.ResponseWriter, r *http.Request) {
		interval := h.w.Policy.Interval
		if interval <= 0 {
			interval = 5
		}
		send(w, 200, map[string]any{"status": "ok", "version": buildinfo.Version, "uptime_sec": int64(time.Since(h.started).Seconds()), "watching": h.w.Watching(), "port": h.port, "interval_sec": interval})
	})
	mux.HandleFunc("GET /api/overview", h.overview)
	mux.HandleFunc("GET /api/artifacts", h.artifacts)
	mux.HandleFunc("GET /api/artifacts/{id}", func(w http.ResponseWriter, r *http.Request) {
		a, err := h.w.Find(r.PathValue("id"))
		if err != nil {
			problem(w, 404, err)
			return
		}
		send(w, 200, a)
	})
	mux.HandleFunc("POST /api/scan", h.scan)
	mux.HandleFunc("POST /api/scan/upload", h.upload)
	for _, op := range []string{"approve", "quarantine", "rollback"} {
		mux.HandleFunc("POST /api/artifacts/{id}/"+op, func(w http.ResponseWriter, r *http.Request) {
			v, err := h.w.Action(r.PathValue("id"), op)
			result(w, v, err)
		})
	}
	mux.HandleFunc("GET /api/quarantine", func(w http.ResponseWriter, r *http.Request) { v, err := h.w.List(); result(w, v, err) })
	for _, pattern := range []string{"POST /api/quarantine/{qid}/restore", "DELETE /api/quarantine/{qid}"} {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			err := h.w.Quarantine(r.PathValue("qid"), r.Method == "POST")
			result(w, map[string]bool{"ok": true}, err)
		})
	}
	mux.HandleFunc("GET /api/audit", h.audit)
	mux.HandleFunc("POST /api/watch/toggle", func(w http.ResponseWriter, r *http.Request) {
		on, err := h.w.Toggle()
		result(w, map[string]bool{"watching": on}, err)
	})
	for _, op := range []string{"run", "clean"} {
		mux.HandleFunc("POST /api/demo/"+op, func(w http.ResponseWriter, r *http.Request) { v, err := h.w.Demo(op == "clean"); result(w, v, err) })
	}
	mux.HandleFunc("GET /api/events", h.events)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { problem(w, 404, errors.New("unknown endpoint")) })
	return h, nil
}

func send(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func problem(w http.ResponseWriter, status int, err error) {
	send(w, status, map[string]string{"error": err.Error()})
}

func result(w http.ResponseWriter, v any, err error) {
	if err != nil {
		problem(w, 409, err)
		return
	}
	send(w, 200, v)
}

// An escaped slash is valid inside a scoped artifact ID, never as route syntax.
func safeRoute(u *url.URL) bool {
	path := u.EscapedPath()
	if path == "/" {
		return true
	}
	if len(path) > 8192 || !strings.HasPrefix(path, "/") {
		return false
	}
	for i, s := range strings.Split(path[1:], "/") {
		if s == "" || s == "." || s == ".." {
			return false
		}
		if i == 2 && strings.HasPrefix(path, "/api/artifacts/") {
			id, err := url.PathUnescape(s)
			if err != nil || strings.ContainsAny(id, "\\%") || strings.IndexFunc(id, unicode.IsControl) >= 0 {
				return false
			}
			parts := strings.SplitN(id, ":", 3)
			name := parts[len(parts)-1]
			if strings.Contains(strings.TrimSuffix(id, name), "/") || strings.Contains(name, ":") || name == "." || !fs.ValidPath(name) {
				return false
			}
		} else if strings.ContainsAny(s, "%\\") {
			return false
		}
	}
	return true
}

func (h *Hub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	local := "127.0.0.1:" + strconv.Itoa(h.port)
	alias := "localhost:" + strconv.Itoa(h.port)
	w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
	w.Header().Set("Referrer-Policy", "no-referrer")
	origin := r.Header.Get("Origin")
	site := r.Header.Get("Sec-Fetch-Site")
	mutation := r.Method != "GET" && r.Method != "HEAD"
	if r.Host != local && r.Host != alias || len(r.Header.Values("Origin")) > 1 || (len(r.Header.Values("Origin")) != 0 || mutation) && origin != "http://"+r.Host ||
		len(r.Header.Values("Sec-Fetch-Site")) > 1 || site != "" && site != "none" && site != "same-origin" || r.URL.User != nil || r.URL.Host != "" && r.URL.Host != r.Host {
		problem(w, 403, errors.New("invalid host or origin"))
		return
	}
	if !safeRoute(r.URL) {
		problem(w, 400, errors.New("invalid request path"))
		return
	}
	public := !mutation && dashboard.IsPublicPath(r.URL.Path)
	if r.Method == "HEAD" && r.URL.Path == "/" && len(r.Header.Get(challengeHeader)) == 64 {
		w.Header().Set("X-PluginGuard-Proof", proof(h.token, r.Header.Get(challengeHeader)))
	}
	auth := []byte(r.Header.Get("Authorization"))
	valid := subtle.ConstantTimeCompare(auth, []byte("Bearer "+h.token)) == 1 ||
		site == "same-origin" && subtle.ConstantTimeCompare(auth, []byte("Bearer "+h.session)) == 1
	if !public && (len(r.Header.Values("Authorization")) != 1 || !valid) {
		w.Header().Set("WWW-Authenticate", "Bearer")
		problem(w, 401, errors.New("bearer token required"))
		return
	}
	h.handler.ServeHTTP(w, r)
}

func (h *Hub) overview(w http.ResponseWriter, r *http.Request) {
	items := h.w.Items()
	ecos := map[string]int{}
	grades := map[model.Grade]int{}
	caps := map[string]int{}
	states := map[model.PinState]int{}
	var highest model.Severity
	review := false
	for _, a := range items {
		ecos[a.Ecosystem]++
		grades[a.Grade]++
		states[a.PinState]++
		if a.PinState != "quarantined" {
			review = review || a.Grade != "A" || a.PinState == "drifted"
			for _, f := range a.Findings {
				if f.Severity.Rank() > highest.Rank() {
					highest = f.Severity
				}
			}
		}
		for k, on := range a.Capabilities.Flags() {
			if on {
				caps[k]++
			}
		}
	}
	events, err := h.w.Log.Tail(100, 0)
	if err != nil {
		problem(w, 500, err)
		return
	}
	alerts := slices.DeleteFunc(events, func(e model.Event) bool { return e.Type != "artifact_flagged" && e.Type != "drift_detected" })
	send(w, 200, map[string]any{"max_severity": highest, "review_needed": review, "total": len(items), "ecosystems": ecos, "grades": grades, "states": states, "capabilities": caps, "recent_alerts": alerts, "watching": h.w.Watching()})
}

func (h *Hub) artifacts(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	eco, grade, state, search := q.Get("ecosystem"), q.Get("grade"), q.Get("state"), strings.ToLower(q.Get("q"))
	items := slices.DeleteFunc(h.w.Items(), func(a model.Artifact) bool {
		return eco != "" && eco != a.Ecosystem || grade != "" && grade != string(a.Grade) || state != "" && state != string(a.PinState) || !strings.Contains(strings.ToLower(a.ID+" "+a.Name+" "+a.Publisher), search)
	})
	send(w, 200, items)
}

func (h *Hub) scan(w http.ResponseWriter, r *http.Request) {
	var body struct{ Scope, Target string }
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16384))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil || dec.Decode(new(any)) != io.EOF {
		problem(w, 400, errors.New("invalid scan request"))
		return
	}
	items, err := h.w.Scan(body.Scope, body.Target)
	if err != nil {
		problem(w, 400, err)
		return
	}
	send(w, 200, items)
}

func (h *Hub) upload(w http.ResponseWriter, r *http.Request) {
	if !h.uploadMu.TryLock() {
		problem(w, 429, errors.New("another archive is being inspected"))
		return
	}
	defer h.uploadMu.Unlock()
	const max = 50 << 20
	r.Body = http.MaxBytesReader(w, r.Body, max+(1<<20))
	var src io.Reader = r.Body
	name := "upload.vsix"
	if strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/") {
		mr, err := r.MultipartReader()
		if err != nil {
			problem(w, 400, err)
			return
		}
		part, err := mr.NextPart()
		if err != nil {
			problem(w, 400, err)
			return
		}
		name = part.FileName()
		src = part
	}
	ext := strings.ToLower(filepath.Ext(name))
	if ext != ".zip" && ext != ".vsix" {
		problem(w, 400, errors.New("expected .vsix or .zip"))
		return
	}
	b, err := io.ReadAll(io.LimitReader(src, max+1))
	if err != nil || len(b) > max {
		problem(w, 413, errors.New("upload exceeds 50 MiB"))
		return
	}
	a, err := analyzer.Upload(name, b, h.w.Policy)
	if err != nil {
		problem(w, 400, err)
		return
	}
	send(w, 200, a)
}

func (h *Hub) audit(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, offset := 100, 0
	var err error
	if q.Has("limit") {
		limit, err = strconv.Atoi(q.Get("limit"))
	}
	if err == nil && q.Has("offset") {
		offset, err = strconv.Atoi(q.Get("offset"))
	}
	format := q.Get("export")
	if err != nil || format != "" && format != "csv" && format != "json" {
		problem(w, 400, errors.New("invalid audit parameters"))
		return
	}
	events, err := h.w.Log.Tail(limit, offset)
	if err != nil {
		problem(w, 400, err)
		return
	}
	if format == "csv" {
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		_ = audit.Export(w, format, events)
		return
	}
	send(w, 200, events)
}

func (h *Hub) events(w http.ResponseWriter, r *http.Request) {
	subscribe := h.w.Subscribe
	if r.URL.Query().Get("client") == "tray" {
		subscribe = h.w.SubscribeTray
	}
	ch, cancel := subscribe()
	defer cancel()
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("X-Accel-Buffering", "no")
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Now().Add(30 * time.Second))
	fmt.Fprint(w, ": connected\n\n")
	if rc.Flush() != nil {
		return
	}
	tick := time.NewTicker(15 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-tick.C:
			_ = rc.SetWriteDeadline(time.Now().Add(30 * time.Second))
			fmt.Fprint(w, ": keepalive\n\n")
		case e := <-ch:
			_ = rc.SetWriteDeadline(time.Now().Add(30 * time.Second))
			b, _ := json.Marshal(e)
			if _, err := fmt.Fprintf(w, "event: %s\ndata: %s\n\n", e.Type, b); err != nil {
				return
			}
		}
		if rc.Flush() != nil {
			return
		}
	}
}

func (h *Hub) Serve(ctx context.Context, ln net.Listener) error {
	srv := http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 32768, BaseContext: func(net.Listener) context.Context { return ctx }}
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			srv.Close()
		case <-done:
		}
	}()
	defer close(done)
	err := srv.Serve(ln)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}
