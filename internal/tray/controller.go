// Package tray attaches to PluginGuard's local Hub or hosts it for the lifetime of the tray.
package tray

import (
	"bufio"

	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/saintose1/plugin-guard/internal/config"
	"github.com/saintose1/plugin-guard/internal/hub"
	"github.com/saintose1/plugin-guard/internal/model"
	"github.com/saintose1/plugin-guard/internal/notify"
	"github.com/saintose1/plugin-guard/internal/watcher"
)

type level int

const (
	protected level = iota
	warning
	critical
)

type snapshot struct {
	Online, Watching, Review, Scanning bool
	Severity                           model.Severity
	Tampered                           bool
	Vault                              int
}

func (s snapshot) icon() level {
	if s.Tampered || s.Severity == "critical" {
		return critical
	}
	if !s.Online || !s.Watching || s.Review || s.Scanning || s.Severity.Rank() >= 3 {
		return warning
	}
	return protected
}

func (s snapshot) tip() string {
	if !s.Online {
		return "PluginGuard · Connecting to Hub"
	}
	if s.icon() == critical {
		return "PluginGuard · Critical threat or tampering"
	}
	if !s.Watching {
		return "PluginGuard · Watcher paused"
	}
	if s.Scanning {
		return "PluginGuard · Scanning"
	}
	if s.icon() == warning {
		return "PluginGuard · Review needed"
	}
	return "PluginGuard · Protected"
}

type controller struct {
	ctx              context.Context
	cancel           context.CancelFunc
	wg               sync.WaitGroup
	dir, base, token string
	client           *http.Client
	owned            *watcher.Watcher
	toggles          sync.Mutex
	mu               sync.RWMutex
	state            snapshot
	alerts           *notify.Dispatcher
	update           func()
	open             func(string) error
	folder           func(string) error
}

func Run(parent context.Context, args []string) error {
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	p, err := config.Load(filepath.Join(home, ".plugin-guard"))
	if err != nil {
		return err
	}
	flags := flag.NewFlagSet("tray", flag.ContinueOnError)
	flags.StringVar(&p.Listen, "listen", p.Listen, "PluginGuard Hub address")
	show := flags.Bool("open", false, "open the PluginGuard console")
	if err = flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("usage: tray [--listen 127.0.0.1:4041] [--open]")
	}
	addr, _, err := hub.Address(p.Listen)
	if err != nil {
		return err
	}
	p.Listen = addr
	return platformRun(parent, home, p, *show)
}

func connect(parent context.Context, home string, p config.Policy) (*controller, error) {
	addr, port, err := hub.Address(p.Listen)
	if err != nil {
		return nil, err
	}
	dir := filepath.Join(home, ".plugin-guard")
	ctx, cancel := context.WithCancel(parent)
	c := &controller{ctx: ctx, cancel: cancel, dir: dir, base: "http://" + addr, open: openConsole, folder: openFolder}
	ok := false
	defer func() {
		if !ok {
			c.close()
		}
	}()
	ln, bindErr := net.Listen("tcp4", addr)
	if bindErr == nil {
		c.owned = watcher.New(home, dir, p)
		server, err := hub.New(c.owned, addr)
		if err != nil {
			ln.Close()
			return nil, err
		}
		c.wg.Add(1)
		go func() {
			defer c.wg.Done()
			if err := server.Serve(ctx, ln); err != nil {
				log.Print(err)
				cancel()
			}
		}()
	}
	// An unrelated listener must never receive the local bearer token.
	c.token, err = hub.Token(dir)
	if err != nil {
		return nil, errors.Join(bindErr, err)
	}
	test, stop := context.WithTimeout(ctx, 4*time.Second)
	defer stop()
	c.client = hub.Client(c.token)
	var status struct {
		Status   string
		Port     int
		Watching bool
	}
	if err = c.request(test, "/api/health", "", &status); err != nil {
		return nil, err
	}
	if status.Status != "ok" || status.Port != port {
		return nil, errors.New("unexpected Hub health response")
	}
	c.state.Watching = status.Watching
	ok = true
	return c, nil
}

func (c *controller) request(ctx context.Context, path, body string, out any) error {
	method := "GET"
	if body != "" {
		method = "POST"
	}
	r, err := http.NewRequestWithContext(ctx, method, c.base+path, strings.NewReader(body))
	if err != nil {
		return err
	}
	r.Header.Set("Authorization", "Bearer "+c.token)
	r.Header.Set("Origin", c.base)
	if method == "POST" {
		r.Header.Set("Content-Type", "application/json")
	}
	res, err := c.client.Do(r)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("%s returned %s", path, res.Status)
	}
	if out == nil {
		_, err = io.Copy(io.Discard, res.Body)
		return err
	}
	return json.NewDecoder(res.Body).Decode(out)
}

func (c *controller) snapshot() snapshot { c.mu.RLock(); defer c.mu.RUnlock(); return c.state }

func (c *controller) change(fn func(*snapshot)) {
	c.mu.Lock()
	before := c.state
	fn(&c.state)
	changed := c.state != before
	c.mu.Unlock()
	if changed && c.update != nil {
		c.update()
	}
}

func (c *controller) refresh() error {
	ctx, cancel := context.WithTimeout(c.ctx, 45*time.Second)
	defer cancel()
	var stats struct {
		Watching bool
		Review   bool           `json:"review_needed"`
		Severity model.Severity `json:"max_severity"`
		States   map[string]int
	}
	if err := c.request(ctx, "/api/overview", "", &stats); err != nil {
		return err
	}
	var vault []struct{}
	if err := c.request(ctx, "/api/quarantine", "", &vault); err != nil {
		return err
	}
	c.change(func(s *snapshot) {
		*s = snapshot{Online: true, Watching: stats.Watching, Severity: stats.Severity, Tampered: stats.States["tampered"] > 0, Review: stats.Review || stats.States["drifted"] > 0, Vault: len(vault)}
	})
	return nil
}

func (c *controller) start(muted bool, send func(notify.Message), update func()) {
	c.update = update
	c.alerts = notify.New(muted, send)
	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		var once sync.Once
		for c.ctx.Err() == nil {
			err := c.stream(&once)
			if c.ctx.Err() != nil {
				return
			}
			if err != nil {
				log.Print("tray stream: ", err)
			}
			c.change(func(s *snapshot) { s.Online = false })
			select {
			case <-c.ctx.Done():
				return
			case <-time.After(time.Second):
			}
		}
	}()
}

func (c *controller) close() {
	c.cancel()
	c.wg.Wait()
	if c.alerts != nil {
		c.alerts.Close()
	}
	if c.client != nil {
		c.client.CloseIdleConnections()
	}
	if c.owned != nil {
		_, _ = c.owned.Demo(true)
	}
}

func (c *controller) stream(start *sync.Once) error {
	r, err := http.NewRequestWithContext(c.ctx, "GET", c.base+"/api/events?client=tray", nil)
	if err != nil {
		return err
	}
	r.Header.Set("Authorization", "Bearer "+c.token)
	r.Header.Set("Accept", "text/event-stream")
	res, err := c.client.Do(r)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != 200 || !strings.HasPrefix(res.Header.Get("Content-Type"), "text/event-stream") {
		return fmt.Errorf("invalid SSE response: %s", res.Status)
	}
	// Subscribe before the first poll so only one process owns notification delivery.
	if c.owned != nil {
		start.Do(func() {
			c.wg.Add(1)
			go func() { defer c.wg.Done(); c.owned.Run(c.ctx, time.Duration(c.owned.Policy.Interval)*time.Second) }()
		})
	}
	if err = c.refresh(); err != nil {
		return err
	}
	sc := bufio.NewScanner(res.Body)
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		// A long burst can overflow a subscriber's bounded channel before scan_completed.
		if sc.Text() == ": keepalive" && c.snapshot().Scanning {
			if err = c.refresh(); err != nil {
				return err
			}
		}
		line, ok := strings.CutPrefix(sc.Text(), "data:")
		if !ok {
			continue
		}
		var e model.Event
		if err = json.Unmarshal([]byte(line), &e); err != nil {
			return err
		}
		switch e.Type {
		case "artifact_flagged", "drift_detected":
			c.alerts.Handle(e)
			c.change(func(s *snapshot) {
				if e.Severity.Rank() > s.Severity.Rank() {
					s.Severity = e.Severity
				}
				s.Tampered = s.Tampered || e.State == "tampered"
				s.Review = true
			})
		case "scan_started":
			c.change(func(s *snapshot) { s.Scanning = true })
		case "watcher_state":
			c.change(func(s *snapshot) { s.Watching = e.Action == "watching" })
		case "scan_completed", "quarantine_changed", "pin_approved":
			if err = c.refresh(); err != nil {
				return err
			}
		}
	}
	return sc.Err()
}
