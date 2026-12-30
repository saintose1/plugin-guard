// Package notify coalesces security events without exposing evidence or secrets.
package notify

import (
	"fmt"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/saintose1/plugin-guard/internal/model"
)

type Message struct {
	Title, Body string
	Critical    bool
}

type Dispatcher struct {
	mu            sync.Mutex
	muted, closed bool
	send          func(Message)
	timer         *time.Timer
	pending       map[string]int
	last          map[string]time.Time
	delay         time.Duration
}

func New(muted bool, send func(Message)) *Dispatcher {
	if send == nil {
		send = System
	}
	return &Dispatcher{muted: muted, send: send, pending: map[string]int{}, last: map[string]time.Time{}, delay: 1500 * time.Millisecond}
}

func priority(e model.Event) int {
	if e.Type != "artifact_flagged" && e.Type != "drift_detected" {
		return 0
	}
	switch {
	case e.State == "tampered":
		return 4
	case e.Severity == "critical":
		return 3
	case e.State == "drifted" || e.Type == "drift_detected":
		return 2
	case e.Severity == "high":
		return 1
	}
	return 0
}

func (d *Dispatcher) Handle(e model.Event) {
	level := priority(e)
	if level == 0 {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed || d.muted || d.pending[e.ArtifactID] >= level {
		return
	}
	now := time.Now()
	key := fmt.Sprintf("%d:%s", level, e.ArtifactID)
	if now.Sub(d.last[key]) < 30*time.Second {
		return
	}
	d.pending[e.ArtifactID] = level
	if d.timer == nil {
		// A fixed window prevents an unending scan from postponing a critical alert.
		d.timer = time.AfterFunc(d.delay, d.flush)
	}
}

func (d *Dispatcher) flush() {
	d.mu.Lock()
	d.timer = nil
	if d.closed || d.muted || len(d.pending) == 0 {
		d.mu.Unlock()
		return
	}
	now := time.Now()
	for k, t := range d.last {
		if now.Sub(t) >= 30*time.Second {
			delete(d.last, k)
		}
	}
	var id string
	highest := 0
	for k, level := range d.pending {
		d.last[fmt.Sprintf("%d:%s", level, k)] = now
		if level > highest || level == highest && k < id {
			highest = level
			id = k
		}
	}
	n := len(d.pending)
	clear(d.pending)
	d.mu.Unlock()
	id = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf) {
			return -1
		}
		return r
	}, id)
	if r := []rune(id); len(r) > 130 {
		id = string(r[:129]) + "…"
	}
	if n > 1 {
		id = fmt.Sprintf("%s (+%d more)", id, n-1)
	}
	title := [...]string{"", "High-risk finding", "Update drift", "Critical threat", "Tampered in place"}[highest]
	d.send(Message{Title: "PluginGuard · " + title, Body: id, Critical: highest >= 3})
}

func (d *Dispatcher) SetMuted(muted bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.muted = muted
	if muted {
		clear(d.pending)
	}
}

func (d *Dispatcher) Muted() bool { d.mu.Lock(); defer d.mu.Unlock(); return d.muted }

func (d *Dispatcher) Close() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.closed = true
	if d.timer != nil {
		d.timer.Stop()
	}
	clear(d.pending)
}
