package tray

import (
	"context"
	"fmt"
	"time"

	"github.com/saintose1/plugin-guard/internal/autostart"
)

type action uintptr

const (
	console action = iota + 1
	scan
	vault
	demo
	pause
	mute
	startup
	folder
	quit
)

type item struct {
	id      action
	label   string
	checked bool
}

func menu(s snapshot, muted, auto bool) []item {
	watch := "Pause Watcher"
	if !s.Watching {
		watch = "Resume Watcher"
	}
	sound := "Mute Notifications"
	if muted {
		sound = "Unmute Notifications"
	}
	return []item{
		{console, "Open PluginGuard Console", false},
		{scan, "Scan All Now", false},
		{vault, fmt.Sprintf("Quarantine Vault (%d)", s.Vault), false},
		{demo, "Run Red-Team Demo", false},
		{pause, watch, false},
		{mute, sound, muted},
		{startup, "Start with Windows", auto},
		{folder, "Open Data Folder", false},
		{quit, "Quit", false},
	}
}

func (c *controller) act(a action) error {
	ctx, cancel := context.WithTimeout(c.ctx, 2*time.Minute)
	defer cancel()
	if a == pause || a == mute || a == startup {
		c.toggles.Lock()
		defer c.toggles.Unlock()
	}
	switch a {
	case console:
		return c.open(c.base)
	case scan:
		return c.request(ctx, "/api/scan", `{"scope":"all"}`, nil)
	case vault:
		return c.open(c.base + "/#quarantine")
	case demo:
		if err := c.request(ctx, "/api/demo/run", "{}", nil); err != nil {
			return err
		}
		return c.open(c.base)
	case pause:
		var state struct{ Watching bool }
		if err := c.request(ctx, "/api/watch/toggle", "{}", &state); err != nil {
			return err
		}
		c.change(func(s *snapshot) { s.Watching = state.Watching })
	case mute:
		c.alerts.SetMuted(!c.alerts.Muted())
	case startup:
		st, err := autostart.GetStatus()
		if err != nil {
			return err
		}
		return autostart.Set(!st.Enabled)
	case folder:
		return c.folder(c.dir)
	case quit:
		c.cancel()
	default:
		return fmt.Errorf("unknown tray action %d", a)
	}
	return nil
}
