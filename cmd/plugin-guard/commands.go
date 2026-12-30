package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/saintose1/plugin-guard/internal/audit"
	"github.com/saintose1/plugin-guard/internal/config"
	"github.com/saintose1/plugin-guard/internal/demo"
	"github.com/saintose1/plugin-guard/internal/discover"
	"github.com/saintose1/plugin-guard/internal/hub"
	"github.com/saintose1/plugin-guard/internal/model"
	"github.com/saintose1/plugin-guard/internal/pinning"
	"github.com/saintose1/plugin-guard/internal/quarantine"
	"github.com/saintose1/plugin-guard/internal/scanner"
	"github.com/saintose1/plugin-guard/internal/watcher"
)

func runDemo() (code int, err error) {
	d, err := demo.Run()
	if err != nil {
		return 2, err
	}
	defer func() { err = errors.Join(err, d.Close()) }()
	for _, a := range d.Items {
		var rules []string
		for _, f := range a.Findings {
			rules = append(rules, f.RuleID)
		}
		fmt.Printf("%-18s %s %3d  %s  %s\n", a.Name, a.Grade, a.Score, a.PinState, strings.Join(rules, ", "))
	}
	fmt.Println("4/4 attacks detected | clean control Grade A")
	return 0, nil
}

func commands(cmd string, args []string, home, dir string, p config.Policy, store *pinning.Store) (int, error) {
	flags := flag.NewFlagSet(cmd, flag.ContinueOnError)
	w := watcher.New(home, dir, p)
	switch cmd {
	case "audit":
		limit := flags.Int("tail", 100, "number of recent events")
		format := flags.String("export", "json", "json or csv")
		if err := flags.Parse(args); err != nil {
			return 2, err
		}
		if flags.NArg() != 0 {
			return 2, errors.New("unexpected audit arguments")
		}
		events, err := w.Log.Tail(*limit, 0)
		if err != nil {
			return 2, err
		}
		return 0, audit.Export(os.Stdout, *format, events)
	case "quarantine":
		if len(args) == 1 && args[0] == "list" {
			items, err := w.List()
			if err != nil {
				return 2, err
			}
			return 0, output(items)
		}
		if len(args) != 2 {
			return 2, errors.New("usage: quarantine list | apply <id> | restore <qid> | rollback <id>")
		}
		action, id := args[0], args[1]
		if action == "restore" {
			if err := w.Quarantine(id, true); err != nil {
				return 2, err
			}
			fmt.Println("Restored", id)
			return 0, nil
		}
		if action != "apply" && action != "rollback" {
			return 2, errors.New("unknown quarantine action")
		}
		items, err := discover.Scan(home, p.Workspaces...)
		if err != nil {
			return 2, err
		}
		var a *model.Artifact
		for i := range items {
			if items[i].ID == id {
				if a != nil {
					return 2, errors.New("ambiguous artifact ID")
				}
				a = &items[i]
			}
		}
		var m quarantine.Meta
		if action == "rollback" {
			path := ""
			if a != nil {
				path = a.InstallPath
			}
			m, err = w.Vault.RollbackAt(id, path)
		} else {
			if a == nil {
				return 2, errors.New("unknown artifact ID")
			}
			if err = scanner.Inspect(a, store, p); err != nil {
				return 2, err
			}
			m, err = w.Vault.Apply(*a, "manual")
		}
		if err != nil {
			return 2, err
		}
		if err = w.Publish(model.Event{Type: "quarantine_changed", Action: action, ArtifactID: id, QuarantineID: m.ID}); err != nil {
			return 2, err
		}
		return 0, output(m)
	}
	addr := p.Listen
	interval := time.Duration(p.Interval) * time.Second
	open := cmd == "dashboard"
	noOpen := false
	if cmd == "demo" {
		flags.BoolVar(&open, "dashboard", false, "open demo in the Hub")
	} else {
		flags.StringVar(&addr, "listen", addr, "Hub loopback address")
		if cmd == "watch" {
			flags.DurationVar(&interval, "interval", interval, "poll interval")
			flags.BoolVar(&w.Policy.Auto, "auto-quarantine", p.Auto, "automatically quarantine critical alerts")
		} else {
			flags.BoolVar(&noOpen, "no-open", false, "do not launch a browser")
		}
	}
	if err := flags.Parse(args); err != nil {
		return 2, err
	}
	if interval <= 0 || flags.NArg() != 0 {
		return 2, errors.New("invalid arguments")
	}
	if cmd == "demo" && !open {
		return runDemo()
	}
	addr, _, err := hub.Address(addr)
	if err != nil {
		return 2, err
	}
	url := "http://" + addr
	ln, err := net.Listen("tcp4", addr)
	if err != nil {
		if cmd == "watch" {
			return 2, err
		}
		if e := existing(dir, url, cmd == "demo"); e != nil {
			return 2, errors.Join(err, e)
		}
		if !noOpen {
			return 0, browser(url)
		}
		fmt.Println(url)
		return 0, nil
	}
	defer ln.Close()
	h, err := hub.New(w, addr)
	if err != nil {
		return 2, err
	}
	if cmd == "demo" {
		if _, err = w.Demo(false); err != nil {
			return 2, err
		}
	}
	defer w.Demo(true)
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	fmt.Println("PluginGuard Hub", url)
	if open && !noOpen {
		if err := browser(url); err != nil {
			fmt.Fprintln(os.Stderr, err)
		}
	}
	done := make(chan struct{})
	go func() { defer close(done); w.Run(ctx, interval) }()
	err = h.Serve(ctx, ln)
	cancel()
	<-done
	return 0, err
}

func existing(dir, url string, loadDemo bool) error {
	token, err := hub.Token(dir)
	if err != nil {
		return err
	}
	client := hub.Client(token)
	client.Timeout = 5 * time.Second
	defer client.CloseIdleConnections()
	for _, path := range []string{"/api/health", "/api/demo/run"} {
		method := "GET"
		if path == "/api/demo/run" {
			if !loadDemo {
				break
			}
			method = "POST"
		}
		req, err := http.NewRequest(method, url+path, nil)
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Origin", url)
		res, err := client.Do(req)
		if err != nil {
			return err
		}
		_, err = io.Copy(io.Discard, res.Body)
		res.Body.Close()
		if err != nil {
			return err
		}
		if res.StatusCode != 200 {
			return fmt.Errorf("Hub HTTP %d", res.StatusCode)
		}
	}
	return nil
}

func browser(url string) error {
	var c *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		c = exec.Command("rundll32.exe", "url.dll,FileProtocolHandler", url)
	case "darwin":
		c = exec.Command("open", url)
	default:
		c = exec.Command("xdg-open", url)
	}
	if err := c.Start(); err != nil {
		return err
	}
	go c.Wait()
	return nil
}
