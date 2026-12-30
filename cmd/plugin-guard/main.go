package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/saintose1/plugin-guard/internal/audit"
	"github.com/saintose1/plugin-guard/internal/autostart"
	"github.com/saintose1/plugin-guard/internal/bench"
	"github.com/saintose1/plugin-guard/internal/buildinfo"
	"github.com/saintose1/plugin-guard/internal/config"
	"github.com/saintose1/plugin-guard/internal/discover"
	"github.com/saintose1/plugin-guard/internal/hub"
	"github.com/saintose1/plugin-guard/internal/model"
	"github.com/saintose1/plugin-guard/internal/pinning"
	"github.com/saintose1/plugin-guard/internal/sarif"
	"github.com/saintose1/plugin-guard/internal/scanner"
	"github.com/saintose1/plugin-guard/internal/tray"
)

func main() {
	code, err := run(os.Args[1:])
	if err != nil {
		fmt.Fprintln(os.Stderr, "plugin-guard:", err)
		code = 2
	}
	os.Exit(code)
}

func output(v any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func run(args []string) (int, error) {
	if len(args) == 0 {
		return 2, errors.New("usage: plugin-guard status | scan | pins | bench | watch | dashboard | quarantine | demo | audit | tray | autostart | version")
	}
	cmd := args[0]
	if cmd == "version" || cmd == "--version" || cmd == "-version" {
		if len(args) != 1 {
			return 2, errors.New("unexpected version arguments")
		}
		fmt.Printf("plugin-guard %s\n", buildinfo.Version)
		return 0, nil
	}
	if cmd == "tray" {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		return 0, tray.Run(ctx, args[1:])
	}
	if cmd == "autostart" {
		if len(args) != 2 || args[1] != "status" && args[1] != "enable" && args[1] != "disable" {
			return 2, errors.New("usage: plugin-guard autostart enable | disable | status")
		}
		if args[1] != "status" {
			if err := autostart.Set(args[1] == "enable"); err != nil {
				return 2, err
			}
		}
		st, err := autostart.GetStatus()
		if err != nil {
			return 2, err
		}
		state := "disabled"
		if st.Enabled {
			state = "enabled"
		} else if st.Registered {
			state = "registered, target mismatch or missing"
		}
		fmt.Printf("PluginGuard autostart %s (%s)\n", state, st.Location)
		return 0, nil
	}
	flags := flag.NewFlagSet(cmd, flag.ContinueOnError)
	asJSON := flags.Bool("json", false, "emit JSON")
	if cmd == "bench" {
		n := flags.Int("iterations", 1, "number of iterations")
		md := flags.Bool("markdown", false, "emit Markdown")
		if err := flags.Parse(args[1:]); err != nil {
			return 2, err
		}
		if *n < 1 || flags.NArg() != 0 || *md && *asJSON {
			return 2, errors.New("invalid benchmark arguments")
		}
		r, err := bench.Run(*n)
		if err != nil {
			return 2, err
		}
		if *asJSON {
			err = output(r)
		} else {
			fmt.Print(r.Format(*md))
		}
		if r.Detected != 30 || r.FalsePositives != 0 {
			return 1, err
		}
		return 0, err
	}
	if cmd == "demo" && len(args) == 1 {
		return runDemo()
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return 2, err
	}
	dir := filepath.Join(home, ".plugin-guard")
	policy, err := config.Load(dir)
	if err != nil {
		return 2, err
	}
	store, err := pinning.Open(dir)
	if err != nil {
		return 2, err
	}
	switch cmd {
	case "watch", "dashboard", "demo", "quarantine", "audit":
		return commands(cmd, args[1:], home, dir, policy, store)
	}
	var path, eco, report, repo string
	var all bool
	fail := string(policy.FailOn)
	switch cmd {
	case "scan":
		flags.BoolVar(&all, "all", false, "discover all ecosystems")
		flags.StringVar(&path, "path", "", "directory, file or VSIX")
		flags.StringVar(&repo, "repo", "", "workspace to inspect")
		flags.StringVar(&eco, "ecosystem", "", "ecosystem ID")
		flags.StringVar(&report, "sarif", "", "output SARIF file")
		flags.StringVar(&fail, "fail-on", fail, "critical, high, medium, low or none")
	case "pins":
		return pins(args[1:], store, policy, home)
	case "status":
	default:
		return 2, fmt.Errorf("unknown command %q", cmd)
	}
	if err := flags.Parse(args[1:]); err != nil {
		return 2, err
	}
	if flags.NArg() != 0 || eco != "" && !slices.Contains(discover.Ecosystems, eco) || fail != "none" && model.Severity(fail).Rank() < 2 {
		return 2, errors.New("invalid scan arguments")
	}
	if all && (path != "" || eco != "" || repo != "") || path != "" && (eco != "" || repo != "") {
		return 2, errors.New("conflicting scan targets")
	}
	var artifacts []model.Artifact
	if path != "" {
		a, err := discover.Path(config.Expand(path), "workspace", "")
		if err != nil {
			return 2, err
		}
		artifacts = []model.Artifact{a}
	} else {
		roots := policy.Workspaces
		if repo != "" {
			home = ""
			roots = []string{config.Expand(repo)}
			if info, err := os.Stat(roots[0]); err != nil || !info.IsDir() {
				return 2, errors.New("invalid repo")
			}
		}
		artifacts, err = discover.Scan(home, roots...)
		if err != nil {
			return 2, err
		}
		artifacts = slices.DeleteFunc(artifacts, func(a model.Artifact) bool {
			return eco != "" && a.Ecosystem != eco
		})
	}
	journal := audit.Log{Dir: dir}
	if cmd == "scan" {
		if err = journal.Append(model.Event{Type: "scan_started", Action: "cli"}); err != nil {
			return 2, err
		}
	}
	if err := scanner.Run(artifacts, store, policy, cmd == "scan"); err != nil {
		return 2, err
	}
	if cmd == "status" {
		return 0, status(artifacts, *asJSON, policy.Listen)
	}
	code := 0
	for _, a := range artifacts {
		if len(a.Findings) > 0 || a.Drift != nil {
			if err = journal.Append(audit.Alert(a)); err != nil {
				return 2, err
			}
		}
		for _, f := range a.Findings {
			if fail != "none" && f.Severity.Rank() >= model.Severity(fail).Rank() {
				code = 1
			}
		}
	}
	if report != "" {
		if err := sarif.Write(report, artifacts); err != nil {
			return 2, err
		}
	}
	if err = journal.Append(model.Event{Type: "scan_completed", Action: "cli"}); err != nil {
		return 2, err
	}
	if *asJSON {
		return code, output(artifacts)
	}
	for _, a := range artifacts {
		fmt.Printf("%s  %s %d/100  %s\n", a.ID, a.Grade, a.Score, a.PinState)
		for _, f := range a.Findings {
			fmt.Printf("  %s %s  %s:%d  %s\n", f.Severity, f.RuleID, f.Evidence.File, f.Evidence.Line, f.Title)
		}
	}
	fmt.Printf("Scanned %d artifacts\n", len(artifacts))
	return code, nil
}

func status(items []model.Artifact, asJSON bool, addr string) error {
	if _, _, err := hub.Address(addr); err != nil {
		return err
	}
	hub := "offline"
	if conn, err := net.DialTimeout("tcp", addr, 200*time.Millisecond); err == nil {
		conn.Close()
		hub = "listening"
	}
	type counts struct{ Total, A, B, C, D, F, Drifted, Tampered int }
	coverage := map[string]*counts{}
	for _, eco := range discover.Ecosystems {
		coverage[eco] = &counts{}
	}
	for _, a := range items {
		c := coverage[a.Ecosystem]
		c.Total++
		switch a.Grade {
		case "A":
			c.A++
		case "B":
			c.B++
		case "C":
			c.C++
		case "D":
			c.D++
		case "F":
			c.F++
		}
		switch a.PinState {
		case "tampered":
			c.Tampered++
		case "drifted":
			c.Drifted++
		}
	}
	if asJSON {
		return output(map[string]any{"hub": hub, "coverage": coverage, "artifacts": items})
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "Ecosystem\tTotal\tA\tB\tC\tD\tF\tDrifted\tTampered")
	for _, eco := range discover.Ecosystems {
		c := coverage[eco]
		fmt.Fprintf(w, "%s\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%d\n", eco, c.Total, c.A, c.B, c.C, c.D, c.F, c.Drifted, c.Tampered)
	}
	if err := w.Flush(); err != nil {
		return err
	}
	for _, a := range items {
		if a.Drift != nil {
			fmt.Println(a.PinState, a.ID)
		}
	}
	fmt.Printf("%d artifacts | Hub %s %s\n", len(items), addr, hub)
	return nil
}

func pins(args []string, s *pinning.Store, p config.Policy, home string) (int, error) {
	if len(args) == 1 && args[0] == "reset" {
		if err := s.Reset(); err != nil {
			return 2, err
		}
		return 0, (&audit.Log{Dir: s.Dir}).Append(model.Event{Type: "pins_reset"})
	}
	if len(args) == 1 && args[0] == "list" {
		ids := []string{}
		for id := range s.Pins {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		for _, id := range ids {
			pin := s.Pins[id]
			fmt.Println(id, pin.Version, pin.RootHash, pin.State)
		}
		return 0, nil
	}
	if len(args) != 2 || args[0] != "approve" && args[0] != "diff" {
		return 2, errors.New("usage: pins list | approve <id> | diff <id> | reset")
	}
	id := args[1]
	items, err := discover.Scan(home, p.Workspaces...)
	if err != nil {
		return 2, err
	}
	var target *model.Artifact
	for i := range items {
		if items[i].ID == id {
			if target != nil {
				return 2, errors.New("ambiguous artifact ID")
			}
			target = &items[i]
		}
	}
	if target == nil {
		if old, ok := s.Pins[id]; ok {
			parts := strings.SplitN(id, ":", 3)
			if len(parts) != 3 {
				return 2, errors.New("invalid pin ID")
			}
			a, err := discover.Path(old.InstallPath, parts[0], parts[1])
			if err != nil {
				return 2, err
			}
			if a.InstallPath != old.InstallPath {
				return 2, errors.New("pin target changed")
			}
			a.ID = id
			target = &a
		} else {
			return 2, fmt.Errorf("unknown artifact %q", id)
		}
	}
	if err := scanner.Inspect(target, s, p); err != nil {
		return 2, err
	}
	if args[0] == "diff" {
		return 0, output(map[string]any{"state": target.PinState, "drift": target.Drift})
	}
	if err := s.Approve(*target, p.SnapshotMB<<20); err != nil {
		return 2, err
	}
	if err := (&audit.Log{Dir: s.Dir}).Append(model.Event{Type: "pin_approved", ArtifactID: target.ID, State: "verified"}); err != nil {
		return 2, err
	}
	fmt.Println("Approved", target.ID, target.RootHash)
	return 0, nil
}
