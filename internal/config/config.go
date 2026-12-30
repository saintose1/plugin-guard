package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/saintose1/plugin-guard/internal/model"
	"gopkg.in/yaml.v3"
)

type Policy struct {
	Listen         string         `yaml:"-"`
	Interval       int            `yaml:"watch_interval_sec"`
	Auto           bool           `yaml:"auto_quarantine_critical"`
	Muted          bool           `yaml:"-"`
	Preset         string         `yaml:"preset"`
	FailOn         model.Severity `yaml:"fail_on"`
	TOFU           bool           `yaml:"tofu"`
	SnapshotMB     int64          `yaml:"snapshot_mb"`
	AllowArtifacts []string       `yaml:"allow_artifacts"`
	AllowRules     []string       `yaml:"allow_rules"`
	Workspaces     []string       `yaml:"workspaces"`
}

var winEnv = regexp.MustCompile(`%[A-Za-z_][A-Za-z_0-9]*%`)

func Expand(path string) string {
	path = os.ExpandEnv(winEnv.ReplaceAllStringFunc(path, func(s string) string { return os.Getenv(s[1 : len(s)-1]) }))
	if path == "~" || strings.HasPrefix(path, "~/") || strings.HasPrefix(path, `~\`) {
		home, _ := os.UserHomeDir()
		path = filepath.Join(home, path[1:])
	}
	return filepath.Clean(path)
}

func Load(dir string) (Policy, error) {
	p := Policy{Preset: "developer", SnapshotMB: 25, Interval: 5, Listen: "127.0.0.1:4041"}
	b, err := os.ReadFile(filepath.Join(dir, "policy.yaml"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return p, err
	}
	if err = yaml.Unmarshal(b, &p); err != nil {
		return p, err
	}
	var opts struct {
		Hub struct {
			Listen string `yaml:"listen_addr"`
		}
		Watcher struct {
			Interval *int     `yaml:"interval_sec"`
			Repos    []string `yaml:"watched_repos"`
		}
		Quarantine struct {
			Auto *bool `yaml:"auto_quarantine_critical"`
		}
		Auto      *bool `yaml:"auto_quarantine_critical"`
		Snapshots struct {
			Max *int64 `yaml:"max_artifact_mb"`
		}
		Notify struct{ Muted bool }
	}
	if err = yaml.Unmarshal(b, &opts); err != nil {
		return p, err
	}
	if opts.Hub.Listen != "" {
		p.Listen = opts.Hub.Listen
	}
	if opts.Watcher.Interval != nil {
		p.Interval = *opts.Watcher.Interval
	}
	if p.Interval <= 0 || p.Interval > 86400 {
		return p, fmt.Errorf("invalid watcher interval")
	}
	p.Workspaces = append(p.Workspaces, opts.Watcher.Repos...)
	p.Muted = opts.Notify.Muted
	if opts.Snapshots.Max != nil {
		p.SnapshotMB = *opts.Snapshots.Max
	}
	if opts.Auto == nil {
		p.Auto = p.Preset == "strict" || p.Preset == "paranoid"
	}
	if opts.Quarantine.Auto != nil {
		p.Auto = *opts.Quarantine.Auto
	}
	threshold, ok := map[string]model.Severity{"developer": "none", "strict": "high", "paranoid": "medium"}[p.Preset]
	if !ok || p.SnapshotMB < 0 || p.SnapshotMB > 1<<40 {
		return p, fmt.Errorf("invalid preset or snapshot_mb")
	}
	if p.FailOn == "" {
		p.FailOn = threshold
	}
	if p.FailOn != "none" && p.FailOn.Rank() < 2 {
		return p, fmt.Errorf("invalid fail_on %q", p.FailOn)
	}
	for i, path := range p.Workspaces {
		p.Workspaces[i] = Expand(path)
	}
	return p, nil
}
