package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPolicy(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PG_TEST", dir)
	if Expand("%PG_TEST%/a") != filepath.Join(dir, "a") || Expand("$PG_TEST/a") != filepath.Join(dir, "a") {
		t.Fatal("expansion")
	}
	for preset, want := range map[string]string{"developer": "none", "strict": "high", "paranoid": "medium", "unknown": ""} {
		if err := os.WriteFile(filepath.Join(dir, "policy.yaml"), []byte("preset: "+preset+"\nallow_rules: [A]\n"), 0600); err != nil {
			t.Fatal(err)
		}
		p, err := Load(dir)
		if (err != nil) != (want == "") || string(p.FailOn) != want || p.SnapshotMB != 25 || len(p.AllowRules) != 1 {
			t.Fatal(p, err)
		}
	}
}

func TestWatcherPolicy(t *testing.T) {
	dir := t.TempDir()
	const body = `preset: paranoid
hub: {listen_addr: '127.0.0.1:4141'}
watcher: {interval_sec: 8, watched_repos: [repo]}
snapshots: {max_artifact_mb: 9}
notify: {muted: true}
quarantine: {auto_quarantine_critical: false}
`
	if err := os.WriteFile(filepath.Join(dir, "policy.yaml"), []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	p, err := Load(dir)
	if err != nil || p.Auto || !p.Muted || p.Listen != "127.0.0.1:4141" || p.Interval != 8 || p.SnapshotMB != 9 || len(p.Workspaces) != 1 {
		t.Fatal(err, p)
	}
}
