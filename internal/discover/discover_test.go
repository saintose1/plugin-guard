package discover

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestScan(t *testing.T) {
	home := t.TempDir()
	repo := filepath.Join(home, "MyRepo")
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "xdg"))
	if items, err := Scan(home, repo); err != nil || len(items) != 0 {
		t.Fatal(items, err)
	}
	for _, p := range []string{".vscode/extensions/abc-1/package.json", ".cursor/extensions/plugin/main.js", ".codeium/windsurf/extensions/test/index.js", ".agents/skills/fmt/SKILL.md", ".claude/settings.json", ".codex/skills/test/SKILL.md", "xdg/opencode/plugins/hook.ts", "MyRepo/.vscode/tasks.json", "MyRepo/.git/hooks/pre-commit", "MyRepo/.claude/settings.local.json", "MyRepo/AGENTS.md"} {
		path := filepath.Join(home, p)
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(`{"name":"Example","publisher":"Vendor","version":"1"}`), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(home, filepath.Join(home, ".agents/skills/fmt/loop")); err != nil {
		t.Log(err)
	}
	items, err := Scan(home, repo, repo)
	if err != nil || len(items) != 11 {
		t.Fatal(items, err)
	}
	var ids []string
	seen := map[string]bool{}
	for _, a := range items {
		ids = append(ids, a.ID)
		seen[a.Ecosystem] = true
		if a.FileCount != 1 || strings.Contains(a.ID, "\\") {
			t.Fatal(a)
		}
	}
	if len(seen) != 8 || !slices.Contains(ids, "vscode:ide_extension:vendor.example") || !slices.Contains(ids, "workspace:ide_hook:myrepo/.vscode/tasks.json") {
		t.Fatal(ids)
	}
}

func TestRelocatedProfile(t *testing.T) {
	home := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	profile := t.TempDir()
	if err := os.WriteFile(filepath.Join(profile, "settings.json"), []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(profile, filepath.Join(home, ".claude")); err != nil {
		t.Skip(err)
	}
	cycle := filepath.Join(home, ".cursor")
	if err := os.Symlink(cycle, cycle); err != nil {
		t.Fatal(err)
	}
	items, err := Scan(home)
	if err != nil || len(items) != 1 || items[0].Ecosystem != "claude-code" {
		t.Fatal(items, err)
	}
}
