package discover

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/saintose1/plugin-guard/internal/model"
)

var Ecosystems = []string{"vscode", "cursor", "windsurf", "antigravity", "claude-code", "codex", "opencode", "workspace"}

type source struct {
	eco, kind, path string
	children        bool
}

func Scan(home string, repos ...string) ([]model.Artifact, error) {
	xdg := os.Getenv("XDG_CONFIG_HOME")
	if !filepath.IsAbs(xdg) {
		xdg = filepath.Join(home, ".config")
	}
	roots := []source{
		{"vscode", "ide_extension", ".vscode/extensions", true},
		{"cursor", "ide_extension", ".cursor/extensions", true},
		{"cursor", "agent_rule", ".cursor/rules", true},
		{"windsurf", "ide_extension", ".codeium/windsurf/extensions", true},
		{"antigravity", "agent_plugin", ".gemini/antigravity/plugins", true},
		{"antigravity", "agent_skill", ".gemini/antigravity/skills", true},
		{"antigravity", "agent_skill", ".agents/skills", true},
		{"claude-code", "agent_plugin", ".claude/plugins", true},
		{"claude-code", "agent_skill", ".claude/skills", true},
		{"claude-code", "ide_hook", ".claude/settings.json", false},
		{"codex", "agent_skill", ".codex/skills", true},
		{"codex", "agent_rule", ".codex/config.toml", false},
		{"opencode", "agent_plugin", filepath.Join(xdg, "opencode/plugins"), true},
		{"opencode", "agent_skill", filepath.Join(xdg, "opencode/skills"), true},
	}
	if home == "" {
		roots = nil
	}
	out := []model.Artifact{}
	seen := map[string]bool{}
	add := func(s source, path, repo string) error {
		info, err := os.Lstat(path)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if info.Mode()&fs.ModeSymlink != 0 || (!info.IsDir() && !info.Mode().IsRegular()) {
			return nil
		}
		if s.kind == "ide_extension" && !info.IsDir() || strings.HasSuffix(path, ".sample") {
			return nil
		}
		abs, err := filepath.EvalSymlinks(path)
		if err != nil {
			return err
		}
		abs, err = filepath.Abs(abs)
		if err != nil {
			return err
		}
		if seen[abs] {
			return nil
		}
		seen[abs] = true
		a, err := Path(abs, s.eco, s.kind)
		if err != nil {
			return err
		}
		if repo != "" {
			rel, err := filepath.Rel(repo, path)
			if err != nil {
				return err
			}
			a.RepoPath = filepath.ToSlash(rel)
			a.ID = ID(a, filepath.Join(filepath.Base(repo), rel))
		}
		if a.FileCount > 0 {
			out = append(out, a)
		}
		return nil
	}
	visit := func(base string, s source, repo string) error {
		path := s.path
		if !filepath.IsAbs(path) {
			path = filepath.Join(base, path)
		}
		// Home profiles can be relocated via junctions. Never follow links out of a repository.
		check := base
		if filepath.IsAbs(s.path) {
			check = xdg
		}
		rel, err := filepath.Rel(check, path)
		if err != nil {
			return err
		}
		for _, part := range strings.Split(rel, string(filepath.Separator)) {
			check = filepath.Join(check, part)
			info, err := os.Lstat(check)
			if errors.Is(err, fs.ErrNotExist) {
				return nil
			}
			if err != nil {
				return err
			}
			if info.Mode()&fs.ModeSymlink != 0 {
				if repo != "" {
					return nil
				}
				resolved, err := filepath.EvalSymlinks(check)
				if err != nil {
					return nil
				}
				check = resolved
			}
		}
		path = check
		if !s.children {
			return add(s, path, repo)
		}
		entries, err := os.ReadDir(path)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		for _, d := range entries {
			if repo != "" && d.IsDir() && (s.path == ".agents" && d.Name() == "skills" || s.path == ".opencode" && (d.Name() == "skills" || d.Name() == "plugins")) {
				continue
			}
			if strings.HasPrefix(d.Name(), ".") && s.kind != "agent_skill" {
				continue
			}
			if err := add(s, filepath.Join(path, d.Name()), repo); err != nil {
				return err
			}
		}
		return nil
	}
	for _, s := range roots {
		if err := visit(home, s, ""); err != nil {
			return nil, err
		}
	}
	for _, repo := range repos {
		abs, err := filepath.Abs(repo)
		if err != nil {
			return nil, err
		}
		repo = abs
		for _, s := range []source{
			{"workspace", "ide_hook", ".git/hooks", true}, {"workspace", "npm_script", "package.json", false},
			{"workspace", "ide_hook", ".vscode/tasks.json", false}, {"workspace", "ide_hook", ".vscode/settings.json", false},
			{"cursor", "agent_rule", ".cursorrules", false}, {"cursor", "agent_rule", ".cursor/rules", true},
			{"windsurf", "agent_rule", ".windsurfrules", false}, {"antigravity", "agent_rule", ".agents", true},
			{"antigravity", "agent_skill", ".agents/skills", true}, {"opencode", "agent_skill", ".opencode/skills", true}, {"opencode", "agent_plugin", ".opencode/plugins", true},
			{"claude-code", "agent_skill", ".claude/skills", true}, {"codex", "agent_skill", ".codex/skills", true},
			{"claude-code", "agent_rule", "CLAUDE.md", false}, {"codex", "agent_rule", "AGENTS.md", false},
			{"opencode", "agent_plugin", ".opencode", true},
		} {
			if err := visit(repo, s, repo); err != nil {
				return nil, err
			}
		}
		claude := filepath.Join(repo, ".claude")
		info, err := os.Lstat(claude)
		if errors.Is(err, fs.ErrNotExist) || err == nil && info.Mode()&fs.ModeSymlink != 0 {
			continue
		}
		if err != nil {
			return nil, err
		}
		matches, err := os.ReadDir(claude)
		if err != nil {
			return nil, err
		}
		for _, entry := range matches {
			if !strings.HasPrefix(entry.Name(), "settings") || !strings.HasSuffix(entry.Name(), ".json") {
				continue
			}
			path := filepath.Join(claude, entry.Name())
			if err := add(source{"claude-code", "ide_hook", path, false}, path, repo); err != nil {
				return nil, err
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func ID(a model.Artifact, name string) string {
	return a.Ecosystem + ":" + a.Kind + ":" + strings.ToLower(filepath.ToSlash(strings.TrimSpace(name)))
}

func Identity(a *model.Artifact, b []byte) {
	var p struct{ Name, Publisher, Version string }
	if json.Unmarshal(b, &p) != nil {
		return
	}
	if p.Name != "" {
		a.Name = p.Name
	}
	a.Publisher = p.Publisher
	a.Version = p.Version
	name := a.Name
	if p.Publisher != "" {
		name = p.Publisher + "." + name
	}
	a.ID = ID(*a, name)
}

func Path(path, eco, kind string) (model.Artifact, error) {
	var a model.Artifact
	abs, err := filepath.Abs(path)
	if err != nil {
		return a, err
	}
	abs, err = filepath.EvalSymlinks(abs)
	if err != nil {
		return a, err
	}
	st, err := os.Stat(abs)
	if err != nil {
		return a, err
	}
	if kind == "" {
		kind = "agent_plugin"
		switch {
		case !st.IsDir() && (strings.EqualFold(filepath.Ext(abs), ".vsix") || strings.EqualFold(filepath.Ext(abs), ".zip")):
			kind = "vsix"
		case exists(filepath.Join(abs, "SKILL.md")):
			kind = "agent_skill"
		case exists(filepath.Join(abs, "package.json")):
			kind = "ide_extension"
		}
	}
	a = model.Artifact{InstallPath: abs, Ecosystem: eco, Kind: kind, Name: st.Name(), PinState: "unpinned"}
	a.ID = ID(a, a.Name)
	if !st.IsDir() {
		if !st.Mode().IsRegular() {
			return a, fs.ErrInvalid
		}
		a.Files = []string{a.Name}
		a.FileCount = 1
		a.TotalBytes = st.Size()
		a.Fingerprint = fmt.Sprint(st.Size(), ":", st.ModTime().UnixNano())
		return a, nil
	}
	// WalkDir never follows directory symlinks. Skip special files including pipes.
	meta := sha256.New()
	err = filepath.WalkDir(abs, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(abs, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if strings.HasPrefix(rel, ".git/") && rel != ".git/hooks" {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		fmt.Fprintf(meta, "%s\x00%d:%d\n", rel, info.Size(), info.ModTime().UnixNano())
		a.Files = append(a.Files, rel)
		a.TotalBytes += info.Size()
		if rel == "package.json" || rel == ".claude-plugin/plugin.json" {
			f, err := os.Open(path)
			if err != nil {
				return err
			}
			b, err := io.ReadAll(io.LimitReader(f, 4<<20))
			f.Close()
			if err != nil {
				return err
			}
			Identity(&a, b)
		}
		return nil
	})
	a.Fingerprint = fmt.Sprintf("%x", meta.Sum(nil))
	a.FileCount = len(a.Files)
	return a, err
}

func exists(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.Mode().IsRegular()
}
