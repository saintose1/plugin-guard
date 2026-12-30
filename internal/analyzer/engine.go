package analyzer

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/saintose1/plugin-guard/internal/config"
	"github.com/saintose1/plugin-guard/internal/discover"
	"github.com/saintose1/plugin-guard/internal/filetxn"
	"github.com/saintose1/plugin-guard/internal/model"
	"github.com/saintose1/plugin-guard/internal/pinning"
)

const maxText = 4 << 20

type engine struct {
	a           *model.Artifact
	seen        map[string]bool
	domains     map[string]bool
	env, binary *model.Evidence
	sink        bool
	weakEnv     bool
	native      bool
}

type source struct {
	*engine
	name, text string
	origin     *model.Evidence
}

func Analyze(a *model.Artifact, p config.Policy) error {
	a.ScannedAt = time.Now().UTC()
	a.FileHashes = map[string]string{}
	a.Findings = []model.Finding{}
	a.Capabilities = model.CapabilitySet{}
	a.TotalBytes = 0
	a.Drift = nil
	e := engine{a: a, seen: map[string]bool{}, domains: map[string]bool{}}
	st, err := os.Lstat(a.InstallPath)
	if err != nil {
		return err
	}
	if a.Kind == "vsix" {
		f, err := filetxn.OpenRegular(a.InstallPath, st)
		if err != nil {
			return err
		}
		err = inspectZip(f, st.Size(), e.read)
		f.Close()
		if err != nil {
			return err
		}
	} else {
		for _, name := range a.Files {
			path := a.InstallPath
			if !filepath.IsLocal(name) {
				return fmt.Errorf("unsafe relative path %q", name)
			}
			if st.IsDir() {
				path = filepath.Join(path, filepath.FromSlash(name))
			}
			info, err := os.Lstat(path)
			if err != nil {
				return err
			}
			if !info.Mode().IsRegular() {
				return fmt.Errorf("not a regular file: %s", path)
			}
			f, err := filetxn.OpenRegular(path, info)
			if err != nil {
				return err
			}
			err = e.read(name, f, info.Size())
			f.Close()
			if err != nil {
				return fmt.Errorf("%s: %w", path, err)
			}
		}
	}
	return e.finish(p)
}

func Upload(name string, data []byte, p config.Policy) (model.Artifact, error) {
	a := model.Artifact{Name: name, Kind: "vsix", Ecosystem: "workspace", PinState: "unpinned", ScannedAt: time.Now().UTC(), FileHashes: map[string]string{}, Findings: []model.Finding{}}
	a.ID = discover.ID(a, name)
	e := engine{a: &a, seen: map[string]bool{}, domains: map[string]bool{}}
	if err := inspectZip(bytes.NewReader(data), int64(len(data)), e.read); err != nil {
		return a, err
	}
	err := e.finish(p)
	return a, err
}

func (e *engine) finish(p config.Policy) error {
	a := e.a
	a.FileCount = len(a.FileHashes)
	a.RootHash = pinning.Root(a.FileHashes)
	if e.env != nil && e.sink {
		severity := model.Severity("high")
		if e.weakEnv && !e.seen["CODE_EXFIL_WEBHOOK"] {
			severity = "low"
		}
		e.add("CODE_ENV_EXFIL", "exfil", severity, "Environment access and outbound request", *e.env)
		if severity == "low" {
			a.Findings[len(a.Findings)-1].Confidence = "medium"
		}
	}
	if e.binary != nil && !e.native && (a.Kind == "agent_skill" || a.Kind == "ide_extension" || a.Kind == "vsix") {
		e.add("CODE_UNEXPECTED_BINARY", "code", "high", "Unexpected native executable", *e.binary)
	}
	for d := range e.domains {
		a.Capabilities.Domains = append(a.Capabilities.Domains, d)
	}
	sort.Strings(a.Capabilities.Domains)
	Score(a, p)
	return nil
}

func (e *engine) read(name string, r io.Reader, size int64) error {
	r = io.LimitReader(r, size+1)
	h := sha256.New()
	var b []byte
	if pinning.Text(name) {
		var err error
		b, err = io.ReadAll(io.LimitReader(io.TeeReader(r, h), maxText))
		if err != nil {
			return err
		}
	}
	n, err := io.Copy(h, r)
	if err != nil {
		return err
	}
	if n+int64(len(b)) != size {
		return fmt.Errorf("size mismatch for %s", name)
	}
	e.a.FileHashes[name] = hex.EncodeToString(h.Sum(nil))
	e.a.TotalBytes += size
	lower := strings.ToLower(name)
	if e.a.Kind == "vsix" && (lower == "extension/package.json" || lower == "package.json") {
		discover.Identity(e.a, b)
	}
	test := testPath.MatchString(lower)
	switch strings.ToLower(filepath.Ext(name)) {
	case ".exe", ".dll", ".so", ".dylib", ".scr":
		// Exact Microsoft-signed vswhere build, never trust the filename or publisher alone.
		const vswhere = "e50a14767c27477f634a4c19709d35c27a72f541fb2ba5c3a446c80998a86419"
		helper := strings.TrimPrefix(lower, "extension/") == "res/vswhere.exe" && e.a.FileHashes[name] == vswhere
		if !test && !helper && e.binary == nil {
			e.binary = &model.Evidence{File: name, Line: 1, Col: 1, Match: clip(name, 240), ContextStart: 1}
		}
	}
	if len(b) == 0 || bytes.IndexByte(b, 0) >= 0 {
		return nil
	}
	s := source{engine: e, name: name, text: string(b)}
	md := strings.HasSuffix(lower, ".md") || strings.HasSuffix(lower, ".mdc") || strings.HasSuffix(lower, "rules")
	manifest := strings.HasSuffix(lower, ".json") || strings.HasSuffix(lower, ".toml") || strings.HasSuffix(lower, ".yaml") || strings.HasSuffix(lower, ".yml")
	catalog := strings.HasSuffix(lower, ".cache/search.json") || strings.HasPrefix(filepath.Base(lower), "plugin-directory-cache-") && strings.HasSuffix(lower, ".json")
	if catalog || filepath.Base(lower) == ".gitignore" {
		return nil
	}
	s.prompt(md, manifest && (!strings.HasSuffix(lower, ".json") || strings.HasSuffix(lower, "package.json") || strings.HasSuffix(lower, "plugin.json") || strings.HasSuffix(lower, "settings.json") || strings.HasSuffix(lower, "tasks.json")))
	if md && !test {
		s.extractDomains(false)
	}
	if test {
		return nil
	}
	s.manifest()
	if !md && !strings.HasSuffix(lower, ".schema.json") && !((strings.HasPrefix(filepath.Base(lower), "nls.") || strings.Contains(filepath.Base(lower), ".nls.")) && strings.HasSuffix(lower, ".json")) && !strings.HasSuffix(lower, ".lock") && !strings.HasSuffix(lower, "package-lock.json") {
		s.code()
	}
	return nil
}

var testPath = regexp.MustCompile(`(^|/)(tests?|__tests__)/`)

func (e *engine) add(id, cat string, sev model.Severity, title string, ev model.Evidence) {
	if e.seen[id] {
		return
	}
	e.seen[id] = true
	e.a.Findings = append(e.a.Findings, model.Finding{RuleID: id, Category: cat, Severity: sev, Confidence: "high", Title: title, Description: title + " in " + ev.File, Remediation: "Review the matched content and verify its origin before enabling this artifact.", Evidence: ev})
}

func (s source) flag(re *regexp.Regexp, id, cat string, sev model.Severity, title string) {
	if s.seen[id] {
		return
	}
	var m []int
	if len(s.text) > 8192 && (re == persist || re == stealth || re == dynamic) {
		m = windowMatch(re, s.text)
	} else {
		m = re.FindStringIndex(s.text)
	}
	if m != nil {
		s.add(id, cat, sev, title, s.evidence(m))
	}
}

func clip(t string, n int) string {
	for i := range t {
		if n == 0 {
			return t[:i]
		}
		n--
	}
	return t
}

func (s source) evidence(m []int) model.Evidence {
	if s.origin != nil {
		return *s.origin
	}
	t := s.text
	pos := m[0]
	start := strings.LastIndexByte(t[:pos], '\n') + 1
	line := strings.Count(t[:pos], "\n") + 1
	ev := model.Evidence{File: s.name, Match: clip(t[pos:m[1]], 240), Line: line, Col: 1 + utf8.RuneCountInString(t[start:pos]), ContextStart: line}
	for i := 0; i < 3 && start > 0; i++ {
		start = strings.LastIndexByte(t[:start-1], '\n') + 1
		ev.ContextStart--
	}
	for i := ev.ContextStart; i <= line+3 && start < len(t); i++ {
		row, _, more := strings.Cut(t[start:], "\n")
		next := start + len(row) + 1
		if len(row) > 400 && i == line {
			left := pos - start
			for k := 0; k < 100 && left > 0; k++ {
				_, w := utf8.DecodeLastRuneInString(row[:left])
				left -= w
			}
			row = clip(row[left:], 200)
		} else {
			row = clip(row, 240)
		}
		ev.ContextLines = append(ev.ContextLines, strings.TrimSuffix(row, "\r"))
		start = next
		if !more {
			break
		}
	}
	return ev
}
