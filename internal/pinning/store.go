package pinning

import (
	"archive/zip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/saintose1/plugin-guard/internal/filetxn"
	"github.com/saintose1/plugin-guard/internal/model"
	"github.com/saintose1/plugin-guard/internal/zipguard"
)

type Store struct {
	mu   sync.RWMutex
	Dir  string
	Pins map[string]model.PinRecord
}

func Open(dir string) (*Store, error) {
	s := &Store{Dir: dir, Pins: map[string]model.PinRecord{}}
	b, err := os.ReadFile(s.path())
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	if err = json.Unmarshal(b, &s.Pins); err != nil {
		return nil, err
	}
	if s.Pins == nil {
		return nil, fmt.Errorf("empty pin database")
	}
	for id, p := range s.Pins {
		if p.SnapshotPath != "" && filepath.Dir(p.SnapshotPath) != filepath.Join(dir, "snapshots") {
			return nil, errors.New("invalid snapshot location")
		}
		if id != p.ID || Root(p.FileHashes) != p.RootHash {
			return nil, fmt.Errorf("invalid pin for %s", id)
		}
	}
	return s, nil
}

func (s *Store) path() string { return filepath.Join(s.Dir, "pins.json") }
func (s *Store) save(pins map[string]model.PinRecord) error {
	err := filetxn.Write(s.path(), func(w io.Writer) error { enc := json.NewEncoder(w); enc.SetIndent("", "  "); return enc.Encode(pins) })
	if err == nil {
		s.mu.Lock()
		s.Pins = pins
		s.mu.Unlock()
	}
	return err
}

func (s *Store) Reset() error {
	unlock, err := filetxn.Lock(s.Dir)
	if err != nil {
		return err
	}
	defer unlock()
	current, err := Open(s.Dir)
	if err != nil {
		return err
	}
	if len(current.Pins) > 0 {
		if _, err := filetxn.Backup(s.path()); err != nil {
			return err
		}
	}
	return s.save(map[string]model.PinRecord{})
}

var unsafeID = regexp.MustCompile(`[^a-zA-Z0-9._-]+`)

func (s *Store) Approve(a model.Artifact, limit int64) error {
	if a.ID == "" || a.RootHash != Root(a.FileHashes) || len(a.FileHashes) == 0 {
		return fmt.Errorf("incomplete scan")
	}
	unlock, err := filetxn.Lock(s.Dir)
	if err != nil {
		return err
	}
	defer unlock()
	current, err := Open(s.Dir)
	if err != nil {
		return err
	}
	s.mu.RLock()
	baseline := s.Pins[a.ID].RootHash
	s.mu.RUnlock()
	if current.Pins[a.ID].RootHash != baseline {
		return errors.New("pin changed, rescan before approving")
	}
	p := model.PinRecord{ID: a.ID, InstallPath: a.InstallPath, Version: a.Version, RootHash: a.RootHash, FileHashes: a.FileHashes, Capabilities: a.Capabilities, Domains: a.Capabilities.Domains, State: "verified", PinnedAt: time.Now().UTC()}
	for _, f := range a.Findings {
		if f.Category != "drift" {
			p.Findings = append(p.Findings, model.Finding{RuleID: f.RuleID})
		}
	}
	limit = min(limit, zipguard.MaxExpanded)
	if a.TotalBytes <= limit && limit > 0 && len(a.FileHashes) <= 5000 {
		if info, e := os.Lstat(filepath.Join(s.Dir, "snapshots")); e == nil && !info.IsDir() {
			return errors.New("unsafe snapshot directory")
		}
		name := unsafeID.ReplaceAllString(a.ID, "_")
		name = name[:min(128, len(name))] + "_" + a.RootHash[:8] + ".zip"
		p.SnapshotPath = filepath.Join(s.Dir, "snapshots", name)
		if err := filetxn.Write(p.SnapshotPath, func(w io.Writer) error { return snapshot(a, w, limit) }); err != nil {
			return err
		}
	}
	pins := current.Pins
	pins[p.ID] = p
	return s.save(pins)
}

type files struct {
	dir, one string
	archive  *os.File
	entries  map[string]*zip.File
}

func openFiles(a model.Artifact) (*files, error) {
	if a.Kind == "vsix" {
		return openArchive(a.InstallPath)
	}
	info, err := os.Stat(a.InstallPath)
	if err != nil {
		return nil, err
	}
	if info.IsDir() {
		return &files{dir: a.InstallPath}, nil
	}
	return &files{one: a.InstallPath}, nil
}

func openArchive(path string) (*files, error) {
	z, handle, err := zipguard.Open(path)
	if err != nil {
		return nil, err
	}
	f := &files{archive: handle, entries: map[string]*zip.File{}}
	for _, item := range z.File {
		f.entries[item.Name] = item
	}
	return f, nil
}

func (f *files) close() {
	if f.archive != nil {
		f.archive.Close()
	}
}

func (f *files) open(name string) (io.ReadCloser, error) {
	if !zipguard.SafeName(name) {
		return nil, fs.ErrInvalid
	}
	if f.archive != nil {
		item := f.entries[name]
		if item == nil {
			return nil, fs.ErrNotExist
		}
		return item.Open()
	}
	path := f.one
	if path == "" {
		path = filepath.Join(f.dir, filepath.FromSlash(name))
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fs.ErrInvalid
	}
	return filetxn.OpenRegular(path, info)
}

func keys(m map[string]string) []string {
	names := make([]string, 0, len(m))
	for k := range m {
		names = append(names, k)
	}
	sort.Strings(names)
	return names
}

func snapshot(a model.Artifact, w io.Writer, left int64) error {
	files, err := openFiles(a)
	if err != nil {
		return err
	}
	defer files.close()
	z := zip.NewWriter(w)
	for _, name := range keys(a.FileHashes) {
		if !Text(name) {
			continue
		}
		src, err := files.open(name)
		if err != nil {
			return err
		}
		header := &zip.FileHeader{Name: name, Method: zip.Deflate}
		if f, ok := src.(*os.File); ok {
			st, err := f.Stat()
			if err != nil {
				src.Close()
				return err
			}
			header.SetMode(st.Mode().Perm())
		}
		dst, err := z.CreateHeader(header)
		if err != nil {
			src.Close()
			return err
		}
		h := sha256.New()
		n, err := io.Copy(io.MultiWriter(dst, h), io.LimitReader(src, left+1))
		src.Close()
		if err != nil {
			return err
		}
		left -= n
		if left < 0 || hex.EncodeToString(h.Sum(nil)) != a.FileHashes[name] {
			return fmt.Errorf("file changed during approval: %s", name)
		}
	}
	return z.Close()
}

func (s *Store) Compare(a *model.Artifact) error {
	s.mu.RLock()
	p, ok := s.Pins[a.ID]
	s.mu.RUnlock()
	a.Drift = nil
	a.PinState = "unpinned"
	a.HasSnapshot = false
	a.Findings = slices.DeleteFunc(a.Findings, func(f model.Finding) bool { return f.Category == "drift" })
	if !ok {
		return nil
	}
	if p.SnapshotPath != "" {
		_, err := os.Stat(p.SnapshotPath)
		a.HasSnapshot = err == nil
	}
	if p.RootHash == a.RootHash {
		a.PinState = "verified"
		return nil
	}
	d := &model.DriftDiff{PinnedHash: p.RootHash, ObservedHash: a.RootHash, PinnedVersion: p.Version, ObservedVersion: a.Version, VersionChanged: p.Version != a.Version}
	a.Drift = d
	a.PinState = "drifted"
	flag := func(id, title string, sev model.Severity) {
		a.Findings = append(a.Findings, model.Finding{RuleID: id, Severity: sev, Confidence: "high", Title: title, Category: "drift", Description: title + " since approval", Remediation: "Review the changes against the approved snapshot.", Evidence: model.Evidence{File: ".", Line: 1, Col: 1, Match: a.RootHash, ContextStart: 1}})
	}
	if !d.VersionChanged {
		a.PinState = "tampered"
		flag("DRIFT_TAMPERED_IN_PLACE", "Content changed without a version change", "critical")
	}
	old := p.Capabilities.Flags()
	escalated := false
	for k, v := range a.Capabilities.Flags() {
		if v && !old[k] {
			d.AddedCaps = append(d.AddedCaps, k)
			if k == "shell_exec" || k == "fs_read_sensitive" || k == "dynamic_eval" {
				escalated = true
			}
		}
	}
	sort.Strings(d.AddedCaps)
	for _, host := range a.Capabilities.Domains {
		if !slices.Contains(p.Domains, host) {
			d.AddedDomains = append(d.AddedDomains, host)
			if net.ParseIP(host) != nil || risky.MatchString(host) {
				escalated = true
			}
		}
	}
	if escalated {
		flag("DRIFT_CAPABILITY_ESCALATION", "New sensitive permission or endpoint", "high")
	}
	for _, f := range a.Findings {
		if !slices.ContainsFunc(p.Findings, func(old model.Finding) bool { return f.RuleID == old.RuleID }) {
			d.NewFindings = append(d.NewFindings, f)
		}
	}
	for _, name := range keys(p.FileHashes) {
		if _, ok := a.FileHashes[name]; !ok {
			d.RemovedFiles = append(d.RemovedFiles, name)
		}
	}
	for _, name := range keys(a.FileHashes) {
		h, ok := p.FileHashes[name]
		if !ok {
			d.AddedFiles = append(d.AddedFiles, name)
		} else if h != a.FileHashes[name] {
			d.ModifiedFiles = append(d.ModifiedFiles, model.FileDiffEntry{Path: name, Truncated: true})
		}
	}
	if a.HasSnapshot && len(d.ModifiedFiles) > 0 {
		return diffs(a, p)
	}
	return nil
}

var risky = regexp.MustCompile(`(^|\.)(discord(app)?\.com|api\.telegram\.org|webhook\.site|pipedream\.net|oastify\.com|ngrok-free\.app)$`)
