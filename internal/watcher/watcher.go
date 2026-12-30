package watcher

import (
	"context"
	"errors"
	"fmt"
	"log"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/saintose1/plugin-guard/internal/audit"
	"github.com/saintose1/plugin-guard/internal/config"
	"github.com/saintose1/plugin-guard/internal/demo"
	"github.com/saintose1/plugin-guard/internal/discover"
	"github.com/saintose1/plugin-guard/internal/model"
	"github.com/saintose1/plugin-guard/internal/notify"
	"github.com/saintose1/plugin-guard/internal/pinning"
	"github.com/saintose1/plugin-guard/internal/quarantine"
	"github.com/saintose1/plugin-guard/internal/scanner"
)

// op serializes disk mutations with scans. Readers only see complete, immutable results.
type Watcher struct {
	Home, Dir string
	Policy    config.Policy
	Vault     *quarantine.Vault
	Log       *audit.Log
	op        sync.Mutex
	mu        sync.RWMutex
	paused    bool
	alerts    *notify.Dispatcher
	cache     map[string]model.Artifact
	subs      map[chan model.Event]bool
	sandbox   *demo.Sandbox
	demoVault *quarantine.Vault
}

func New(home, dir string, p config.Policy) *Watcher {
	return &Watcher{Home: home, Dir: dir, Policy: p, Vault: &quarantine.Vault{Dir: dir}, Log: &audit.Log{Dir: dir}, cache: map[string]model.Artifact{}, subs: map[chan model.Event]bool{}}
}

func (w *Watcher) Items() []model.Artifact {
	w.mu.RLock()
	defer w.mu.RUnlock()
	out := make([]model.Artifact, 0, len(w.cache))
	for _, a := range w.cache {
		out = append(out, a)
	}
	scanner.Sort(out)
	return out
}

func (w *Watcher) Find(id string) (model.Artifact, error) {
	var found model.Artifact
	for _, a := range w.Items() {
		if a.ID == id {
			if found.ID != "" {
				return found, errors.New("ambiguous artifact ID")
			}
			found = a
		}
	}
	if found.ID == "" {
		return found, errors.New("unknown artifact")
	}
	return found, nil
}

func (w *Watcher) Subscribe() (<-chan model.Event, func()) {
	return w.subscribe(false)
}

func (w *Watcher) SubscribeTray() (<-chan model.Event, func()) { return w.subscribe(true) }

func (w *Watcher) subscribe(tray bool) (<-chan model.Event, func()) {
	ch := make(chan model.Event, 64)
	w.mu.Lock()
	w.subs[ch] = tray
	w.mu.Unlock()
	return ch, func() { w.mu.Lock(); delete(w.subs, ch); w.mu.Unlock() }
}

func (w *Watcher) Publish(e model.Event) error {
	e.Time = time.Now().UTC()
	if err := w.Log.Append(e); err != nil {
		return err
	}
	w.mu.RLock()
	defer w.mu.RUnlock()
	hasTray := false
	for ch, tray := range w.subs {
		hasTray = hasTray || tray
		select {
		case ch <- e:
		default:
		}
	}
	if !hasTray && w.alerts != nil {
		w.alerts.Handle(e)
	}
	return nil
}

func (w *Watcher) Watching() bool { w.mu.RLock(); defer w.mu.RUnlock(); return !w.paused }

func (w *Watcher) Toggle() (bool, error) {
	w.op.Lock()
	defer w.op.Unlock()
	w.mu.Lock()
	w.paused = !w.paused
	on := !w.paused
	w.mu.Unlock()
	action := "paused"
	if on {
		action = "watching"
	}
	return on, w.Publish(model.Event{Type: "watcher_state", Action: action})
}

func (w *Watcher) Run(ctx context.Context, interval time.Duration) {
	alerts := notify.New(w.Policy.Muted, nil)
	w.mu.Lock()
	w.alerts = alerts
	w.mu.Unlock()
	defer alerts.Close()
	if interval <= 0 {
		interval = 5 * time.Second
	}
	for ctx.Err() == nil {
		if _, err := w.Poll(); err != nil {
			log.Print("watch: ", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(interval):
		}
	}
}

func (w *Watcher) Poll() ([]model.Artifact, error) { return w.scan("all", "", false) }

func (w *Watcher) Scan(scope, target string) ([]model.Artifact, error) {
	if scope == "demo" {
		return w.Demo(false)
	}
	return w.scan(scope, target, true)
}

func (w *Watcher) scan(scope, target string, force bool) ([]model.Artifact, error) {
	w.op.Lock()
	defer w.op.Unlock()
	if !force && !w.Watching() {
		return nil, nil
	}
	if scope != "all" && scope != "path" && scope != "ecosystem" || scope == "path" && target == "" || scope == "ecosystem" && !slices.Contains(discover.Ecosystems, target) {
		return nil, errors.New("invalid scope or target")
	}
	store, err := pinning.Open(w.Dir)
	if err != nil {
		return nil, err
	}
	var items []model.Artifact
	if scope == "path" {
		// An API path is user input, not a policy expression. Never interpolate process secrets.
		if target == "~" || strings.HasPrefix(target, "~/") || strings.HasPrefix(target, "~\\") {
			target = filepath.Join(w.Home, target[1:])
		}
		path, err := filepath.Abs(target)
		if err != nil || strings.HasPrefix(filepath.VolumeName(path), "\\\\") {
			return nil, errors.New("expected a local scan target")
		}
		path, err = filepath.EvalSymlinks(path)
		if err != nil {
			return nil, err
		}
		if rel, e := filepath.Rel(w.Dir, path); e == nil && filepath.IsLocal(rel) {
			return nil, errors.New("cannot scan PluginGuard state")
		}
		if rel, e := filepath.Rel(path, w.Dir); e == nil && filepath.IsLocal(rel) {
			return nil, errors.New("scan target contains PluginGuard state")
		}
		a, err := discover.Path(path, "workspace", "")
		if err != nil {
			return nil, err
		}
		items = []model.Artifact{a}
	} else {
		items, err = discover.Scan(w.Home, w.Policy.Workspaces...)
		if err != nil {
			return nil, err
		}
		if scope == "ecosystem" {
			items = slices.DeleteFunc(items, func(a model.Artifact) bool { return a.Ecosystem != target })
		}
	}
	changes := []model.Artifact{}
	previous := map[string]model.Artifact{}
	for _, a := range w.Items() {
		previous[a.InstallPath] = a
	}
	present := map[string]bool{}
	for _, a := range items {
		present[a.InstallPath] = true
		old, ok := previous[a.InstallPath]
		if !force && ok && old.Fingerprint == a.Fingerprint && old.ID == a.ID && oldBaseline(old) == store.Pins[a.ID].RootHash {
			continue
		}
		changes = append(changes, a)
	}
	var gone []model.Artifact
	for _, old := range previous {
		if old.Ecosystem != "demo" && !present[old.InstallPath] && (scope == "all" || scope == "ecosystem" && old.Ecosystem == target) {
			gone = append(gone, old)
		}
	}
	if !force && len(changes) == 0 && len(gone) == 0 {
		return changes, nil
	}
	if err = w.Publish(model.Event{Type: "scan_started", Action: scope}); err != nil {
		return nil, err
	}
	if err = scanner.Run(changes, store, w.Policy, scope != "path"); err != nil {
		return nil, err
	}
	for i := range changes {
		a := &changes[i]
		old := previous[a.InstallPath]
		if old.RootHash == a.RootHash && old.PinState == a.PinState && oldBaseline(old) == oldBaseline(*a) {
			continue
		}
		alert := audit.Alert(*a)
		high, critical := false, false
		for _, f := range a.Findings {
			high = high || f.Severity.Rank() >= 4
			critical = critical || f.Severity == "critical"
		}
		if !high && a.Drift == nil && !(w.Policy.Preset == "paranoid" && a.PinState == "unpinned") {
			continue
		}
		if err = w.Publish(alert); err != nil {
			return nil, err
		}
		if !force && w.Watching() && w.Policy.Auto && (critical || w.Policy.Preset == "paranoid" && high) {
			m, err := w.Vault.Apply(*a, "automatic policy")
			if err != nil {
				log.Printf("quarantine %s: %v", a.ID, err)
				if err = w.Publish(model.Event{Type: "quarantine_failed", ArtifactID: a.ID}); err != nil {
					return nil, err
				}
				continue
			}
			a.PinState = "quarantined"
			if err = w.changed("apply", m.ID, a.ID); err != nil {
				return nil, err
			}
		}
	}
	scanner.Sort(gone)
	for _, a := range gone {
		if err = w.Publish(model.Event{Type: "artifact_removed", ArtifactID: a.ID}); err != nil {
			return nil, err
		}
	}
	w.mu.Lock()
	for _, a := range gone {
		delete(w.cache, a.InstallPath)
	}
	for _, a := range changes {
		w.cache[a.InstallPath] = a
	}
	w.mu.Unlock()
	return changes, w.Publish(model.Event{Type: "scan_completed", Action: scope})
}

func oldBaseline(a model.Artifact) string {
	if a.Drift != nil {
		return a.Drift.PinnedHash
	}
	if a.PinState == "verified" {
		return a.RootHash
	}
	return ""
}

func (w *Watcher) changed(action, id, artifact string) error {
	return w.Publish(model.Event{Type: "quarantine_changed", Action: action, QuarantineID: id, ArtifactID: artifact})
}

func (w *Watcher) Demo(clean bool) ([]model.Artifact, error) {
	w.op.Lock()
	defer w.op.Unlock()
	if clean && w.sandbox == nil {
		return []model.Artifact{}, nil
	}
	if w.sandbox != nil {
		if err := w.sandbox.Close(); err != nil {
			return nil, err
		}
		w.sandbox = nil
		w.demoVault = nil
		w.mu.Lock()
		for path, a := range w.cache {
			if a.Ecosystem == "demo" {
				delete(w.cache, path)
			}
		}
		w.mu.Unlock()
	}
	if clean {
		return []model.Artifact{}, w.Publish(model.Event{Type: "scan_completed", Action: "demo_clean"})
	}
	if err := w.Publish(model.Event{Type: "scan_started", Action: "demo"}); err != nil {
		return nil, err
	}
	d, err := demo.Run()
	if err != nil {
		return nil, err
	}
	w.sandbox = d
	w.demoVault = &quarantine.Vault{Dir: filepath.Join(d.Dir, "state")}
	w.mu.Lock()
	for _, a := range d.Items {
		w.cache[a.InstallPath] = a
	}
	w.mu.Unlock()
	for _, a := range d.Items {
		if len(a.Findings) > 0 {
			if err = w.Publish(audit.Alert(a)); err != nil {
				return nil, err
			}
		}
	}
	return d.Items, w.Publish(model.Event{Type: "scan_completed", Action: "demo"})
}

func (w *Watcher) Action(id, action string) (any, error) {
	w.op.Lock()
	defer w.op.Unlock()
	a, err := w.Find(id)
	if err != nil {
		return nil, err
	}
	v := w.Vault
	if a.Ecosystem == "demo" {
		v = w.demoVault
	}
	store, err := pinning.Open(v.Dir)
	if err != nil {
		return nil, err
	}
	fresh := func() (model.Artifact, error) {
		cur, err := discover.Path(a.InstallPath, a.Ecosystem, a.Kind)
		if err != nil {
			return cur, err
		}
		if cur.InstallPath != a.InstallPath {
			return cur, errors.New("target changed")
		}
		cur.ID = a.ID
		cur.RepoPath = a.RepoPath
		err = scanner.Inspect(&cur, store, w.Policy)
		return cur, err
	}
	cur, err := fresh()
	if err != nil {
		return nil, err
	}
	if cur.RootHash != a.RootHash {
		return nil, errors.New("artifact changed, rescan before proceeding")
	}
	var qid string
	switch action {
	case "approve":
		if err = store.Approve(cur, w.Policy.SnapshotMB<<20); err != nil {
			return nil, err
		}
		cur, err = fresh()
		if err != nil {
			return nil, err
		}
	case "quarantine", "rollback":
		var m quarantine.Meta
		if action == "quarantine" {
			m, err = v.Apply(cur, "manual")
		} else {
			m, err = v.RollbackAt(id, cur.InstallPath)
		}
		if err != nil {
			return nil, err
		}
		qid = m.ID
		if action == "rollback" {
			cur, err = fresh()
			if err != nil {
				return nil, err
			}
		} else {
			cur.PinState = "quarantined"
		}
	default:
		return nil, fmt.Errorf("unknown action %q", action)
	}
	w.mu.Lock()
	w.cache[cur.InstallPath] = cur
	w.mu.Unlock()
	if qid != "" {
		return map[string]any{"quarantine_id": qid, "artifact": cur}, w.changed(action, qid, id)
	}
	return cur, w.Publish(model.Event{Type: "pin_approved", ArtifactID: id, State: cur.PinState})
}

func (w *Watcher) List() ([]quarantine.Meta, error) {
	w.op.Lock()
	defer w.op.Unlock()
	items, err := w.Vault.List()
	if err != nil || w.demoVault == nil {
		return items, err
	}
	extra, err := w.demoVault.List()
	return append(items, extra...), err
}

func (w *Watcher) Quarantine(id string, restore bool) error {
	w.op.Lock()
	defer w.op.Unlock()
	for _, v := range []*quarantine.Vault{w.Vault, w.demoVault} {
		if v == nil {
			continue
		}
		items, err := v.List()
		if err != nil {
			return err
		}
		for _, m := range items {
			if m.ID == id {
				action := "delete"
				if restore {
					action = "restore"
					err = v.Restore(id)
				} else {
					err = v.Delete(id)
				}
				if err != nil {
					return err
				}
				w.mu.Lock()
				if w.cache[m.OriginalPath].PinState == "quarantined" || restore {
					delete(w.cache, m.OriginalPath)
				}
				w.mu.Unlock()
				if restore {
					a, err := discover.Path(m.OriginalPath, m.Ecosystem, m.Kind)
					if err != nil {
						return err
					}
					a.ID = m.ArtifactID
					s, err := pinning.Open(v.Dir)
					if err != nil {
						return err
					}
					if err = scanner.Inspect(&a, s, w.Policy); err != nil {
						return err
					}
					w.mu.Lock()
					w.cache[a.InstallPath] = a
					w.mu.Unlock()
				}
				return w.changed(action, id, m.ArtifactID)
			}
		}
	}
	return errors.New("unknown quarantine ID")
}
