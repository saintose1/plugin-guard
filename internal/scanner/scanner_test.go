package scanner

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/saintose1/plugin-guard/internal/config"
	"github.com/saintose1/plugin-guard/internal/discover"
	"github.com/saintose1/plugin-guard/internal/model"
	"github.com/saintose1/plugin-guard/internal/pinning"
)

func TestOrderAndTOFU(t *testing.T) {
	s, err := pinning.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	var items []model.Artifact
	for _, name := range []string{"z", "a", "b"} {
		path := filepath.Join(t.TempDir(), name)
		if err = os.WriteFile(path, []byte("hello"), 0600); err != nil {
			t.Fatal(err)
		}
		a, err := discover.Path(path, "workspace", "agent_rule")
		if err != nil {
			t.Fatal(err)
		}
		items = append(items, a)
	}
	p := config.Policy{TOFU: true, SnapshotMB: 1}
	if err = Run(items, s, p, true); err != nil {
		t.Fatal(err)
	}
	if items[0].Name != "a" || items[1].Name != "b" || items[2].Name != "z" || len(s.Pins) != 3 {
		t.Fatal(items)
	}
	if err = Run(items, s, p, false); err != nil {
		t.Fatal(err)
	}
	for _, a := range items {
		if a.PinState != "verified" {
			t.Fatal(a)
		}
	}
}
