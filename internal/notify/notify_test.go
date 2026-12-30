package notify

import (
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/saintose1/plugin-guard/internal/model"
)

func TestPolicy(t *testing.T) {
	for _, c := range []struct {
		e    model.Event
		want int
	}{
		{model.Event{Type: "scan_completed", Grade: "F"}, 0},
		{model.Event{Type: "artifact_flagged", Grade: "F", Severity: "medium"}, 0},
		{model.Event{Type: "artifact_flagged", Severity: "high"}, 1},
		{model.Event{Type: "drift_detected", State: "drifted"}, 2},
		{model.Event{Type: "artifact_flagged", Severity: "critical"}, 3},
		{model.Event{Type: "drift_detected", State: "tampered"}, 4},
	} {
		if priority(c.e) != c.want {
			t.Fatal(c)
		}
	}
}

func TestDebounceAndMute(t *testing.T) {
	ch := make(chan Message, 5)
	d := New(false, func(m Message) { ch <- m })
	defer d.Close()
	d.delay = 80 * time.Millisecond
	e := model.Event{Type: "artifact_flagged", ArtifactID: "one", Severity: "high"}
	var wg sync.WaitGroup
	for range 20 {
		wg.Add(1)
		go func() { defer wg.Done(); d.Handle(e) }()
	}
	wg.Wait()
	e.ArtifactID = "two\r\n\u202e"
	e.Severity = "critical"
	d.Handle(e)
	select {
	case m := <-ch:
		if !m.Critical || m.Body != "two (+1 more)" {
			t.Fatal(m)
		}
	case <-time.After(time.Second):
		t.Fatal("no alert")
	}
	d.Handle(e)
	select {
	case <-ch:
		t.Fatal("duplicate")
	case <-time.After(150 * time.Millisecond):
	}
	e.ArtifactID = "last"
	d.Handle(e)
	d.SetMuted(true)
	d.Handle(e)
	select {
	case <-ch:
		t.Fatal("muted")
	case <-time.After(150 * time.Millisecond):
	}
	d.SetMuted(false)
	d.Handle(e)
	select {
	case m := <-ch:
		if !strings.Contains(m.Body, "last") {
			t.Fatal(m)
		}
	case <-time.After(time.Second):
		t.Fatal("no unmuted alert")
	}
}
