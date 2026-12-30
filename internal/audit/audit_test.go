package audit

import (
	"bytes"
	"sync"
	"testing"

	"github.com/saintose1/plugin-guard/internal/model"
)

func TestTail(t *testing.T) {
	log := Log{Dir: t.TempDir()}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := log.Append(model.Event{Type: "test"}); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if err := log.Append(model.Event{Type: "last"}); err != nil {
		t.Fatal(err)
	}
	page, err := log.Tail(3, 1)
	if err != nil || len(page) != 3 || page[2].Type == "last" {
		t.Fatal(page, err)
	}
	all, err := log.Tail(100, 0)
	if err != nil || len(all) != 9 || all[8].Type != "last" {
		t.Fatal(all, err)
	}
	var b bytes.Buffer
	if err := Export(&b, "csv", all); err != nil || bytes.Count(b.Bytes(), []byte("\n")) != 10 {
		t.Fatal(err, b.String())
	}
}
