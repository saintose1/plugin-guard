package audit

import (
	"bufio"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/saintose1/plugin-guard/internal/model"
)

type Log struct {
	Dir string
	mu  sync.Mutex
}

func (l *Log) path() string { return filepath.Join(l.Dir, "audit.jsonl") }
func (l *Log) Append(e model.Event) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if e.Time.IsZero() {
		e.Time = time.Now().UTC()
	}
	if err := os.MkdirAll(l.Dir, 0700); err != nil {
		return err
	}
	b, err := json.Marshal(e)
	if err != nil {
		return err
	}
	if len(b) > 1<<20 {
		return fmt.Errorf("event too large")
	}
	f, err := os.OpenFile(l.path(), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, err = f.Write(append(b, '\n'))
	return errors.Join(err, f.Close())
}

// Tail returns a chronological page, skipping offset events from the newest end.
func (l *Log) Tail(limit, offset int) ([]model.Event, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if limit < 1 || limit > 10000 || offset < 0 || offset > 1000000 {
		return nil, fmt.Errorf("invalid audit page")
	}
	out := []model.Event{}
	f, err := os.Open(l.path())
	if errors.Is(err, os.ErrNotExist) {
		return out, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	end, err := f.Seek(0, io.SeekEnd)
	if err != nil {
		return nil, err
	}
	start := end
	lines := 0
	buf := make([]byte, 32768)
	for start > 0 && lines <= limit+offset {
		n := min(start, int64(len(buf)))
		start -= n
		if _, err = f.ReadAt(buf[:n], start); err != nil {
			return nil, err
		}
		for i := n - 1; i >= 0; i-- {
			if buf[i] == '\n' {
				lines++
				if lines > limit+offset {
					start += i + 1
					break
				}
			}
		}
	}
	if _, err = f.Seek(start, io.SeekStart); err != nil {
		return nil, err
	}
	sc := bufio.NewScanner(io.LimitReader(f, end-start))
	sc.Buffer(nil, 2<<20)
	for sc.Scan() && len(out) < min(limit, lines-offset) {
		var e model.Event
		if err = json.Unmarshal(sc.Bytes(), &e); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, sc.Err()
}

func Export(w io.Writer, format string, events []model.Event) error {
	switch format {
	case "", "json":
		return json.NewEncoder(w).Encode(events)
	case "csv":
		c := csv.NewWriter(w)
		if err := c.Write([]string{"time", "type", "action", "artifact_id", "state", "grade", "quarantine_id", "rules"}); err != nil {
			return err
		}
		for _, e := range events {
			row := []string{e.Time.Format(time.RFC3339Nano), e.Type, e.Action, e.ArtifactID, string(e.State), string(e.Grade), e.QuarantineID, strings.Join(e.Rules, ",")}
			for i, v := range row {
				if v != "" && strings.ContainsRune("=+-@\t\r\n", rune(v[0])) {
					row[i] = "'" + v
				}
			}
			if err := c.Write(row); err != nil {
				return err
			}
		}
		c.Flush()
		return c.Error()
	default:
		return fmt.Errorf("invalid export format")
	}
}

func Alert(a model.Artifact) model.Event {
	e := model.Event{Type: "artifact_flagged", ArtifactID: a.ID, State: a.PinState, Grade: a.Grade}
	if a.Drift != nil {
		e.Type = "drift_detected"
	}
	for _, f := range a.Findings {
		if f.Severity.Rank() > e.Severity.Rank() {
			e.Severity = f.Severity
		}
		e.Rules = append(e.Rules, f.RuleID)
	}
	return e
}
