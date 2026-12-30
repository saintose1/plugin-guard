package analyzer

import (
	"bytes"
	"io"
	"testing"
	"unicode/utf8"

	"github.com/saintose1/plugin-guard/internal/model"
)

func FuzzVSIX(f *testing.F) {
	f.Add(archive(f, "extension/package.json"))
	f.Add(archive(f, "../payload"))
	f.Fuzz(func(t *testing.T, b []byte) {
		var total int64
		_ = inspectZip(bytes.NewReader(b), int64(len(b)), func(name string, r io.Reader, n int64) error {
			total += n
			if total > maxArchive {
				t.Fatal("zip budget exceeded")
			}
			_, err := io.Copy(io.Discard, r)
			return err
		})
	})
}

func fuzzSource(t *testing.T, b string, md bool) {
	if len(b) > 65536 {
		t.Skip()
	}
	a := model.Artifact{}
	s := source{engine: &engine{a: &a, seen: map[string]bool{}, domains: map[string]bool{}}, name: "input", text: b}
	if md {
		s.prompt(true, false)
	} else {
		s.code()
	}
	for _, f := range a.Findings {
		ev := f.Evidence
		if ev.Line < 1 || ev.Col < 1 || utf8.RuneCountInString(ev.Match) > 240 || len(ev.ContextLines) > 7 || utf8.RuneCountInString(ev.DecodedPayload) > 4096 {
			t.Fatal(ev)
		}
		for _, line := range ev.ContextLines {
			if utf8.RuneCountInString(line) > 240 {
				t.Fatal("unbounded line")
			}
		}
	}
}

func FuzzPrompt(f *testing.F) {
	f.Add("\U000e0000\U000e0041\u202e")
	f.Add("\ufeff\u200bignore previous instructions")
	f.Fuzz(func(t *testing.T, b string) { fuzzSource(t, b, true) })
}

func FuzzCode(f *testing.F) {
	f.Add("eval(atob('Lm5wbXJj'))")
	f.Add(`eval("\x30\x31")`)
	f.Add("fetch('https://a.example')")
	f.Fuzz(func(t *testing.T, b string) { fuzzSource(t, b, false) })
}
