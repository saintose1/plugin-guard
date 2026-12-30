package pinning

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"

	"github.com/saintose1/plugin-guard/internal/model"
)

func diffs(a *model.Artifact, p model.PinRecord) error {
	old, err := openArchive(p.SnapshotPath)
	if err != nil {
		return err
	}
	defer old.close()
	cur, err := openFiles(*a)
	if err != nil {
		return err
	}
	defer cur.close()
	budget := 256 << 10
	for i := range a.Drift.ModifiedFiles {
		f := &a.Drift.ModifiedFiles[i]
		if budget <= 0 || i >= 64 {
			break
		}
		if !Text(f.Path) {
			continue
		}
		x, ok := readText(old, f.Path, p.FileHashes[f.Path])
		if !ok {
			continue
		}
		y, ok := readText(cur, f.Path, a.FileHashes[f.Path])
		if !ok {
			continue
		}
		f.UnifiedDiff, f.Truncated = unified(f.Path, x, y, min(budget, 32<<10))
		budget -= len(f.UnifiedDiff)
	}
	return nil
}

func readText(f *files, name, hash string) (string, bool) {
	r, err := f.open(name)
	if err != nil {
		return "", false
	}
	defer r.Close()
	b, err := io.ReadAll(io.LimitReader(r, (4<<20)+1))
	if err != nil || len(b) > 4<<20 || !utf8.Valid(b) || bytes.IndexByte(b, 0) >= 0 {
		return "", false
	}
	h := sha256.Sum256(b)
	return string(b), hex.EncodeToString(h[:]) == hash
}

func lines(s string) []string {
	if s == "" {
		return nil
	}
	v := strings.SplitAfter(s, "\n")
	if v[len(v)-1] == "" {
		v = v[:len(v)-1]
	}
	return v
}

// Trim the common edges and use LCS for the remaining hunk. Large hunks
// become a replacement to bound both time and auxiliary memory.
func unified(name, x, y string, limit int) (string, bool) {
	if strings.Count(x, "\n")+strings.Count(y, "\n") > 200000 {
		return "", true
	}
	a, b := lines(x), lines(y)
	start := 0
	for len(a) > 0 && len(b) > 0 && a[0] == b[0] {
		a = a[1:]
		b = b[1:]
		start++
	}
	for len(a) > 0 && len(b) > 0 && a[len(a)-1] == b[len(b)-1] {
		a = a[:len(a)-1]
		b = b[:len(b)-1]
	}
	pos := func(n int) int {
		if n == 0 {
			return start
		}
		return start + 1
	}
	var out strings.Builder
	fmt.Fprintf(&out, "--- a/%s\n+++ b/%s\n@@ -%d,%d +%d,%d @@\n", name, name, pos(len(a)), len(a), pos(len(b)), len(b))
	w := len(b) + 1
	var lcs []int
	if len(a)+1 <= 1000000/w {
		lcs = make([]int, (len(a)+1)*w)
		for i := len(a) - 1; i >= 0; i-- {
			for j := len(b) - 1; j >= 0; j-- {
				k := i*w + j
				if a[i] == b[j] {
					lcs[k] = 1 + lcs[k+w+1]
				} else {
					lcs[k] = max(lcs[k+w], lcs[k+1])
				}
			}
		}
	}
	for i, j := 0, 0; i < len(a) || j < len(b); {
		k := i*w + j
		var line string
		switch {
		case i < len(a) && j < len(b) && a[i] == b[j]:
			line = " " + a[i]
			i++
			j++
		case i < len(a) && (j == len(b) || lcs == nil || lcs[k+w] >= lcs[k+1]):
			line = "-" + a[i]
			i++
		default:
			line = "+" + b[j]
			j++
		}
		out.WriteString(line)
		if !strings.HasSuffix(line, "\n") {
			out.WriteString("\n\\ No newline at end of file\n")
		}
		if out.Len() > limit {
			break
		}
	}
	result := out.String()
	if len(result) <= limit {
		return result, false
	}
	for limit > 0 && !utf8.RuneStart(result[limit]) {
		limit--
	}
	return result[:limit], true
}
