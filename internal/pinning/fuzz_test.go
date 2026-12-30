package pinning

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func FuzzPinning(f *testing.F) {
	f.Add("line\n", "new\n")
	f.Add("", "")
	f.Add("one\ntwo", "one\nthree")
	f.Fuzz(func(t *testing.T, x, y string) {
		if len(x)+len(y) > 65536 {
			t.Skip()
		}
		a := Root(map[string]string{"a": x, "b": y, "c/d": "z"})
		if a != Root(map[string]string{"b": y, "c/d": "z", "a": x}) || len(a) != 64 {
			t.Fatal("unstable root")
		}
		if x != y && a == Root(map[string]string{"a": y, "b": x, "c/d": "z"}) {
			t.Fatal("hash not bound to path")
		}
		out, cut := unified("file", x, y, 128)
		if len(out) > 128 || utf8.ValidString(x) && utf8.ValidString(y) && !utf8.ValidString(out) || !cut && !strings.HasPrefix(out, "--- a/file\n") {
			t.Fatal("invalid diff")
		}
	})
}
