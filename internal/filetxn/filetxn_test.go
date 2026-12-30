package filetxn

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func TestFailure(t *testing.T) {
	p := filepath.Join(t.TempDir(), "pins.json")
	if err := os.WriteFile(p, []byte("original"), 0600); err != nil {
		t.Fatal(err)
	}
	fail := errors.New("write failed")
	err := Write(p, func(w io.Writer) error { _, _ = io.WriteString(w, "partial"); return fail })
	b, e := os.ReadFile(p)
	if err != fail || e != nil || string(b) != "original" {
		t.Fatal(err, e, string(b))
	}
}

func TestRedirectedParent(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "nested")
	if err := os.Mkdir(src, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "file"), []byte("ok"), 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "redirect")
	if err := os.Symlink(src, link); err != nil {
		t.Skip(err)
	}
	if CheckCanonical(filepath.Join(link, "file")) == nil {
		t.Fatal("redirected parent accepted")
	}
}
