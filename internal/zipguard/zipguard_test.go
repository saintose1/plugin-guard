package zipguard

import (
	"archive/zip"
	"bytes"
	"fmt"
	"os"
	"strings"
	"testing"
)

func TestEntryLimits(t *testing.T) {
	for _, names := range [][]string{
		{"."}, {"A", "a/b"}, {"a/b", "a"}, {"a", "A"}, {"dir/", "dir/"}, {"../x"}, {"a/NUL.txt"}, {"x./y"}, {"dir /z"}, {"a:b"}, {"link/"}, {"link"}, {"pipe"}, {strings.Repeat("x", 256)}, {strings.Repeat("dir/", 300) + "a"}, {"big directory"}, {"many entries"},
	} {
		var buf bytes.Buffer
		z := zip.NewWriter(&buf)
		if names[0] == "many entries" {
			names = make([]string, 5001)
			for i := range names {
				names[i] = fmt.Sprint(i)
			}
		}
		for _, n := range names {
			header := zip.FileHeader{Name: n}
			switch n {
			case "link/", "link":
				header.SetMode(os.ModeSymlink | 0777)
			case "pipe":
				header.SetMode(os.ModeNamedPipe | 0600)
			case "big directory":
				for i := 0; i < 34; i++ {
					if _, err := z.CreateHeader(&zip.FileHeader{Name: fmt.Sprint(i), Comment: strings.Repeat("c", 64000)}); err != nil {
						t.Fatal(err)
					}
				}
			}
			if _, err := z.CreateHeader(&header); err != nil {
				t.Fatal(err)
			}
		}
		if err := z.Close(); err != nil {
			t.Fatal(err)
		}
		if _, err := Read(bytes.NewReader(buf.Bytes()), int64(buf.Len())); err == nil {
			t.Errorf("accepted %.80q", names[0])
		}
	}
}

func TestDirectoryAndFile(t *testing.T) {
	var buf bytes.Buffer
	z := zip.NewWriter(&buf)
	for _, n := range []string{"extension/", "extension/package.json"} {
		if _, err := z.Create(n); err != nil {
			t.Fatal(err)
		}
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(bytes.NewReader(buf.Bytes()), int64(buf.Len())); err != nil {
		t.Fatal(err)
	}
}
