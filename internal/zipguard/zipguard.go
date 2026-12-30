// Package zipguard applies the same limits to uploads, VSIX files and snapshots.
package zipguard

import (
	"archive/zip"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/saintose1/plugin-guard/internal/filetxn"
)

const MaxExpanded = 100 << 20

// Limit central directory reads before archive/zip allocates all entry metadata.
type bounded struct {
	io.ReaderAt
	left int
}

func (b *bounded) ReadAt(p []byte, off int64) (int, error) {
	if b.left >= 0 {
		if len(p) > b.left {
			return 0, errors.New("oversized zip directory")
		}
		b.left -= len(p)
	}
	return b.ReaderAt.ReadAt(p, off)
}

var reserved = regexp.MustCompile(`(?i)^(?:con|prn|aux|nul|conin\$|conout\$|(?:com|lpt)[1-9¹²³]) *(?:\.|$)`)

func SafeName(name string) bool {
	if len(name) > 1024 || name == "." || !fs.ValidPath(name) || !filepath.IsLocal(name) || strings.ContainsAny(name, "\\:<>\"|?*") || strings.Count(name, "/") > 64 {
		return false
	}
	for _, part := range strings.Split(name, "/") {
		if len(part) > 255 || strings.HasSuffix(part, ".") || strings.HasSuffix(part, " ") || reserved.MatchString(part) {
			return false
		}
		for _, c := range part {
			if c < 32 {
				return false
			}
		}
	}
	return true
}

func Read(r io.ReaderAt, size int64) (*zip.Reader, error) {
	if size < 0 || size > 128<<20 {
		return nil, errors.New("invalid archive size")
	}
	br := &bounded{r, 2 << 20}
	z, err := zip.NewReader(br, size)
	if err != nil {
		return nil, err
	}
	br.left = -1
	if len(z.File) > 5000 {
		return nil, errors.New("too many zip entries")
	}
	seen := map[string]bool{}
	dirs := map[string]bool{}
	left, packed := uint64(MaxExpanded), uint64(size)
	for _, f := range z.File {
		name := strings.TrimSuffix(f.Name, "/")
		isDir := f.Mode().IsDir()
		if !SafeName(name) || isDir != (name != f.Name) || f.Mode().Type()&^fs.ModeDir != 0 || isDir && f.UncompressedSize64 != 0 || f.Flags&1 != 0 {
			return nil, errors.New("unsafe zip entry")
		}
		key := strings.ToLower(name)
		if _, ok := seen[key]; ok || !isDir && dirs[key] {
			return nil, errors.New("conflicting zip paths")
		}
		for i, c := range key {
			if c == '/' {
				parent := key[:i]
				if dir, ok := seen[parent]; ok && !dir {
					return nil, errors.New("zip parent is a file")
				}
				dirs[parent] = true
			}
		}
		seen[key] = isDir
		if f.UncompressedSize64 > left || f.CompressedSize64 > packed {
			return nil, errors.New("zip size limit exceeded")
		}
		left -= f.UncompressedSize64
		packed -= f.CompressedSize64
	}
	return z, nil
}

func Open(path string) (*zip.Reader, *os.File, error) {
	st, err := os.Lstat(path)
	if err != nil {
		return nil, nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, nil, fs.ErrInvalid
	}
	f, err := filetxn.OpenRegular(path, st)
	if err != nil {
		return nil, nil, err
	}
	z, err := Read(f, st.Size())
	if err != nil {
		f.Close()
		return nil, nil, err
	}
	return z, f, nil
}
