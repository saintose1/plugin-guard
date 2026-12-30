package analyzer

import (
	"errors"
	"io"

	"github.com/saintose1/plugin-guard/internal/zipguard"
)

const maxArchive = zipguard.MaxExpanded

func inspectZip(r io.ReaderAt, size int64, visit func(string, io.Reader, int64) error) error {
	z, err := zipguard.Read(r, size)
	if err != nil {
		return err
	}
	for _, f := range z.File {
		if f.Mode().IsDir() {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		n := int64(f.UncompressedSize64)
		err = visit(f.Name, io.LimitReader(rc, n+1), n)
		if err = errors.Join(err, rc.Close()); err != nil {
			return err
		}
	}
	return nil
}
