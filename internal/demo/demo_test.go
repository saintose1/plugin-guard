package demo

import (
	"errors"
	"os"
	"testing"
)

func TestDemo(t *testing.T) {
	d, err := Run()
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if len(d.Items) != 5 || d.Items[1].PinState != "drifted" || d.Items[4].Grade != "A" {
		t.Fatal(d.Items)
	}
	if err = d.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err = os.Stat(d.Dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
}
