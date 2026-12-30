// Package scanner runs analysis in parallel against a read-only pin baseline.
package scanner

import (
	"runtime"
	"slices"
	"strings"
	"sync"

	"github.com/saintose1/plugin-guard/internal/analyzer"
	"github.com/saintose1/plugin-guard/internal/config"
	"github.com/saintose1/plugin-guard/internal/model"
	"github.com/saintose1/plugin-guard/internal/pinning"
)

func Inspect(a *model.Artifact, s *pinning.Store, p config.Policy) error {
	if err := analyzer.Analyze(a, p); err != nil {
		return err
	}
	if err := s.Compare(a); err != nil {
		return err
	}
	analyzer.Score(a, p)
	return nil
}

func Sort(items []model.Artifact) {
	slices.SortFunc(items, func(a, b model.Artifact) int {
		if a.ID == b.ID {
			return strings.Compare(a.InstallPath, b.InstallPath)
		}
		return strings.Compare(a.ID, b.ID)
	})
}

func Run(items []model.Artifact, s *pinning.Store, p config.Policy, tofu bool) error {
	jobs := make(chan int)
	errs := make([]error, len(items))
	var wg sync.WaitGroup
	for range min(runtime.GOMAXPROCS(0), len(items)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				errs[i] = Inspect(&items[i], s, p)
			}
		}()
	}
	for i := range items {
		jobs <- i
	}
	close(jobs)
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	Sort(items)
	if tofu && p.TOFU {
		for i := range items {
			a := &items[i]
			if i > 0 && items[i-1].ID == a.ID || i+1 < len(items) && items[i+1].ID == a.ID {
				continue
			}
			if a.PinState == "unpinned" && a.Score == 0 && len(a.Findings) == 0 && a.FileCount > 0 {
				if err := s.Approve(*a, p.SnapshotMB<<20); err != nil {
					return err
				}
				if err := s.Compare(a); err != nil {
					return err
				}
			}
		}
	}
	return nil
}
