//go:build !windows

package tray

import (
	"context"

	"github.com/saintose1/plugin-guard/internal/config"
)

func platformRun(ctx context.Context, home string, p config.Policy, show bool) error {
	c, err := connect(ctx, home, p)
	if err != nil {
		return err
	}
	defer c.close()
	c.start(p.Muted, nil, nil)
	if show {
		if err = c.act(console); err != nil {
			return err
		}
	}
	<-c.ctx.Done()
	return nil
}
