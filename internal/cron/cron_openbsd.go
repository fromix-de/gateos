// Package cron keeps lines in the crontab of root.
package cron

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"

	"github.com/fromix-de/gateos/internal/change"
	"github.com/fromix-de/gateos/internal/command"
	"github.com/fromix-de/libgate/atomicfile"
)

// Set adds a line to the crontab of root, or removes it.
func Set(line string, present bool) error {
	var problem bytes.Buffer
	run := func(input string, args ...string) (string, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		problem.Reset()
		c := command.New(ctx, "/usr/bin/crontab", append([]string{"-u", "root"}, args...)...)
		c.Stdin, c.Stderr = strings.NewReader(input), &problem
		out, err := c.Output()
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			err = fmt.Errorf("crontab: %w %.200q", err, strings.TrimSpace(problem.String()))
		}
		return string(out), err
	}
	text, err := run("", "-l")
	if err != nil && !strings.Contains(problem.String(), "no crontab") {
		return err
	}
	next := change.WithLine(text, line, present)
	if next == text {
		return nil
	}
	if _, err = run(next, "-"); err != nil {
		return err
	}
	return atomicfile.SyncDir("/var/cron/tabs/root")
}
