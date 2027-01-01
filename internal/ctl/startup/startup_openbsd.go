//go:build openbsd

package startup

import (
	"errors"
	"os"

	"github.com/fromix-de/gateos/internal/change"
	"github.com/fromix-de/gateos/internal/cron"
	"github.com/fromix-de/gateos/internal/ctl/offsite"
)

const (
	rcLocal   = "/etc/rc.local"
	watchLine = "*\t*\t*\t*\t*\t-ns " + gatectlBin + " _watch"
	// At a random minute: the nodes of a pair do not stop their product at
	// the same time. Most of the times nothing is due.
	offsiteLine = "~\t*\t*\t*\t*\t-ns " + gatectlBin + " _offsite cron"
)

// Install brings /etc/rc.local and the crontab of root in line with this
// version of gatectl.
func Install() error { return errors.Join(installBoot(), Watch()) }

// Watch lets cron(8) run the watch of the system and the nightly backup and
// creates the key of the backup. The start of the system
// does it again, in case a restored crontab has no such line.
func Watch() error {
	return errors.Join(cron.Set(watchLine, true), cron.Set(offsiteLine, true), offsite.EnsureKey())
}

func installBoot() error {
	text, _, err := change.ReadText(rcLocal)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if next := withBoot(text); next != text {
		return change.WriteFile(rcLocal, []byte(next), 0644)
	}
	return nil
}
