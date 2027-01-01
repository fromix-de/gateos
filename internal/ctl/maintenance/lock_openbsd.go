//go:build openbsd

// Package maintenance keeps work on the installed system apart: the
// installation of updates, a backup or restore and a reboot exclude each
// other, and all of them wait for the first-boot script, which installs the
// patches. Searching and downloading updates change nothing and need no lock.
package maintenance

import (
	"errors"
	"os"
	"os/exec"
	"time"

	"github.com/fromix-de/gateos/internal/change"
	"github.com/fromix-de/gateos/internal/command"
	"github.com/fromix-de/libgate/gatectl"
)

// firstBoot is the command line of the first-boot script started by rc.local.
const firstBoot = "/bin/ksh /usr/local/libexec/gateos/firstboot"

// startEnded refuses while the first-boot script runs. It looks for the
// process: a file would stay behind after a power failure.
func startEnded() error {
	err := command.Detached("/usr/bin/pgrep", "-q", "-x", "-f", firstBoot).Run()
	if err == nil {
		return gatectl.Errorf("the first start of the system still installs patches, try again when it has ended")
	}
	var status *exec.ExitError
	if errors.As(err, &status) && status.ExitCode() == 1 {
		return nil // no such process
	}
	return err
}

const lockFile = change.Dir + "/maintenance.lock"

var errBusy = gatectl.Errorf("an update, a backup, a restore or a restart of the system is running, try again when it has ended")

// Lock takes the lock. It is held until the file and all its copies in child
// processes are closed, so also not beyond a crash. It waits for a Check,
// which holds the lock for a moment.
func Lock() (*os.File, error) {
	if err := startEnded(); err != nil {
		return nil, err
	}
	return change.LockFile(lockFile, 5*time.Second, errBusy)
}

// Begin starts work that must not stop halfway: it takes the lock and keeps
// the end of the session from stopping the work. Call it after the last
// question, so that an open question blocks no other work. The returned
// function ends it.
func Begin() (func(), error) {
	l, err := Lock()
	if err != nil {
		return nil, err
	}
	interruptible := change.Uninterrupted()
	return func() {
		interruptible()
		l.Close()
	}, nil
}

// Check reports whether the lock is free, for an early refusal before a
// detached worker takes it.
func Check() error {
	return errors.Join(startEnded(), change.CheckLock(lockFile, errBusy))
}
