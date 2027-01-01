package change

import (
	"errors"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/fromix-de/gateos/internal/command"
	"github.com/fromix-de/libgate/gatectl"
)

// Uninterrupted keeps the end of the session or Ctrl-C from stopping a
// change halfway, also when nobody reads its output any more. The returned function ends that. The programs run in
// sessions of their own, since the terminal signals its whole process group.
func Uninterrupted() func() {
	ignored := make(chan os.Signal, 1)
	signal.Notify(ignored, syscall.SIGHUP, syscall.SIGINT, syscall.SIGTERM, syscall.SIGPIPE)
	return func() { signal.Stop(ignored) }
}

// Lock takes the exclusive lock of an open file or directory, which lasts
// until all its copies are closed. After the time in wait it closes the file
// and returns busy.
func Lock(f *os.File, wait time.Duration, busy error) error {
	return lock(f, syscall.LOCK_EX, wait, busy)
}

func lock(f *os.File, kind int, wait time.Duration, busy error) error {
	for end := time.Now().Add(wait); ; time.Sleep(200 * time.Millisecond) {
		err := syscall.Flock(int(f.Fd()), kind|syscall.LOCK_NB)
		if err == nil {
			return nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EINTR) {
			return errors.Join(err, f.Close())
		}
		if time.Now().After(end) {
			f.Close()
			return busy
		}
	}
}

// LockFile takes the lock in a file of its own, which it creates; see Lock.
func LockFile(path string, wait time.Duration, busy error) (*os.File, error) {
	f, err := lockFile(path)
	if err != nil {
		return nil, err
	}
	return f, Lock(f, wait, busy)
}

// CheckLock returns busy while somebody holds the lock of LockFile. Checks do
// not get in the way of each other.
func CheckLock(path string, busy error) error {
	f, err := lockFile(path)
	if err != nil {
		return err
	}
	if err = lock(f, syscall.LOCK_SH, 0, busy); err != nil {
		return err
	}
	return f.Close()
}

func lockFile(path string) (*os.File, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, err
	}
	return os.OpenFile(path, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
}

const rulesFile = "/etc/pf.conf"

// LoadRules loads the packet filter rules. With an error the present ones
// stay active.
func LoadRules() error {
	_, err := command.Run(20*time.Second, "/sbin/pfctl", "-q", "-f", rulesFile)
	return err
}

// RulesWait is how long a short change of the packet filter files waits.
const RulesWait = 10 * time.Second

// LockRules takes the lock of the packet filter files. A change of the
// management access waiting for its confirmation holds it for minutes.
func LockRules(wait time.Duration) (*os.File, error) {
	f, err := os.Open("/etc/pf.d")
	if err != nil {
		return nil, err
	}
	return f, Lock(f, wait, gatectl.Errorf("another change of the packet filter rules is running or waiting for confirmation"))
}
