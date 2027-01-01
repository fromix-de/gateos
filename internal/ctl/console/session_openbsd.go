//go:build openbsd

package console

import (
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/fromix-de/libgate/gatectl"
)

// NewSession returns the remote address of this session, "" for the local
// console. It fails unless the session proves that the system can still be
// reached after a change that is active since the given time.
func NewSession(active time.Time) (string, error) {
	line, err := terminal()
	if err != nil {
		return "", err
	}
	utmp, err := os.ReadFile("/var/run/utmp")
	if err != nil {
		return "", err
	}
	return check(utmp, line, active)
}

// Local reports whether the command runs on the local console.
func Local() bool {
	line, err := terminal()
	return err == nil && local(line)
}

// terminal names the terminal of standard input.
func terminal() (string, error) {
	in, err := os.Stdin.Stat()
	if err != nil {
		return "", err
	}
	if in.Mode()&os.ModeCharDevice != 0 {
		device := in.Sys().(*syscall.Stat_t).Rdev
		paths, _ := filepath.Glob("/dev/tty*")
		for _, path := range append(paths, "/dev/console") {
			info, err := os.Lstat(path)
			if err == nil && info.Mode()&os.ModeCharDevice != 0 && path != "/dev/tty" && info.Sys().(*syscall.Stat_t).Rdev == device {
				return filepath.Base(path), nil
			}
		}
	}
	return "", gatectl.Errorf("confirm on a terminal")
}
