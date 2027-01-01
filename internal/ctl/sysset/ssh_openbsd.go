package sysset

import (
	"errors"
	"os"
	"slices"
	"time"

	"github.com/fromix-de/gateos/internal/change"
	"github.com/fromix-de/gateos/internal/command"
	"github.com/fromix-de/gateos/internal/ctl/accounts"
	"github.com/fromix-de/gateos/internal/ctl/syslog"
	"github.com/fromix-de/libgate/gatectl"
)

const (
	sshdFile = "/etc/ssh/sshd_config"
	authLog  = "/var/log/authlog"
	maxLog   = 4 << 20
)

// effectiveKeyOnly asks sshd(8) what a configuration means; it refuses an
// invalid one.
func effectiveKeyOnly(path string) (bool, error) {
	out, err := command.Run(10*time.Second, "/usr/sbin/sshd", "-T", "-f", path)
	if err != nil {
		return false, gatectl.Errorf("sshd rejects the configuration: %s", out)
	}
	return keyOnly(out), nil
}

func sshState() (*gatectl.SSH, error) {
	only, err := effectiveKeyOnly(sshdFile)
	if err != nil {
		return nil, err
	}
	return &gatectl.SSH{KeyOnly: only}, nil
}

// SetKeyOnly switches the login with a password over SSH off or on. With
// proven an administrator must have signed in with a key before. The console
// and the web interface can always switch it on again.
func SetKeyOnly(on, proven, dry bool) (gatectl.Text, error) {
	if err := root(); err != nil {
		return gatectl.Text{}, err
	}
	if on {
		if err := keysReady(proven); err != nil {
			return gatectl.Text{}, err
		}
	}
	old, _, err := change.ReadText(sshdFile)
	if err != nil {
		return gatectl.Text{}, err
	}
	next := withKeyOnly(old, on)
	if err = checkSSH(next, on); err != nil || dry {
		return gatectl.Text{}, err
	}
	reload := func() error {
		_, err := command.Run(30*time.Second, "/usr/sbin/rcctl", "reload", "sshd")
		return err
	}
	if next != old {
		if err = change.WriteFile(sshdFile, []byte(next), 0644); err != nil {
			return gatectl.Text{}, err
		}
		if err = reload(); err != nil {
			back := errors.Join(change.WriteFile(sshdFile, []byte(old), 0644), reload())
			return gatectl.Text{}, errors.Join(gatectl.Errorf("setting of SSH taken back: %w", err), back)
		}
	}
	if on {
		syslog.Logf("SSH: login only with a key")
		return gatectl.Textf("SSH: login only with a key"), nil
	}
	syslog.Logf("SSH: login with a key or a password")
	return gatectl.Textf("SSH: login with a key or a password"), nil
}

// keysReady refuses a change that would leave no way in over SSH.
func keysReady(proven bool) error {
	admins, err := accounts.List(accounts.Admin)
	if err != nil {
		return err
	}
	if !slices.ContainsFunc(admins, func(a gatectl.Account) bool { return len(a.Keys) > 0 }) {
		return gatectl.Errorf("no administrator account has an SSH key")
	}
	if !proven {
		return nil
	}
	log, err := Tail(authLog, maxLog)
	if err != nil {
		return err
	}
	if !keyProven(log, admins) {
		return gatectl.Errorf("no administrator has signed in over SSH with a stored key yet; do that once first")
	}
	return nil
}

// checkSSH checks a new configuration before it is written.
func checkSSH(conf string, on bool) error {
	tmp, err := os.CreateTemp("/etc/ssh", ".sshd_config-")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.WriteString(conf)
	if err = errors.Join(err, tmp.Close()); err != nil {
		return err
	}
	only, err := effectiveKeyOnly(tmp.Name())
	if err == nil && only != on {
		err = gatectl.Errorf("%s sets the login with a password itself; change it there", sshdFile)
	}
	return err
}
