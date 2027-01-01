//go:build openbsd

package backup

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/fromix-de/gateos/internal/change"
	"github.com/fromix-de/gateos/internal/command"
	"github.com/fromix-de/gateos/internal/ctl/maintenance"
	"github.com/fromix-de/gateos/internal/ctl/offsite"
	"github.com/fromix-de/gateos/internal/ctl/syslog"
	"github.com/fromix-de/gateos/internal/ctl/webdir"
	"github.com/fromix-de/gateos/internal/sysbackup"
	"github.com/fromix-de/libgate/gatectl"
)

// The web interface creates the backup through a detached worker: the
// worker stops the product service while its data is read, which ends the
// request of the web interface. The file is written to gatectl.ExportDir,
// readable by the group of the product service, which serves the download.
// It holds one file; a new backup replaces it.

const (
	webStatus  = change.Dir + "/backup-web.json"
	webLog     = change.Dir + "/backup-web.log"
	gatectlBin = "/usr/local/sbin/gatectl"
	startTime  = time.Minute // until the worker holds the lock
)

// WebState reads the state of the backup for download.
func WebState() gatectl.Backup {
	var b gatectl.Backup
	if err := change.ReadJSON(webStatus, &b); err != nil {
		syslog.Logf("%v", err)
		return gatectl.Backup{}
	}
	if b.State == "running" && time.Since(b.Started) > startTime {
		// The worker holds the lock until its end, however it ends.
		if l, err := lock(); err == nil {
			l.Close()
			return gatectl.Backup{State: "failed", Error: gatectl.Textf("ended unexpectedly, check the log"), Started: b.Started, Finished: time.Now()}
		}
	}
	if b.State == "done" {
		info, err := os.Stat(filepath.Join(gatectl.ExportDir, b.File))
		if err != nil {
			return gatectl.Backup{}
		}
		b.Size = info.Size()
	}
	return b
}

func writeState(b gatectl.Backup) error { return change.WriteJSON(webStatus, b) }

// StartWeb starts the worker; the passphrase reaches it through a pipe.
func StartWeb(pass []byte) error {
	if os.Geteuid() != 0 {
		return gatectl.Errorf("only root may do this")
	}
	if err := sysbackup.CheckPassphrase(pass); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(webStatus), 0700); err != nil {
		return err
	}
	if s := WebState(); s.State == "running" {
		return gatectl.Errorf("a backup is already running")
	}
	if err := maintenance.Check(); err != nil {
		return err
	}
	gid, err := webdir.ServiceGroup()
	if err != nil {
		return err
	}
	if err = webdir.Ensure(gatectl.ExportDir, gid, 0750); err != nil {
		return err
	}
	logFile, err := os.OpenFile(webLog, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer logFile.Close()
	cmd := command.Detached(gatectlBin, "_backup", strconv.Itoa(gid))
	cmd.Stdout, cmd.Stderr = logFile, logFile
	in, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	if err = writeState(gatectl.Backup{State: "running", Started: time.Now()}); err != nil {
		return err
	}
	if err = cmd.Start(); err != nil {
		_ = writeState(gatectl.Backup{State: "failed", Error: gatectl.TextOf(err), Finished: time.Now()})
		return err
	}
	_, err = in.Write(pass)
	err = errors.Join(err, in.Close())
	_ = cmd.Process.Release()
	return err
}

// Worker creates the backup into the export directory.
func Worker(gidText string) (err error) {
	started := time.Now()
	l, err := lock()
	if err != nil {
		_ = writeState(gatectl.Backup{State: "failed", Error: gatectl.TextOf(err), Started: started, Finished: started})
		return err
	}
	defer l.Close()
	defer func() {
		if err != nil {
			syslog.Logf("backup for download failed: %v", err)
			_ = writeState(gatectl.Backup{State: "failed", Error: gatectl.TextOf(err), Started: started, Finished: time.Now()})
		}
	}()
	gid, err := strconv.Atoi(gidText)
	if err != nil {
		return err
	}
	pass, err := io.ReadAll(io.LimitReader(os.Stdin, 4096))
	if err != nil {
		return err
	}
	host, _ := os.Hostname()
	name, err := offsite.FileName(host, started)
	if err != nil {
		return err
	}
	old, _ := filepath.Glob(filepath.Join(gatectl.ExportDir, "*"))
	for _, f := range old {
		_ = os.Remove(f)
	}
	tmp := filepath.Join(gatectl.ExportDir, ".partial-"+name)
	if err = create(tmp, withPassphrase(pass), os.Stdout); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	final := filepath.Join(gatectl.ExportDir, name)
	if err = errors.Join(os.Chown(tmp, 0, gid), os.Chmod(tmp, 0640), os.Rename(tmp, final)); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	syslog.Logf("backup for download created: %s", name)
	return writeState(gatectl.Backup{State: "done", File: name, Started: started, Finished: time.Now()})
}

// DeleteExport removes the backup file for download.
func DeleteExport(name string) error {
	if gatectl.BackupOf(name) == "" {
		return gatectl.Errorf("invalid file name")
	}
	if err := os.Remove(filepath.Join(gatectl.ExportDir, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	syslog.Logf("backup for download deleted: %s", name)
	return writeState(gatectl.Backup{})
}

// Offsite is the detached worker of the nightly backup. cron(8) calls it
// every hour with OffsiteCron. The result is kept, logged and an alarm, so
// cron has nothing to mail.
func Offsite(by string) error {
	if by == OffsiteCron {
		if due, err := offsite.Due(); err != nil || !due {
			return err
		}
	}
	l, err := lock()
	if err != nil {
		return quiet(by, err)
	}
	defer l.Close()
	if err = maintenance.Check(); err != nil {
		return quiet(by, err) // cron asks again in an hour
	}
	return quiet(by, offsite.Transfer(forServer))
}

// quiet drops what cron would mail: a busy system is no problem, and a
// failed transfer is logged and kept already.
func quiet(by string, err error) error {
	if by == OffsiteCron {
		return nil
	}
	return err
}

// StartOffsite starts the worker for the web interface.
func StartOffsite() error {
	if os.Geteuid() != 0 {
		return gatectl.Errorf("only root may do this")
	}
	l, err := lock()
	if err != nil {
		return err
	}
	l.Close()
	if err = maintenance.Check(); err != nil {
		return err
	}
	cmd := command.Detached(gatectlBin, "_offsite", "now")
	if err = cmd.Start(); err != nil {
		return err
	}
	return cmd.Process.Release()
}

// OffsiteState returns the settings of the nightly backup and its last run.
func OffsiteState() (*gatectl.Offsite, error) {
	s, err := offsite.State()
	if err != nil || s.Last.State != gatectl.RunRunning || time.Since(s.Last.Started) < startTime {
		return s, err
	}
	// The worker holds the lock until its end, however it ends.
	l, err := lock()
	if err != nil {
		return s, nil
	}
	defer l.Close()
	if err = offsite.Broken(); err != nil {
		return s, err
	}
	return offsite.State()
}
