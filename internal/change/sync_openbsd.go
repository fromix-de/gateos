//go:build openbsd

package change

import (
	"errors"
	"io/fs"
	"path/filepath"
	"syscall"
	"time"

	"github.com/fromix-de/libgate/atomicfile"
)

// accountFiles are those that useradd(8), usermod(8), userdel(8) and
// pwd_mkdb(8) replace.
var accountFiles = []string{"/etc/master.passwd", "/etc/passwd", "/etc/pwd.db", "/etc/spwd.db", "/etc/group"}

// SyncAccounts writes the account files to the disk after one of these tools
// has run with the result err. The tools do not do this: a power failure in
// the next seconds could leave the system without any account.
func SyncAccounts(err error) error {
	for _, path := range accountFiles {
		err = errors.Join(err, atomicfile.SyncDir(path))
	}
	return errors.Join(err, atomicfile.SyncDir("/etc"))
}

// SyncChanged writes the files below roots that changed after since to the
// disk, with their directories. It ends work in which other programs wrote
// files too. The time of the last change counts, because restored files keep
// their old modification time.
func SyncChanged(since time.Time, roots ...string) error {
	var errs []error
	for _, root := range roots {
		errs = append(errs, filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err == nil && (d.IsDir() || d.Type().IsRegular()) {
				var info fs.FileInfo
				if info, err = d.Info(); err == nil && changedAt(info).After(since) {
					err = atomicfile.SyncDir(path)
				}
			}
			if errors.Is(err, fs.ErrNotExist) { // a temporary file
				return nil
			}
			return err
		}))
	}
	return errors.Join(errs...)
}

func changedAt(info fs.FileInfo) time.Time {
	return time.Unix(info.Sys().(*syscall.Stat_t).Ctim.Unix())
}
