package sysbackup

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/fromix-de/libgate/gatectl"
)

// SavePrevious records the current state of every object a restore will
// replace, so the restore can be undone. The file is plain and must lie
// in a root-only directory.
func SavePrevious(file, root string, changes []Change, owner Owner) error {
	f, err := os.OpenFile(file, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	m := &Manifest{Format: FormatVersion, Created: time.Now().UTC()}
	w := NewWriter(f, m, owner)
	w.Root = root
	for _, c := range changes {
		_, err = os.Lstat(w.fsPath(c.Path))
		switch {
		case errors.Is(err, fs.ErrNotExist):
			m.Absent = append(m.Absent, c.Path)
			err = nil
		case err != nil:
		default:
			err = w.AddPath(c.Path)
		}
		if err != nil {
			return errors.Join(err, f.Close())
		}
	}
	err = w.Close()
	return errors.Join(err, f.Sync(), f.Close())
}

// Rollback restores the state recorded by SavePrevious. dir must be a new
// private directory. Objects that did not exist before are removed; a
// directory only if it is empty. It returns the paths that existed.
func Rollback(file, dir, root string, chown Chown) (restored []string, err error) {
	f, err := os.Open(file)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	m, err := Extract(f, dir)
	if err != nil {
		return nil, gatectl.Errorf("the saved previous state is damaged: %w", err)
	}
	changes, err := Plan(dir, Paths(m), m)
	if err != nil {
		return nil, err
	}
	if err = Install(root, changes, chown); err != nil {
		return nil, err
	}
	absent := append([]string(nil), m.Absent...)
	sort.Sort(sort.Reverse(sort.StringSlice(absent)))
	var errs []error
	for _, p := range absent {
		target := filepath.Join(root, filepath.FromSlash(p))
		info, e := os.Lstat(target)
		if errors.Is(e, fs.ErrNotExist) {
			continue
		}
		if e == nil && info.IsDir() {
			if entries, _ := os.ReadDir(target); len(entries) > 0 {
				errs = append(errs, gatectl.Errorf("%s is not empty, check it manually", p))
				continue
			}
		}
		if e == nil {
			e = os.Remove(target)
		}
		errs = append(errs, e)
	}
	return Paths(m), errors.Join(errs...)
}
