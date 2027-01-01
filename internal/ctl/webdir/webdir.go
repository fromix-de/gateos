//go:build openbsd

// Package webdir handles the directories gatectl shares with the product
// service that called gatectl web through doas(1): the export directory of
// the backup and the import directory of updates.
package webdir

import (
	"errors"
	"os"
	"os/user"
	"strconv"
	"syscall"

	"github.com/fromix-de/libgate/gatectl"
)

// ServiceGroup is the primary group of the user that called gatectl web
// through doas: the product service.
func ServiceGroup() (int, error) {
	name := os.Getenv("DOAS_USER")
	if name == "" || name == "root" {
		return 0, gatectl.Errorf("available through the web interface only")
	}
	u, err := user.Lookup(name)
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(u.Gid)
}

// Ensure creates or checks a directory owned by root and the group gid
// with the given mode. Another owner or a link is refused.
func Ensure(path string, gid int, mode os.FileMode) error {
	if err := os.Mkdir(path, mode); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Sys().(*syscall.Stat_t).Uid != 0 {
		return gatectl.Errorf("unsafe directory %s", path)
	}
	return errors.Join(os.Chown(path, 0, gid), os.Chmod(path, mode))
}
