//go:build unix

package sysbackup

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// owners stands in for the ownership of files, which only root may change.
type owners map[string][2]int

func (o owners) of(info fs.FileInfo) (int, int) { return o[info.Name()][0], o[info.Name()][1] }
func (o owners) chown(p string, uid, gid int) error {
	o[filepath.Base(p)] = [2]int{uid, gid}
	return nil
}

func TestMovesFollowTheNames(t *testing.T) {
	root := t.TempDir()
	before := Accounts{Users: ParseIDs("root:*:0:0:::0:0::/bin/ksh\nadmin:*:1004:1004:::::\n_a:*:1001:1001:::::\n_b:*:1002:1002:::::\ngone:*:1003:1003:::::\n"),
		Groups: ParseIDs("wheel:*:0:root\nadmin:*:1004:\n_a:*:1001:\n_b:*:1002:\ngone:*:1003:\nbad line\n")}
	after := Accounts{Users: ParseIDs("root:*:0:0\nadmin:*:1001:1001\n_a:*:1002:1002\n_b:*:1004:1004\nnew:*:1050:1050\n"),
		Groups: ParseIDs("wheel:*:0:root\nadmin:*:1001:\n_a:*:1002:\n_b:*:1004:\nnew:*:1050:\n")}
	o := owners{"home": {1004, 1004}, "log": {1002, 0}, "of_a": {1001, 1001}, "orphan": {1050, 1050}, "other": {4711, 4711},
		"tool": {1003, 1003}, "system": {0, 0}, "saved": {1001, 1001}, "remote": {1004, 1004}}
	for name := range o {
		if name != "remote" {
			write(t, filepath.Join(root, name), name)
		}
	}
	write(t, filepath.Join(root, "remote", "file"), "x")
	if err := os.Chmod(filepath.Join(root, "tool"), 0755|fs.ModeSetuid); err != nil {
		t.Fatal(err)
	}
	enter := func(p string, _ fs.FileInfo) bool { return filepath.Base(p) != "remote" }
	start := owners{}
	for k, v := range o {
		start[k] = v
	}
	moves, err := Moves(root, before, after, map[string]bool{filepath.Join(root, "saved"): true}, enter, o.of)
	if err != nil {
		t.Fatal(err)
	}
	record := filepath.Join(t.TempDir(), "owners.json")
	if err = SaveMoves(record, moves); err != nil {
		t.Fatal(err)
	}
	synced := 0
	sync := func(string) error { synced++; return nil }
	for range 2 { // a repeated run must not move anything twice
		if err = ApplyMoves(moves, o.of, o.chown, sync); err != nil {
			t.Fatal(err)
		}
	}
	want := owners{"home": {1001, 1001}, "log": {1004, 0}, "of_a": {1002, 1002}, "orphan": {0, 0}, "other": {4711, 4711},
		"tool": {0, 0}, "system": {0, 0}, "saved": {1001, 1001}, "remote": {1004, 1004}}
	for name, w := range want {
		if o[name] != w {
			t.Errorf("%s: %v instead of %v", name, o[name], w)
		}
	}
	if synced != 5 {
		t.Error("written to the disk:", synced)
	}
	mode := func() fs.FileMode {
		info, err := os.Stat(filepath.Join(root, "tool"))
		if err != nil {
			t.Fatal(err)
		}
		return info.Mode()
	}
	if mode()&fs.ModeSetuid != 0 {
		t.Error("a program of a removed account runs as root")
	}
	if moves, err = LoadMoves(record); err != nil {
		t.Fatal(err)
	}
	if err = ApplyMoves(Reverse(moves), o.of, o.chown, sync); err != nil {
		t.Fatal(err)
	}
	for name, w := range start {
		if o[name] != w {
			t.Errorf("back, %s: %v instead of %v", name, o[name], w)
		}
	}
	if mode()&fs.ModeSetuid == 0 {
		t.Error("mode not given back")
	}
	if moves, err = Moves(root, after, after, nil, enter, o.of); err != nil || len(moves) != 0 {
		t.Error("equal accounts:", moves, err)
	}
	if moves, err = LoadMoves(record + "x"); !errors.Is(err, fs.ErrNotExist) {
		t.Error("missing record:", moves, err)
	}
	if lines := Renumbered(before, after); len(lines) != 8 || !slices.Contains(lines, "account admin: 1004 -> 1001") {
		t.Error(lines)
	}
}

func TestMissingHomes(t *testing.T) {
	root := t.TempDir()
	write(t, root+"/home/admin/x", "x")
	line := func(name, id, home, shell string) string {
		return name + ":*:" + id + ":" + id + "::0:0::" + home + ":" + shell + "\n"
	}
	passwd := line("admin", "1001", "/home/admin", "/bin/ksh") + line("eva", "1005", "/home/eva", "/bin/ksh") +
		line("_a", "1006", "/home/a", "/sbin/nologin") + line("odd", "1007", "/home/../etc", "/bin/ksh") + line("root", "0", "/root", "/bin/ksh")
	got := MissingHomes(root, passwd, []Change{{Entry: Entry{Path: "/etc/x", Type: TypeFile}}, {Entry: Entry{Path: "/home/eva/.ssh", Type: TypeDir}}})
	if len(got) != 3 || got[1].Path != "/home/eva" || got[1].UID != 1005 || got[1].GID != 1005 || got[1].Mode != 0755 || got[2].Path != "/home/eva/.ssh" {
		t.Fatalf("%+v", got)
	}
}
