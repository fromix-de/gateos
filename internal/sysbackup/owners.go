package sysbackup

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/fromix-de/libgate/gatectl"
)

// IDs are the numbers of accounts or groups by name.
type IDs map[string]int

// ParseIDs reads passwd(5), master.passwd(5) or group(5); all of them carry
// the number in the third field.
func ParseIDs(text string) IDs {
	ids := IDs{}
	for line := range strings.SplitSeq(text, "\n") {
		f := strings.Split(line, ":")
		if len(f) < 4 || f[0] == "" {
			continue
		}
		if id, err := strconv.Atoi(f[2]); err == nil && id >= 0 {
			ids[f[0]] = id
		}
	}
	return ids
}

// Accounts are the accounts and groups of a system.
type Accounts struct{ Users, Groups IDs }

// ids gives the number an object gets after the accounts have changed.
type ids func(id int) int

// translate follows the names from before to after. An object must never fall
// to an account that did not own it: without a successor it goes to root.
func translate(before, after IDs) ids {
	next, assigned := map[int]int{}, map[int]bool{}
	for _, name := range slices.Sorted(maps.Keys(before)) {
		id := before[name]
		to, ok := after[name]
		if _, seen := next[id]; !seen || ok && to == id {
			next[id] = to // 0 without a successor
		}
	}
	for _, id := range after {
		assigned[id] = true
	}
	return func(id int) int {
		if id == 0 {
			return 0
		}
		if to, ok := next[id]; ok {
			return to
		}
		if assigned[id] {
			return 0
		}
		return id
	}
}

// Renumbered lists the accounts and groups whose number changes.
func Renumbered(before, after Accounts) []string {
	var out []string
	add := func(kind string, before, after IDs) {
		for _, name := range slices.Sorted(maps.Keys(before)) {
			if to, ok := after[name]; !ok {
				out = append(out, fmt.Sprintf("%s %s is removed, its files go to root", kind, name))
			} else if to != before[name] {
				out = append(out, fmt.Sprintf("%s %s: %d -> %d", kind, name, before[name], to))
			}
		}
	}
	add("account", before.Users, after.Users)
	add("group", before.Groups, after.Groups)
	return out
}

// Move is the change of ownership of one object.
type Move struct {
	Path   string `json:"path"`
	UID    int    `json:"uid"`
	GID    int    `json:"gid"`
	NewUID int    `json:"new_uid"`
	NewGID int    `json:"new_gid"`
	Mode   uint32 `json:"mode"` // bits before the change
}

const setID = 06000

// strips reports whether the object goes to root for want of a successor. It
// must not run with the rights of root then.
func (m Move) strips() bool {
	return m.Mode&setID != 0 && (m.UID != 0 && m.NewUID == 0 || m.GID != 0 && m.NewGID == 0)
}

// Moves finds the objects below root whose owner has another number after the
// change from before to after. Paths in skip are left out, directories for
// which enter is false are not searched.
func Moves(root string, before, after Accounts, skip map[string]bool, enter func(string, fs.FileInfo) bool, owner Owner) ([]Move, error) {
	if maps.Equal(before.Users, after.Users) && maps.Equal(before.Groups, after.Groups) {
		return nil, nil
	}
	user, group := translate(before.Users, after.Users), translate(before.Groups, after.Groups)
	var moves []Move
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		var info fs.FileInfo
		if err == nil {
			info, err = d.Info()
		}
		if errors.Is(err, fs.ErrNotExist) {
			return nil // removed meanwhile
		}
		if err != nil {
			return err
		}
		if d.IsDir() && !enter(p, info) {
			return fs.SkipDir
		}
		uid, gid := owner(info)
		m := Move{Path: p, UID: uid, GID: gid, NewUID: user(uid), NewGID: group(gid), Mode: modeBits(info.Mode())}
		if !skip[p] && (m.NewUID != uid || m.NewGID != gid) {
			moves = append(moves, m)
		}
		return nil
	})
	return moves, err
}

// Reverse gives the moves that undo moves.
func Reverse(moves []Move) []Move {
	out := make([]Move, 0, len(moves))
	for _, m := range slices.Backward(moves) {
		m.UID, m.GID, m.NewUID, m.NewGID = m.NewUID, m.NewGID, m.UID, m.GID
		out = append(out, m)
	}
	return out
}

// ApplyMoves changes the ownership. An object that has another owner than
// expected is left alone, so a second name of the same file and a repeated
// run do no harm. Every change is written to the disk with sync.
func ApplyMoves(moves []Move, owner Owner, chown Chown, sync func(string) error) error {
	for _, m := range moves {
		info, err := os.Lstat(m.Path)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if uid, gid := owner(info); uid != m.UID || gid != m.GID {
			continue
		}
		plain := info.IsDir() || info.Mode().IsRegular()
		// Before the change of the owner, so it never runs as root.
		if plain && m.strips() {
			if err = os.Chmod(m.Path, fileMode(m.Mode&^setID)); err != nil {
				return err
			}
		}
		if err = chown(m.Path, m.NewUID, m.NewGID); err != nil {
			return err
		}
		// Undoing a change that took these bits away.
		if plain && !m.strips() && m.Mode&setID != 0 {
			err = os.Chmod(m.Path, fileMode(m.Mode))
		}
		if err == nil && plain {
			err = sync(m.Path)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// SaveMoves records moves, so that they can be undone. The file must lie in a
// directory only root can use.
func SaveMoves(file string, moves []Move) error {
	data, err := json.Marshal(moves)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(file, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	return errors.Join(err, f.Sync(), f.Close())
}

// LoadMoves reads the record of SaveMoves.
func LoadMoves(file string) ([]Move, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	var moves []Move
	if err = json.Unmarshal(data, &moves); err != nil {
		return nil, gatectl.Errorf("the record of the owners is damaged: %w", err)
	}
	return moves, nil
}

// MissingHomes adds the home directories of accounts with a login that do not
// exist yet. Otherwise they would belong to root, as parents of .ssh.
func MissingHomes(root, passwd string, changes []Change) []Change {
	have := map[string]bool{}
	for _, c := range changes {
		have[c.Path] = true
	}
	for line := range strings.SplitSeq(passwd, "\n") {
		f := strings.Split(line, ":")
		if len(f) != 10 || strings.HasSuffix(f[9], "/nologin") {
			continue
		}
		home := f[8]
		uid, err := strconv.Atoi(f[2])
		gid, e := strconv.Atoi(f[3])
		if err != nil || e != nil || !strings.HasPrefix(home, "/home/") || !ValidPath(home) || have[home] {
			continue
		}
		if _, err = os.Lstat(filepath.Join(root, filepath.FromSlash(home))); !errors.Is(err, fs.ErrNotExist) {
			continue
		}
		have[home] = true
		changes = append(changes, Change{Entry: Entry{Path: home, Type: TypeDir, Mode: 0755, UID: uid, GID: gid}})
	}
	slices.SortStableFunc(changes, func(a, b Change) int { return strings.Compare(a.Path, b.Path) })
	return changes
}
