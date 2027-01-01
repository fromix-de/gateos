package sysbackup

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/fromix-de/libgate/atomicfile"
	"github.com/fromix-de/libgate/gatectl"
)

// Chown sets ownership; a no-op where ownership does not exist.
type Chown func(path string, uid, gid int) error

// Remap renames interface names in a staged backup. Configuration files
// named hostname.<if> are renamed and whole-word occurrences are replaced
// in the files selected by rewrite. It returns a readable list of changes.
func Remap(dir string, m *Manifest, mapping map[string]string, rewrite func(string) bool) ([]string, error) {
	if len(mapping) == 0 {
		return nil, nil
	}
	ifname := regexp.MustCompile(`^[a-z]+[0-9]+$`)
	targets := map[string]bool{}
	for old, next := range mapping {
		if !ifname.MatchString(old) || !ifname.MatchString(next) || targets[next] {
			return nil, gatectl.Errorf("invalid mapping %s=%s", old, next)
		}
		targets[next] = true
	}
	var report []string
	words := make([]string, 0, len(mapping))
	for old := range mapping {
		words = append(words, regexp.QuoteMeta(old))
	}
	sort.Strings(words)
	pattern := regexp.MustCompile(`\b(` + strings.Join(words, "|") + `)\b`)
	existing := map[string]bool{}
	for _, e := range m.Entries {
		existing[e.Path] = true
	}
	for i := range m.Entries {
		e := &m.Entries[i]
		if e.Type == TypeFile && rewrite(e.Path) {
			staged := filepath.Join(dir, filepath.FromSlash(e.Path))
			data, err := os.ReadFile(staged)
			if err != nil {
				return nil, err
			}
			lines := strings.Split(string(data), "\n")
			changed := false
			for n, line := range lines {
				next := pattern.ReplaceAllStringFunc(line, func(w string) string { return mapping[w] })
				if next != line {
					report = append(report, fmt.Sprintf("%s:%d\n- %s\n+ %s", e.Path, n+1, line, next))
					lines[n], changed = next, true
				}
			}
			if changed {
				out := []byte(strings.Join(lines, "\n"))
				if err = e.replace(staged, out); err != nil {
					return nil, err
				}
			}
		}
		dirName, base := path.Split(e.Path)
		if iface, ok := strings.CutPrefix(base, "hostname."); ok && dirName == "/etc/" && mapping[iface] != "" {
			renamed := "/etc/hostname." + mapping[iface]
			if existing[renamed] && mapping[strings.TrimPrefix(renamed, "/etc/hostname.")] == "" {
				return nil, gatectl.Errorf("%s is already part of the backup", renamed)
			}
			report = append(report, fmt.Sprintf("%s -> %s", e.Path, renamed))
			e.Path = renamed
		}
	}
	// Staged files keep their original name: Stage records the source.
	return report, nil
}

// replace gives a staged file another content.
func (e *Entry) replace(staged string, data []byte) error {
	if err := os.WriteFile(staged, data, 0600); err != nil {
		return err
	}
	sum := sha256.Sum256(data)
	e.Size, e.SHA256 = int64(len(data)), hex.EncodeToString(sum[:])
	return nil
}

// Edit passes the content of a file through edit before it is installed and
// reports whether that changed it.
func (c *Change) Edit(edit func(string) string) (bool, error) {
	old, err := os.ReadFile(c.Source)
	if err != nil {
		return false, err
	}
	next := edit(string(old))
	if next == string(old) {
		return false, nil
	}
	return true, c.replace(c.Source, []byte(next))
}

// Change is one object to be written by Install.
type Change struct {
	Entry
	Source string // staged file, empty for directories and links
}

// Plan pairs every manifest entry with its staged source. Remap may have
// changed the target path, so the staging path is derived from the order.
func Plan(dir string, original []string, m Manifest) ([]Change, error) {
	if len(original) != len(m.Entries) {
		return nil, gatectl.Errorf("the plan does not match the backup")
	}
	changes := make([]Change, len(m.Entries))
	seen := map[string]bool{}
	for i, e := range m.Entries {
		if !ValidPath(e.Path) || seen[e.Path] {
			return nil, gatectl.Errorf("target %s is not permitted", e.Path)
		}
		seen[e.Path] = true
		changes[i] = Change{Entry: e}
		if e.Type == TypeFile {
			changes[i].Source = filepath.Join(dir, filepath.FromSlash(original[i]))
		}
	}
	sort.SliceStable(changes, func(i, j int) bool { return changes[i].Path < changes[j].Path })
	return changes, nil
}

// Paths returns the entry paths in manifest order.
func Paths(m Manifest) []string {
	out := make([]string, len(m.Entries))
	for i, e := range m.Entries {
		out[i] = e.Path
	}
	return out
}

// Install writes all changes below root ("/" on the appliance). Every
// file is written to a temporary name in its directory and renamed, so a
// target is either old or new. Parent directories must not be links.
func Install(root string, changes []Change, chown Chown) error {
	dirs := map[string]bool{}
	for _, c := range changes {
		target := filepath.Join(root, filepath.FromSlash(c.Path))
		if err := safeParents(root, c.Path); err != nil {
			return err
		}
		if err := installOne(target, c, chown); err != nil {
			return gatectl.Errorf("%s: %w", c.Path, err)
		}
		dirs[filepath.Dir(target)] = true
	}
	for dir := range dirs {
		if err := atomicfile.SyncDir(dir); err != nil {
			return err
		}
	}
	return nil
}

func safeParents(root, p string) error {
	current := root
	parts := strings.SplitSeq(strings.TrimPrefix(path.Dir(p), "/"), "/")
	for part := range parts {
		if part == "" {
			continue
		}
		current = filepath.Join(current, part)
		info, err := os.Lstat(current)
		if errors.Is(err, fs.ErrNotExist) {
			return nil // created by an earlier directory entry or MkdirAll
		}
		if err != nil {
			return err
		}
		if !info.IsDir() {
			return gatectl.Errorf("%s is not a directory, restore stopped", current)
		}
	}
	return nil
}

// modeBits is the reverse of fileMode.
func modeBits(m fs.FileMode) uint32 {
	bits := uint32(m.Perm())
	if m&fs.ModeSetuid != 0 {
		bits |= 04000
	}
	if m&fs.ModeSetgid != 0 {
		bits |= 02000
	}
	if m&fs.ModeSticky != 0 {
		bits |= 01000
	}
	return bits
}

func fileMode(m uint32) fs.FileMode {
	mode := fs.FileMode(m & 0777)
	if m&04000 != 0 {
		mode |= fs.ModeSetuid
	}
	if m&02000 != 0 {
		mode |= fs.ModeSetgid
	}
	if m&01000 != 0 {
		mode |= fs.ModeSticky
	}
	return mode
}

func installOne(target string, c Change, chown Chown) error {
	current, err := os.Lstat(target)
	exists := err == nil
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if c.Type == TypeDir {
		if exists && !current.IsDir() {
			return gatectl.Errorf("the existing object is not a directory")
		}
		if !exists {
			if err = os.MkdirAll(target, 0700); err != nil {
				return err
			}
		}
		if err = chown(target, c.UID, c.GID); err != nil {
			return err
		}
		return os.Chmod(target, fileMode(c.Mode))
	}
	if exists && current.IsDir() {
		return gatectl.Errorf("an existing directory is not replaced")
	}
	if err = os.MkdirAll(filepath.Dir(target), 0755); err != nil {
		return err
	}
	tmp := filepath.Join(filepath.Dir(target), ".gateos-restore-"+filepath.Base(target))
	_ = os.Remove(tmp)
	if c.Type == TypeSymlink {
		// Link ownership is not restored; it has no effect on access here.
		if err = os.Symlink(c.Link, tmp); err != nil {
			return err
		}
		return place(tmp, target)
	}
	if err = copyVerified(c.Source, tmp, c.SHA256); err == nil {
		err = chown(tmp, c.UID, c.GID)
	}
	if err == nil {
		err = os.Chmod(tmp, fileMode(c.Mode))
	}
	if err != nil {
		return errors.Join(err, os.Remove(tmp))
	}
	return place(tmp, target)
}

// place renames a finished object to its target.
func place(tmp, target string) error {
	if err := os.Rename(tmp, target); err != nil {
		return errors.Join(err, os.Remove(tmp))
	}
	return nil
}

// copyVerified copies a file whose SHA-256 digest is known. The caller
// removes dst after an error.
func copyVerified(src, dst, want string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	h := sha256.New()
	_, err = io.Copy(io.MultiWriter(out, h), in)
	if err == nil && hex.EncodeToString(h.Sum(nil)) != want {
		err = gatectl.Errorf("the prepared file was modified")
	}
	return errors.Join(err, out.Sync(), out.Close())
}
