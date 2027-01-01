package sysbackup

import (
	"archive/tar"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/fromix-de/libgate/gatectl"
	"github.com/fromix-de/libgate/rootfile"
)

const (
	manifestName = "manifest.json"
	filesPrefix  = "files"
	maxEntries   = 200000
	maxTotal     = 8 << 30
)

// Entry types.
const (
	TypeDir     = "dir"
	TypeFile    = "file"
	TypeSymlink = "symlink"
)

// Entry describes one captured file system object by its absolute path.
type Entry struct {
	Path   string `json:"path"`
	Type   string `json:"type"`
	Mode   uint32 `json:"mode"` // permission, setuid, setgid and sticky bits
	UID    int    `json:"uid"`
	GID    int    `json:"gid"`
	Size   int64  `json:"size,omitempty"`
	SHA256 string `json:"sha256,omitempty"`
	Link   string `json:"link,omitempty"`
	MTime  int64  `json:"mtime"`
}

// Component is a configured source of the backup. A missing required
// component makes the backup incomplete.
type Component struct {
	Path     string `json:"path"`
	Purpose  string `json:"purpose"`
	Required bool   `json:"required"`
	Present  bool   `json:"present"`
}

// Interface maps a network card to its gateOS role at backup time.
type Interface struct {
	Name   string `json:"name"`
	Lladdr string `json:"lladdr,omitempty"`
	Role   string `json:"role,omitempty"`
}

// Manifest lists the content, versions and roles of a backup.
type Manifest struct {
	Format     int               `json:"format"`
	Created    time.Time         `json:"created"`
	Host       string            `json:"host"`
	Release    string            `json:"release"`
	Machine    string            `json:"machine"`
	Packages   []string          `json:"packages"`
	Products   map[string]string `json:"products"`
	Interfaces []Interface       `json:"interfaces"`
	Components []Component       `json:"components"`
	Skipped    []string          `json:"skipped,omitempty"`
	Absent     []string          `json:"absent,omitempty"` // previous state only
	Entries    []Entry           `json:"entries"`
}

// Complete reports the missing required components.
func (m Manifest) Complete() []string {
	var missing []string
	for _, c := range m.Components {
		if c.Required && !c.Present {
			missing = append(missing, c.Path)
		}
	}
	return missing
}

// Owner reads ownership, which only exists on Unix systems.
type Owner func(fs.FileInfo) (uid, gid int)

// Writer captures file system objects into a tar stream.
type Writer struct {
	Root     string // file system prefix of the logical paths, "" for "/"
	tw       *tar.Writer
	owner    Owner
	manifest *Manifest
	seen     map[string]bool
	total    int64
}

// NewWriter starts an archive. The manifest is written by Close.
func NewWriter(w io.Writer, m *Manifest, owner Owner) *Writer {
	return &Writer{tw: tar.NewWriter(w), owner: owner, manifest: m, seen: map[string]bool{}}
}

// AddTree captures a component recursively. Objects other than
// directories, regular files and symbolic links are listed as skipped.
// Paths below an excluded prefix are left out.
func (w *Writer) AddTree(c Component, exclude []string) error {
	info, err := os.Lstat(w.fsPath(c.Path))
	if errors.Is(err, fs.ErrNotExist) {
		w.manifest.Components = append(w.manifest.Components, c)
		return nil
	}
	if err != nil {
		return err
	}
	c.Present = true
	w.manifest.Components = append(w.manifest.Components, c)
	if !info.IsDir() {
		return w.AddPath(c.Path)
	}
	return filepath.WalkDir(w.fsPath(c.Path), func(fp string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		p := c.Path + filepath.ToSlash(strings.TrimPrefix(fp, w.fsPath(c.Path)))
		for _, x := range exclude {
			if p == x || strings.HasPrefix(p, x+"/") {
				if d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
		}
		return w.AddPath(p)
	})
}

func (w *Writer) fsPath(p string) string {
	if w.Root == "" {
		return filepath.FromSlash(p)
	}
	return filepath.Join(w.Root, filepath.FromSlash(p))
}

// AddPath captures one object without descending into directories.
func (w *Writer) AddPath(p string) error {
	if !ValidPath(p) {
		return gatectl.Errorf("path %q is not permitted", p)
	}
	if w.seen[p] {
		return nil
	}
	fp := w.fsPath(p)
	info, err := os.Lstat(fp)
	if err != nil {
		return err
	}
	e := Entry{Path: p, Mode: modeBits(info.Mode()), MTime: info.ModTime().Unix()}
	e.UID, e.GID = w.owner(info)
	hdr := &tar.Header{Name: filesPrefix + p, Mode: int64(e.Mode), Uid: e.UID, Gid: e.GID,
		ModTime: info.ModTime(), Format: tar.FormatPAX}
	switch {
	case info.IsDir():
		e.Type, hdr.Typeflag = TypeDir, tar.TypeDir
	case info.Mode()&fs.ModeSymlink != 0:
		e.Type, hdr.Typeflag = TypeSymlink, tar.TypeSymlink
		if e.Link, err = os.Readlink(fp); err != nil {
			return err
		}
		hdr.Linkname = e.Link
	case info.Mode().IsRegular():
		e.Type, hdr.Typeflag = TypeFile, tar.TypeReg
		e.Size, hdr.Size = info.Size(), info.Size()
	default:
		w.manifest.Skipped = append(w.manifest.Skipped, p)
		return nil
	}
	if w.total += e.Size; w.total > maxTotal || len(w.manifest.Entries) >= maxEntries {
		return gatectl.Errorf("the backup exceeds the limits")
	}
	if err = w.tw.WriteHeader(hdr); err != nil {
		return err
	}
	if e.Type == TypeFile {
		if e.SHA256, err = copyStable(w.tw, fp, info); err != nil {
			return err
		}
	}
	w.seen[p] = true
	w.manifest.Entries = append(w.manifest.Entries, e)
	return nil
}

// copyStable writes a file into the archive and returns its digest. A file
// that changes meanwhile ends the backup.
func copyStable(out io.Writer, p string, before fs.FileInfo) (string, error) {
	f, _, err := rootfile.OpenRegular(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(out, h), io.LimitReader(f, before.Size()))
	if err != nil {
		return "", err
	}
	after, err := os.Lstat(p)
	if err != nil {
		return "", err
	}
	if !os.SameFile(before, after) || !before.ModTime().Equal(after.ModTime()) || after.Size() != n || n != before.Size() {
		return "", gatectl.Errorf("%s changed during the backup, repeat it", p)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Close appends the manifest and finishes the tar stream.
func (w *Writer) Close() error {
	sort.Slice(w.manifest.Entries, func(i, j int) bool { return w.manifest.Entries[i].Path < w.manifest.Entries[j].Path })
	data, err := json.MarshalIndent(w.manifest, "", " ")
	if err != nil {
		return err
	}
	if err = w.tw.WriteHeader(&tar.Header{Name: manifestName, Mode: 0600, Size: int64(len(data)),
		Typeflag: tar.TypeReg, ModTime: w.manifest.Created, Format: tar.FormatPAX}); err != nil {
		return err
	}
	if _, err = w.tw.Write(data); err != nil {
		return err
	}
	return w.tw.Close()
}

// Extract reads a complete archive into dir and checks every object
// against the manifest. Nothing outside dir is written. dir must be a new,
// private directory. On error its content must be discarded. With an empty
// dir the archive is only verified.
func Extract(r io.Reader, dir string) (Manifest, error) {
	var m Manifest
	tr := tar.NewReader(r)
	got := map[string]Entry{}
	var total int64
	haveManifest := false
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return m, err
		}
		if haveManifest {
			return m, gatectl.Errorf("data after the table of contents")
		}
		if hdr.Name == manifestName {
			if hdr.Size > 64<<20 {
				return m, gatectl.Errorf("the table of contents is too large")
			}
			if err = json.NewDecoder(io.LimitReader(tr, hdr.Size)).Decode(&m); err != nil {
				return m, gatectl.Errorf("table of contents: %w", err)
			}
			haveManifest = true
			continue
		}
		p, ok := strings.CutPrefix(hdr.Name, filesPrefix)
		if !ok || !ValidPath(p) || got[p].Path != "" || len(got) >= maxEntries {
			return m, gatectl.Errorf("entry %q is not permitted", hdr.Name)
		}
		e := Entry{Path: p, Mode: uint32(hdr.Mode) & 07777, UID: hdr.Uid, GID: hdr.Gid, MTime: hdr.ModTime.Unix()}
		target := ""
		if dir != "" {
			target = filepath.Join(dir, filepath.FromSlash(p))
			if err = os.MkdirAll(filepath.Dir(target), 0700); err != nil {
				return m, err
			}
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			e.Type = TypeDir
			if target != "" {
				if err = os.MkdirAll(target, 0700); err != nil {
					return m, err
				}
			}
		case tar.TypeSymlink:
			e.Type, e.Link = TypeSymlink, hdr.Linkname
		case tar.TypeReg:
			if total += hdr.Size; hdr.Size < 0 || total > maxTotal {
				return m, gatectl.Errorf("the backup exceeds the limits")
			}
			e.Type, e.Size = TypeFile, hdr.Size
			if e.SHA256, err = writeStaged(target, tr, hdr.Size); err != nil {
				return m, err
			}
		default:
			return m, gatectl.Errorf("entry type %q is not permitted", hdr.Name)
		}
		got[p] = e
	}
	if !haveManifest {
		return m, gatectl.Errorf("the table of contents is missing, the backup is incomplete")
	}
	if m.Format != FormatVersion || len(m.Entries) != len(got) {
		return m, gatectl.Errorf("the content does not match the table of contents")
	}
	for _, want := range m.Entries {
		have := got[want.Path]
		have.MTime = want.MTime
		if have != want {
			return m, gatectl.Errorf("%s differs from the table of contents", want.Path)
		}
	}
	return m, nil
}

func writeStaged(target string, r io.Reader, size int64) (string, error) {
	h := sha256.New()
	var out io.Writer = h
	var f *os.File
	if target != "" {
		var err error
		if f, err = os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600); err != nil {
			return "", err
		}
		out = io.MultiWriter(f, h)
	}
	n, err := io.Copy(out, io.LimitReader(r, size))
	if err == nil && n != size {
		err = io.ErrUnexpectedEOF
	}
	if f != nil {
		err = errors.Join(err, f.Close())
	}
	return hex.EncodeToString(h.Sum(nil)), err
}

// ValidPath accepts clean absolute slash paths without dot segments.
func ValidPath(p string) bool {
	if !strings.HasPrefix(p, "/") || p == "/" || path.Clean(p) != p || strings.ContainsAny(p, "\x00\\") {
		return false
	}
	for part := range strings.SplitSeq(p[1:], "/") {
		if part == "." || part == ".." || part == "" {
			return false
		}
	}
	return true
}
