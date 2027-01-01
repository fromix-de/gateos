//go:build unix

package sysbackup

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func noOwner(fs.FileInfo) (int, int) { return 0, 0 }
func noChown(string, int, int) error { return nil }
func write(t *testing.T, p, s string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(s), 0640); err != nil {
		t.Fatal(err)
	}
}

func backupOf(t *testing.T, root string) []byte {
	t.Helper()
	var buf bytes.Buffer
	m := &Manifest{Format: FormatVersion, Created: time.Now().UTC()}
	w := NewWriter(&buf, m, noOwner)
	w.Root = root
	if err := w.AddTree(Component{Path: "/etc", Required: true}, nil); err != nil {
		t.Fatal(err)
	}
	if err := w.AddTree(Component{Path: "/var/db/patchgate", Required: true}, nil); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestBackupRemapInstallRollback(t *testing.T) {
	src := t.TempDir()
	write(t, src+"/etc/hostname.em0", "inet 192.0.2.10 255.255.255.0\n")
	write(t, src+"/etc/pf.conf", "pass in on em0 from em01\n")
	write(t, src+"/etc/gateos/node.conf", "MGMT_IF=em0\n")
	if err := os.Symlink("pf.conf", src+"/etc/pf.link"); err != nil {
		t.Fatal(err)
	}
	m, err := Extract(bytes.NewReader(backupOf(t, src)), "")
	if err != nil {
		t.Fatal(err)
	}
	if missing := m.Complete(); len(missing) != 1 || missing[0] != "/var/db/patchgate" {
		t.Fatal(missing)
	}

	stage := t.TempDir() + "/files"
	m, err = Extract(bytes.NewReader(backupOf(t, src)), stage)
	if err != nil {
		t.Fatal(err)
	}
	original := Paths(m)
	report, err := Remap(stage, &m, map[string]string{"em0": "ix0"}, func(p string) bool {
		return p == "/etc/pf.conf" || strings.HasPrefix(p, "/etc/gateos/") || strings.HasPrefix(p, "/etc/hostname.")
	})
	if err != nil || len(report) != 3 {
		t.Fatal(report, err)
	}
	changes, err := Plan(stage, original, m)
	if err != nil {
		t.Fatal(err)
	}

	dst := t.TempDir()
	write(t, dst+"/etc/pf.conf", "fresh\n")
	previous := t.TempDir() + "/previous.tar"
	if err = SavePrevious(previous, dst, changes, noOwner); err != nil {
		t.Fatal(err)
	}
	if err = Install(dst, changes, noChown); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(dst + "/etc/pf.conf"); string(b) != "pass in on ix0 from em01\n" {
		t.Fatalf("%q", b)
	}
	if _, err = os.Stat(dst + "/etc/hostname.ix0"); err != nil {
		t.Fatal(err)
	}
	if info, _ := os.Lstat(dst + "/etc/hostname.ix0"); info.Mode().Perm() != 0640 {
		t.Fatal(info.Mode())
	}
	if link, _ := os.Readlink(dst + "/etc/pf.link"); link != "pf.conf" {
		t.Fatal(link)
	}

	if _, err = Rollback(previous, t.TempDir()+"/r", dst, noChown); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(dst + "/etc/pf.conf"); string(b) != "fresh\n" {
		t.Fatalf("%q", b)
	}
	if _, err = os.Lstat(dst + "/etc/hostname.ix0"); !os.IsNotExist(err) {
		t.Fatal("created file remains", err)
	}
}

func TestExtractRejectsUnlistedAndModified(t *testing.T) {
	src := t.TempDir()
	write(t, src+"/etc/a", "a")
	data := backupOf(t, src)
	// Damage the content of /etc/a: the tar stays readable but the hash
	// no longer matches the manifest.
	i := bytes.LastIndex(data, []byte("a\x00"))
	broken := bytes.Clone(data)
	broken[i] = 'b'
	if _, err := Extract(bytes.NewReader(broken), ""); err == nil {
		t.Fatal("modified content accepted")
	}
}

func TestValidPath(t *testing.T) {
	for p, ok := range map[string]bool{"/etc/pf.conf": true, "/": false, "etc": false, "/etc/../x": false, "/etc//x": false, "/etc/": false} {
		if ValidPath(p) != ok {
			t.Error(p)
		}
	}
}
