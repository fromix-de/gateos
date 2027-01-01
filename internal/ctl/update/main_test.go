package update

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestParseRelease(t *testing.T) {
	r, err := parseRelease("/tmp/x/patchgate-openbsd-amd64.tar.gz")
	if err != nil || r.product != "patchgate" || r.key != "/etc/signify/fromix-patchgate-1.pub" {
		t.Fatal(r, err)
	}
	for _, bad := range []string{"patchgate.tar.gz", "../evil-openbsd-amd64.tar.gz", "patchgate-openbsd-amd64.tgz"} {
		if _, err := parseRelease(bad); err == nil {
			t.Error(bad)
		}
	}
}

func TestAdded(t *testing.T) {
	got := added("001_a\n002_b\n", "001_a\n002_b\n003_c\n")
	if !reflect.DeepEqual(got, []string{"003_c"}) {
		t.Fatal(got)
	}
	if len(added("x\n", "x")) != 0 {
		t.Fatal("unchanged list reported")
	}
}

func bundle(t *testing.T, version string, extra ...string) string {
	t.Helper()
	dir := t.TempDir()
	b := filepath.Join(dir, "patchgate-openbsd-amd64")
	for _, f := range append([]string{"install.sh", "patchgate", "VERSION"}, extra...) {
		p := filepath.Join(b, f)
		if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(version+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestLayoutAndVersion(t *testing.T) {
	dir := bundle(t, "1.2.0")
	b, err := checkLayout(dir, "patchgate-openbsd-amd64.tar.gz")
	if err != nil {
		t.Fatal(err)
	}
	if v, err := bundleVersion(b); err != nil || v != "1.2.0" {
		t.Fatal(v, err)
	}
	if err := os.WriteFile(filepath.Join(dir, "stray"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := checkLayout(dir, "patchgate-openbsd-amd64.tar.gz"); err == nil {
		t.Fatal("additional top-level entry accepted")
	}
	if v, err := bundleVersion(filepath.Join(bundle(t, "1.0; rm -rf /"), "patchgate-openbsd-amd64")); err == nil {
		t.Fatal("invalid version accepted", v)
	}
}
