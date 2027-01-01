package change

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRejectUnsafeFiles(t *testing.T) {
	dir := t.TempDir()
	conf := filepath.Join(dir, "file")
	put := func(path, text string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, bad := range []string{"abc\x00", strings.Repeat("x", maxBytes+1), "\xff"} {
		put(conf, bad)
		if _, _, err := readFile(conf); err == nil {
			t.Fatal("bad file accepted")
		}
	}
	if _, _, err := readFile(dir); err == nil {
		t.Fatal("directory accepted")
	}
	link := filepath.Join(dir, "link")
	put(conf, "regular")
	if err := os.Symlink(conf, link); err == nil {
		if _, _, err := readFile(link); err == nil {
			t.Fatal("symlink accepted")
		}
	}
}

func TestStagePairChecksBothCopies(t *testing.T) {
	for _, failAt := range []int{0, 1, 2} {
		calls := 0
		states := []Snapshot{{Primary: "old", Related: "old include"}, {Primary: "new", Related: "new include"}}
		err := StagePair(t.TempDir(), states[0], states[1], func(_ string, s Snapshot) error {
			if s != states[calls] {
				t.Fatal("wrong file pair")
			}
			if calls++; calls == failAt {
				return os.ErrInvalid
			}
			return nil
		})
		if (err == nil) != (failAt == 0) || calls != map[int]int{0: 2, 1: 1, 2: 2}[failAt] {
			t.Errorf("failure at %d: calls %d, err %v", failAt, calls, err)
		}
	}
}

func TestMissingCheckerFailsClosed(t *testing.T) {
	dir := t.TempDir()
	if err := ValidateFile(dir, "test.conf", "candidate", filepath.Join(dir, "absent")); err == nil {
		t.Fatal("missing validator accepted")
	}
}
