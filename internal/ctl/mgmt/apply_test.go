package mgmt

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fromix-de/gateos/internal/change"
)

// newList replaces the first source of the fixture.
const newList = next + ", 203.0.113.7"

func testSystem(t *testing.T) (pfSystem, change.Snapshot, *[]string) {
	t.Helper()
	dir := t.TempDir()
	f := pfFiles{filepath.Join(dir, "pending"), filepath.Join(dir, "pf.conf"), filepath.Join(dir, "patchgate.conf"), product.Include()}
	if err := os.WriteFile(f.main, []byte(fixture().Primary), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.web, []byte(fixture().Related), 0644); err != nil {
		t.Fatal(err)
	}
	base, err := f.read()
	if err != nil {
		t.Fatal(err)
	}
	loads := []string{}
	active := "original"
	s := pfSystem{pfFiles: f, profile: product, validate: func(dir string, s change.Snapshot) error {
		text, err := stagePF(product, dir, s)
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(dir, "pf.conf"), []byte(text), 0600)
	}, load: func(path string) error {
		active = filepath.Base(filepath.Dir(path))
		loads = append(loads, active)
		return nil
	}, verify: func(path string, s change.Snapshot) error {
		if path == f.main {
			got, e := f.read()
			if e != nil || got.Primary != s.Primary || got.Related != s.Related {
				return errors.New("wrong final pair")
			}
		} else if filepath.Base(filepath.Dir(path)) != active {
			return errors.New("unexpected live rules")
		}
		return nil
	}}
	return s, base, &loads
}

func TestManagementApply(t *testing.T) {
	for _, name := range []string{"commit", "decline", "timeout", "local edit", "stale", "busy", "preflight", "postcheck", "rollback failure", "load failure", "journal drift"} {
		t.Run(name, func(t *testing.T) {
			s, base, loads := testSystem(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			revision := base.Revision
			verify, load := s.verify, s.load
			failure := errors.New("injected")
			if name == "busy" {
				if err := os.Mkdir(s.root, 0700); err != nil {
					t.Fatal(err)
				}
			}
			if name == "stale" {
				revision = "stale"
			}
			s.load = func(path string) error {
				if err := load(path); err != nil {
					return err
				}
				if name == "load failure" && len(*loads) == 1 || name == "rollback failure" && len(*loads) == 2 {
					return failure
				}
				return nil
			}
			s.verify = func(path string, snap change.Snapshot) error {
				if name == "preflight" || name == "postcheck" && path == s.main && len(*loads) == 1 {
					return failure
				}
				return verify(path, snap)
			}
			err := s.apply(ctx, keyManagement, newList, revision, func(context.Context) error {
				state, e := s.read()
				if e != nil || state != base {
					t.Fatal("wrote before approval")
				}
				switch name {
				case "decline", "rollback failure":
					return failure
				case "timeout":
					cancel()
				case "local edit":
					return os.WriteFile(s.web, []byte(base.Related+"\n# local"), 0644)
				case "journal drift":
					return os.WriteFile(s.path("pending"), []byte("{}"), 0600)
				}
				return nil
			})
			if (err == nil) != (name == "commit") {
				t.Fatal(err)
			}
			got, e := s.read()
			if e != nil {
				t.Fatal(e)
			}
			wantLoads := "candidate original"
			switch name {
			case "commit":
				wantLoads = "candidate"
				if !strings.Contains(got.Primary, next) || !strings.Contains(got.Related, next) || strings.Contains(got.Primary, s.root) {
					t.Fatal("incomplete commit")
				}
			case "local edit":
				if got.Related != base.Related+"\n# local" || got.Primary != base.Primary {
					t.Fatal("overwrote local edit")
				}
			case "stale", "busy", "preflight":
				wantLoads = ""
			}
			if strings.Join(*loads, " ") != wantLoads {
				t.Fatal(*loads, err)
			}
			if name != "commit" && name != "local edit" && (got.Primary != base.Primary || got.Related != base.Related) {
				t.Fatal("failed rollback", err)
			}
			keep := name == "busy" || name == "local edit" || name == "rollback failure" || name == "journal drift"
			if _, e = os.Stat(s.root); (e == nil) != keep {
				t.Fatal("incorrect recovery state", e, err)
			}
		})
	}
}

func TestManagementRecovery(t *testing.T) {
	for _, stop := range []string{"before", "bridge", "web", "final", "rollback", "tamper", "unknown live"} {
		t.Run(stop, func(t *testing.T) {
			s, base, loads := testSystem(t)
			if err := os.Mkdir(s.root, 0700); err != nil {
				t.Fatal(err)
			}
			var p pfPlan
			b, err := propose(product, base, keyManagement, newList)
			if err == nil {
				err = change.StagePair(s.root, base, b, s.validate)
			}
			if err == nil {
				p, err = s.prepare(base, b)
			}
			if err != nil {
				t.Fatal(err)
			}
			for _, step := range []struct{ after, name, from, to string }{
				{"before", "bridge", p.Before, p.Held}, {"bridge", "new.web", p.Held, p.Swapped}, {"web", "new.main", p.Swapped, p.After},
				{"final", "bridge", p.After, p.Swapped}, {"bridge back", "old.web", p.Swapped, p.UndoWeb},
			} {
				if stop == step.after {
					break
				}
				if e := s.install(p, step.name, step.from, step.to); e != nil {
					t.Fatal(e)
				}
				if step.to == p.Swapped || step.to == p.Held {
					state, e := s.read()
					if e != nil || !strings.Contains(state.Primary, s.path("original/patchgate.conf")) {
						t.Fatal("unsafe transitional include")
					}
				}
			}
			if stop == "tamper" {
				if err = os.WriteFile(s.main, []byte("# local"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if stop == "unknown live" {
				s.verify = func(string, change.Snapshot) error { return errors.New("local rule") }
			}
			before, _ := s.read()
			err = s.recover()
			got, e := s.read()
			if e != nil {
				t.Fatal(e)
			}
			if stop == "tamper" || stop == "unknown live" {
				if err == nil || got != before || len(*loads) != 0 {
					t.Fatal("unapproved change", err)
				}
			} else if err != nil || got.Primary != base.Primary || got.Related != base.Related {
				t.Fatal(err)
			}
		})
	}
}

func TestManagementApplyExternalRule(t *testing.T) {
	s, base, loads := testSystem(t)
	verify := s.verify
	changed := false
	s.verify = func(path string, state change.Snapshot) error {
		if changed {
			return errors.New("external rule")
		}
		return verify(path, state)
	}
	err := s.apply(t.Context(), keyManagement, newList, base.Revision, func(context.Context) error {
		changed = true
		return nil
	})
	if err == nil || !strings.Contains(err.Error(), "rules are unknown") || len(*loads) != 1 {
		t.Fatal(err, *loads)
	}
	if e := s.guard(base.Revision); e != nil {
		t.Fatal(e)
	}
	if _, e := s.plan(); e != nil {
		t.Fatal(e)
	}
}

func TestPruneKeepsTheNewestArchives(t *testing.T) {
	s, _, _ := testSystem(t)
	dir := filepath.Dir(s.root)
	for i := range archivesKept + 3 {
		path := filepath.Join(dir, fmt.Sprintf(".gateos-pf-confirmed-%d", i))
		at := time.Now().Add(time.Duration(i-20) * time.Minute)
		if err := errors.Join(os.Mkdir(path, 0700), os.Chtimes(path, at, at)); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.prune(); err != nil {
		t.Fatal(err)
	}
	left, _ := filepath.Glob(filepath.Join(dir, ".gateos-pf-*"))
	if len(left) != archivesKept || filepath.Base(left[0]) != ".gateos-pf-confirmed-3" {
		t.Errorf("left %q", left)
	}
}
