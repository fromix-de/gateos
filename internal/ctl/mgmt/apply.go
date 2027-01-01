package mgmt

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/fromix-de/gateos/internal/change"
	"github.com/fromix-de/gateos/internal/profile"
	"github.com/fromix-de/libgate/atomicfile"
	"github.com/fromix-de/libgate/gatectl"
)

type pfSystem struct {
	pfFiles
	profile  profile.Profile
	validate func(string, change.Snapshot) error
	load     func(string) error
	verify   func(string, change.Snapshot) error
}

func (s pfSystem) finish(p pfPlan, state string) error {
	if err := s.verifyCopies(p); err != nil {
		return err
	}
	if err := os.Rename(s.path("pending"), s.path(state)); err != nil {
		return err
	}
	if err := atomicfile.SyncDir(s.root); err != nil {
		return err
	}
	// Move completed work out of the lock path. Neither active file may
	// reference the bridge at this point. Keep the two original files.
	archive, err := os.MkdirTemp(filepath.Dir(s.root), ".gateos-pf-"+state+"-")
	if err != nil {
		return err
	}
	if err = os.Rename(s.root, filepath.Join(archive, "record")); err != nil {
		return err
	}
	for _, name := range []string{"new.main", "new.web", "bridge", "old.main", "old.web"} {
		// The staged link may now share an inode with a live system file.
		path := filepath.Join(archive, "record", name)
		info, e := os.Stat(path)
		if e != nil {
			return e
		}
		for _, target := range []string{s.main, s.web} {
			live, e := os.Stat(target)
			if e != nil {
				return e
			}
			if os.SameFile(info, live) {
				if e = os.Remove(path); e != nil {
					return e
				}
				break
			}
		}
	}
	return errors.Join(atomicfile.SyncDir(archive), s.prune(), atomicfile.SyncDir(filepath.Dir(s.root)))
}

// archivesKept is the number of completed changes whose files are kept.
const archivesKept = 5

// prune removes the files of older completed changes.
func (s pfSystem) prune() error {
	paths, err := filepath.Glob(filepath.Join(filepath.Dir(s.root), ".gateos-pf-*"))
	if err != nil {
		return err
	}
	changed := map[string]time.Time{}
	for _, path := range paths {
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		changed[path] = info.ModTime()
	}
	slices.SortFunc(paths, func(a, b string) int { return changed[b].Compare(changed[a]) })
	for _, path := range paths[min(len(paths), archivesKept):] {
		if err := os.RemoveAll(path); err != nil {
			return err
		}
	}
	return nil
}

// Rollback never uses the expired confirmation deadline. Even a failed
// pfctl -f can have changed options. Keep the journal on any ambiguity.
func (s pfSystem) rollback(p pfPlan, base change.Snapshot) error {
	// A damaged journal must block disk writes, but it does not invalidate
	// the independently pinned original held by the running worker.
	original, err := s.staged("original")
	if err != nil || original.Revision != p.Original {
		return gatectl.Errorf("the saved copy was modified, no rules were loaded")
	}
	old := s.path("original/pf.conf")
	loadErr := s.load(old)
	if loadErr == nil {
		loadErr = s.verify(old, base)
	}
	diskErr := s.verifyCopies(p)
	if diskErr == nil {
		diskErr = s.restore(p)
	}
	if err := errors.Join(loadErr, diskErr); err != nil {
		return err
	}
	if err := s.verify(s.main, base); err != nil {
		return err
	}
	return s.finish(p, "recovered")
}

// apply replaces the source list key ("a, b") in both files: it checks and
// stages them, loads the new rules and writes the files only after confirm.
// On any failure the original rules are loaded again.
func (s pfSystem) apply(ctx context.Context, key, list, revision string, confirm func(context.Context) error) error {
	return s.replace(ctx, revision, func(base change.Snapshot) (change.Snapshot, error) { return propose(s.profile, base, key, list) }, confirm)
}

// replace activates the files that propose makes of the present ones.
func (s pfSystem) replace(ctx context.Context, revision string, propose func(change.Snapshot) (change.Snapshot, error), confirm func(context.Context) error) (err error) {
	if err = os.Mkdir(s.root, 0700); err != nil {
		return gatectl.Errorf("another change of the packet filter sources is running or was interrupted: %w", err)
	}
	var base, next change.Snapshot
	var plan pfPlan
	started := false
	active := false
	defer func() {
		if !started {
			err = errors.Join(err, os.RemoveAll(s.root))
			return
		}
		if err == nil {
			return
		}
		if active {
			// A previously verified proposal can have been superseded by a
			// native administrator while the console waited for confirmation.
			if e := s.verify(s.path("candidate/pf.conf"), next); e != nil {
				if originalErr := s.verify(s.path("original/pf.conf"), base); originalErr != nil {
					err = errors.Join(err, gatectl.Errorf("the loaded packet filter rules are unknown. No foreign rules were overwritten, check them on the console now"))
					return
				}
			}
		}
		if _, e := os.Lstat(s.path("confirmed")); !os.IsNotExist(e) {
			err = gatectl.Errorf("unclear final state, check the files and the loaded rules on the console: %w", err)
			return
		}
		if e := s.rollback(plan, base); e != nil {
			err = errors.Join(err, gatectl.Errorf("the change was not verifiably taken back, check %s on the console: %w", s.root, e))
		} else {
			err = gatectl.Errorf("previous state restored, check the access again: %w", err)
		}
	}()
	if base, err = s.read(); err != nil {
		return err
	}
	if revision == "" || revision != base.Revision {
		return gatectl.Errorf("the packet filter files have changed since they were shown")
	}
	if next, err = propose(base); err != nil {
		return err
	}
	if err = change.StagePair(s.root, base, next, s.validate); err != nil {
		return err
	}
	if plan, err = s.prepare(base, next); err != nil {
		return err
	}
	if err = s.verify(s.path("original/pf.conf"), base); err != nil {
		return err
	}
	if err = s.guard(base.Revision); err != nil {
		return err
	}
	if err = s.verifyCopies(plan); err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	started = true
	candidate := s.path("candidate/pf.conf")
	if err = s.load(candidate); err != nil {
		return gatectl.Errorf("loading the packet filter rules: %w", err)
	}
	if err = s.verify(candidate, next); err != nil {
		return err
	}
	active = true
	if err = ctx.Err(); err != nil {
		return err
	}
	if err = confirm(ctx); err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	if err = s.guard(plan.Before); err != nil {
		return err
	}
	if err = s.verify(candidate, next); err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	if err = s.persist(plan); err != nil {
		return err
	}
	if err = s.verify(s.main, next); err != nil {
		return err
	}
	if err = s.guard(plan.After); err != nil {
		return err
	}
	return s.finish(plan, "confirmed")
}

// recover takes back a change that was interrupted. Refuse unrelated
// runtime rules instead of reloading over a local intervention.
func (s pfSystem) recover() error {
	p, err := s.plan()
	if err != nil {
		return err
	}
	if err = s.verifyCopies(p); err != nil {
		return err
	}
	current, err := s.read()
	if err != nil {
		return err
	}
	switch current.Revision {
	case p.Before, p.Held, p.Swapped, p.After, p.UndoWeb, p.UndoMain, p.Restored:
	default:
		return gatectl.Errorf("unknown state of the files, nothing was taken back")
	}
	base, err := change.Read(s.path("old.main"), s.path("old.web"))
	if err != nil {
		return err
	}
	if rev, e := s.revision(s.path("old.main"), s.path("old.web")); e != nil || rev != p.Restored {
		return gatectl.Errorf("the saved files cannot be verified")
	}
	if err = s.verify(s.path("original/pf.conf"), base); err != nil {
		next, e := change.Read(s.path("new.main"), s.path("new.web"))
		if e != nil {
			return e
		}
		if e = s.verify(s.path("candidate/pf.conf"), next); e != nil {
			return gatectl.Errorf("the loaded rules are neither the previous nor the new ones, check them manually")
		}
	}
	return s.rollback(p, base)
}
