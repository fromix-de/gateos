package mgmt

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"

	"github.com/fromix-de/gateos/internal/change"
	"github.com/fromix-de/libgate/atomicfile"
	"github.com/fromix-de/libgate/gatectl"
)

// The temporary main file includes the private, validated old web rules.
// Thus a boot between either of the renames still sees one coherent ACL.
type pfFiles struct{ root, main, web, include string }

// product is the name of the file of the product in the copies.
func (f pfFiles) product() string { return filepath.Base(f.web) }

type pfPlan struct {
	Before, Held, Swapped, After string
	UndoWeb, UndoMain, Restored  string
	Original, Candidate          string
}

func (f pfFiles) path(name string) string        { return filepath.Join(f.root, name) }
func (f pfFiles) read() (change.Snapshot, error) { return change.Read(f.main, f.web) }
func (f pfFiles) revision(a, b string) (string, error) {
	s, e := change.Project(a, b, f.main, f.web)
	return s.Revision, e
}
func (f pfFiles) guard(want string) error {
	state, err := f.read()
	if err != nil {
		return err
	}
	if want == "" || state.Revision != want {
		return gatectl.Errorf("the packet filter files were modified. Local changes are kept, check them on the console")
	}
	return nil
}
func writePrivate(path string, data []byte, mode os.FileMode) error {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, err = file.Write(data)
	if err == nil {
		err = file.Chmod(mode)
	}
	return errors.Join(err, file.Sync(), file.Close())
}
func (f pfFiles) staged(name string) (change.Snapshot, error) {
	return change.Read(f.path(name+"/pf.conf"), f.path(name+"/"+f.product()))
}

func (f pfFiles) prepare(base, next change.Snapshot) (pfPlan, error) {
	var p pfPlan
	p.Before = base.Revision
	m, err := os.Stat(f.main)
	if err != nil {
		return p, err
	}
	w, err := os.Stat(f.web)
	if err != nil {
		return p, err
	}
	for _, item := range []struct {
		name  string
		state change.Snapshot
		rev   *string
	}{
		{"original", base, &p.Original}, {"candidate", next, &p.Candidate},
	} {
		dir := f.path(item.name)
		staged, e := f.staged(item.name)
		if e != nil {
			return p, e
		}
		redirected, e := redirectInclude(item.state.Primary, f.include, filepath.Join(dir, f.product()))
		if e != nil {
			return p, e
		}
		if staged.Primary != redirected || staged.Related != item.state.Related {
			return p, gatectl.Errorf("the checked copy of the rules does not match")
		}
		*item.rev = staged.Revision
		for _, n := range []string{"pf.conf", f.product()} {
			file, e := os.OpenFile(filepath.Join(dir, n), os.O_RDWR, 0)
			if e != nil {
				return p, e
			}
			if e = errors.Join(file.Sync(), file.Close()); e != nil {
				return p, e
			}
		}
		if e = atomicfile.SyncDir(dir); e != nil {
			return p, e
		}
	}
	bridge, err := redirectInclude(base.Primary, f.include, f.path("original/"+f.product()))
	if err != nil {
		return p, err
	}
	for _, file := range []struct {
		name, text string
		mode       os.FileMode
	}{
		{"old.main", base.Primary, m.Mode()}, {"old.web", base.Related, w.Mode()},
		{"new.main", next.Primary, m.Mode()}, {"new.web", next.Related, w.Mode()},
		{"bridge", bridge, m.Mode()},
	} {
		if err = writePrivate(f.path(file.name), []byte(file.text), file.mode.Perm()); err != nil {
			return p, err
		}
	}
	for _, step := range []struct {
		a, b string
		rev  *string
	}{
		{f.path("bridge"), f.web, &p.Held}, {f.path("bridge"), f.path("new.web"), &p.Swapped},
		{f.path("new.main"), f.path("new.web"), &p.After},
		{f.path("bridge"), f.path("old.web"), &p.UndoWeb},
		{f.path("old.main"), f.web, &p.UndoMain},
		{f.path("old.main"), f.path("old.web"), &p.Restored},
	} {
		*step.rev, err = f.revision(step.a, step.b)
		if err != nil {
			return p, err
		}
	}
	if err = f.guard(p.Before); err != nil {
		return p, err
	}
	data, err := json.Marshal(p)
	if err != nil {
		return p, err
	}
	if err = writePrivate(f.path("pending"), data, 0600); err != nil {
		return p, err
	}
	return p, errors.Join(atomicfile.SyncDir(f.root), atomicfile.SyncDir(filepath.Dir(f.root)))
}

func (f pfFiles) plan() (pfPlan, error) {
	var p pfPlan
	path := f.path("pending")
	info, e := os.Lstat(path)
	if e != nil {
		return p, e
	}
	if !info.Mode().IsRegular() || info.Size() > 2048 {
		return p, gatectl.Errorf("invalid recovery plan")
	}
	data, e := os.ReadFile(path)
	if e != nil {
		return p, e
	}
	if e = json.Unmarshal(data, &p); e != nil {
		return p, e
	}
	for _, v := range []string{p.Before, p.Held, p.Swapped, p.After, p.UndoWeb, p.UndoMain, p.Restored, p.Original, p.Candidate} {
		if len(v) != 64 {
			return p, gatectl.Errorf("incomplete recovery plan")
		}
	}
	return p, nil
}

func (f pfFiles) verifyCopies(p pfPlan) error {
	current, e := f.plan()
	if e != nil {
		return e
	}
	if current != p {
		return gatectl.Errorf("the recovery plan was modified")
	}
	for name, rev := range map[string]string{"original": p.Original, "candidate": p.Candidate} {
		s, e := f.staged(name)
		if e != nil {
			return e
		}
		if s.Revision != rev {
			return gatectl.Errorf("%s: the copy of the rules was modified", name)
		}
	}
	return nil
}

// The hard link retains the precise staged identity across rename and retry.
// All paths are under root-owned directories on the same filesystem.
func (f pfFiles) install(p pfPlan, name, before, after string) error {
	if err := f.verifyCopies(p); err != nil {
		return err
	}
	src := f.path(name)
	dst, a, b := f.main, src, f.web
	if name == "new.web" || name == "old.web" {
		dst, a, b = f.web, f.main, src
	}
	projected, err := f.revision(a, b)
	if err != nil {
		return err
	}
	if projected != after {
		return gatectl.Errorf("stopped because of a local change")
	}
	temp, err := os.MkdirTemp(f.root, "move-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(temp)
	link := filepath.Join(temp, "copy")
	if err = os.Link(src, link); err != nil {
		return err
	}
	if err = f.guard(before); err != nil {
		return err
	}
	if err = os.Rename(link, dst); err != nil {
		return err
	}
	if err = atomicfile.SyncDir(filepath.Dir(dst)); err != nil {
		return err
	}
	return f.guard(after)
}

func (f pfFiles) persist(p pfPlan) error {
	if err := f.install(p, "bridge", p.Before, p.Held); err != nil {
		return err
	}
	if err := f.install(p, "new.web", p.Held, p.Swapped); err != nil {
		return err
	}
	return f.install(p, "new.main", p.Swapped, p.After)
}
func (f pfFiles) restore(p pfPlan) error {
	if err := f.verifyCopies(p); err != nil {
		return err
	}
	state, err := f.read()
	if err != nil {
		return err
	}
	switch state.Revision {
	case p.Before, p.Restored, p.UndoMain:
		return nil
	case p.Held:
		return f.install(p, "old.main", p.Held, p.UndoMain)
	case p.After, p.Swapped, p.UndoWeb:
		if rev, e := f.revision(f.path("old.main"), f.path("old.web")); e != nil || rev != p.Restored {
			return gatectl.Errorf("the saved files were modified, check them")
		}
		if state.Revision == p.After {
			if err = f.install(p, "bridge", p.After, p.Swapped); err != nil {
				return err
			}
		}
		if state.Revision != p.UndoWeb {
			if err = f.install(p, "old.web", p.Swapped, p.UndoWeb); err != nil {
				return err
			}
		}
		return f.install(p, "old.main", p.UndoWeb, p.Restored)
	default:
		return gatectl.Errorf("unknown state of the packet filter files. Local changes are kept, check them on the console")
	}
}
