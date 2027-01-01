//go:build openbsd

package update

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/fromix-de/gateos/internal/change"
	"github.com/fromix-de/gateos/internal/command"
	"github.com/fromix-de/gateos/internal/ctl/maintenance"
	"github.com/fromix-de/gateos/internal/ctl/syslog"
	"github.com/fromix-de/gateos/internal/ctl/sysset"
	"github.com/fromix-de/gateos/internal/ctl/webdir"
	"github.com/fromix-de/libgate/gatectl"
)

// Updates through the web interface. The product service may only put
// files into gatectl.ImportDir and run gatectl web. A check copies the
// files into the private directory stagedDir, verifies them and keeps the
// result as plan; the installation works on these copies only, in a
// detached worker, because a product update restarts the service that
// asked for it. The page follows the worker through the state file.

const (
	stateFile  = change.Dir + "/update-web.json"
	logFile    = change.Dir + "/update-web.log"
	jobLog     = change.Dir + "/update-job.log"
	gatectlBin = "/usr/local/sbin/gatectl"
	logTail    = 6 << 10
)

// webState is the state file: the state shown on the page and what the
// worker needs to know about the staged files.
type webState struct {
	gatectl.UpdateState
	PID    int                    `json:"pid,omitempty"`
	Staged *staged                `json:"staged,omitempty"`
	Task   *gatectl.UpdateRequest `json:"task,omitempty"` // of Job
}

// staged describes the checked files in stagedDir.
type staged struct {
	Archive string   `json:"archive,omitempty"` // product
	Version string   `json:"version,omitempty"` // product
	Stems   []string `json:"stems,omitempty"`   // packages to update
	Release string   `json:"release,omitempty"` // patches: "8.0"
	Machine string   `json:"machine,omitempty"` // patches: "amd64"
	Files   []string `json:"files,omitempty"`   // patches: files of the local mirror
}

// loadState reads the state. A damaged file only loses what the page shows.
func loadState() webState {
	var st webState
	if err := change.ReadJSON(stateFile, &st); err != nil {
		syslog.Logf("%v", err)
		return webState{}
	}
	return st
}

func (st webState) save() error {
	if err := os.MkdirAll(filepath.Dir(stateFile), 0700); err != nil {
		return err
	}
	return change.WriteJSON(stateFile, st)
}

// restorable returns the saved product installation while the update it
// belongs to is still installed. After another installation in between,
// going back would skip versions and is not offered.
func (st webState) restorable() *gatectl.UpdateRestore {
	if r := st.Restore; r != nil && r.Updated != "" && productVersion(r.Product) == r.Updated {
		return r
	}
	return nil
}

// saveRestore records the saved product installation; nil removes it.
func saveRestore(r *gatectl.UpdateRestore) error {
	st := loadState()
	st.Restore = r
	return st.save()
}

func alive(pid int) bool { return pid > 0 && syscall.Kill(pid, 0) == nil }

// active returns the installation, search or download that was started and
// has not reported its end, nil without one.
func (st webState) active() *gatectl.UpdateRun {
	for _, r := range []*gatectl.UpdateRun{st.Job, st.Run} {
		if r != nil && r.State == "running" {
			return r
		}
	}
	return nil
}

// running reports whether the worker of the active run has not ended; the
// process number is recorded right after the start.
func (st webState) running() bool {
	r := st.active()
	if r == nil {
		return false
	}
	if st.PID == 0 {
		return time.Since(r.Started) < time.Minute
	}
	return alive(st.PID)
}

// WebState reads the state for the page: the plan, the running or last
// run with the end of its output, the restorable product, the OpenBSD
// mirror and the uploaded files not yet checked.
func WebState() *gatectl.UpdateState {
	st := loadState()
	if st.active() != nil && !st.running() {
		st = endInterrupted()
	}
	out := st.UpdateState
	if out.Run != nil {
		run := *out.Run
		run.Log = tail(logFile, logTail)
		if boot, err := sysset.Booted(); err == nil {
			settleReboot(&run, boot)
		}
		out.Run = &run
	}
	out.Restore = st.restorable()
	out.Mirror = sysset.Mirror()
	proxy := sysset.Proxy()
	proxy.Password = ""
	out.Proxy = &proxy
	if entries, err := os.ReadDir(gatectl.ImportDir); err == nil {
		for _, e := range entries {
			out.Uploaded = append(out.Uploaded, e.Name())
		}
	}
	return &out
}

// endInterrupted records the end of a run whose worker is gone. Another
// process that holds the lock has the newer state: then the end is only
// shown.
func endInterrupted() webState {
	l, locked := lock()
	if locked == nil {
		defer l.Close()
	}
	st := loadState()
	if r := st.active(); r != nil && !st.running() {
		r.State, r.Error, r.Finished = "failed", gatectl.Textf("ended unexpectedly, check the log"), time.Now()
		if locked == nil {
			_ = st.save()
		}
	}
	return st
}

func tail(name string, n int64) string {
	text, _ := sysset.Tail(name, n)
	return clean(text, int(n))
}

// PrepareImport creates the import directory for the group of the
// calling product service.
func PrepareImport() error {
	gid, err := webdir.ServiceGroup()
	if err != nil {
		return err
	}
	return webdir.Ensure(gatectl.ImportDir, gid, 0770)
}

// WebDiscard removes the uploaded and the checked files.
func WebDiscard() error {
	l, err := lock()
	if err != nil {
		return err
	}
	defer l.Close()
	st := loadState()
	if st.running() {
		return gatectl.Errorf("an update is running")
	}
	st.Plan, st.Staged, st.Job, st.Task = nil, nil, nil, nil
	clearImport()
	return errors.Join(os.RemoveAll(stagedDir), st.save())
}

func clearImport() {
	entries, _ := os.ReadDir(gatectl.ImportDir)
	for _, e := range entries {
		_ = os.RemoveAll(filepath.Join(gatectl.ImportDir, e.Name()))
	}
}

// WebCheck examines the uploaded files and keeps the result as plan. A
// refused check leaves no plan.
func WebCheck() (*gatectl.UpdateState, error) {
	l, err := lock()
	if err != nil {
		return nil, err
	}
	defer l.Close()
	st := loadState()
	if st.running() {
		return nil, gatectl.Errorf("an update is running")
	}
	err = st.stage(runner{out: io.Discard, net: updateNet()}, gatectl.SourceUpload, func(r runner) (*gatectl.UpdatePlan, *staged, error) {
		defer clearImport()
		return checkUpload(r)
	})
	if err = errors.Join(err, st.save()); err != nil {
		return nil, err
	}
	return WebState(), nil
}

// stage empties stagedDir, lets check fill and verify it and keeps the
// result as plan in st, which the caller saves. A refused check leaves no
// plan and no files.
func (st *webState) stage(r runner, source string, check func(runner) (*gatectl.UpdatePlan, *staged, error)) error {
	st.Plan, st.Staged, st.Job, st.Task = nil, nil, nil, nil
	// The state file loses the plan before its files are gone, so that an
	// interruption leaves no plan without files.
	saved := loadState()
	saved.Plan, saved.Staged = nil, nil
	err := saved.save()
	if err == nil {
		err = errors.Join(os.RemoveAll(stagedDir), os.Mkdir(stagedDir, 0700))
	}
	if err == nil {
		st.Plan, st.Staged, err = check(r)
	}
	if err != nil {
		st.Plan, st.Staged = nil, nil
		_ = os.RemoveAll(stagedDir)
	} else {
		st.Plan.Source, st.Plan.Checked = source, time.Now()
	}
	return err
}

// takeUploads copies the uploaded files into stagedDir: regular files
// only, no links, together at most gatectl.MaxImport bytes. Copies, not
// moves: the service could still write to a file it opened.
func takeUploads() ([]string, error) {
	entries, err := os.ReadDir(gatectl.ImportDir)
	if err != nil {
		return nil, gatectl.Errorf("no files uploaded")
	}
	var names []string
	var total int64
	for _, e := range entries {
		if !gatectl.ValidImport(e.Name()) {
			return nil, gatectl.Errorf("file name %q is not permitted", e.Name())
		}
		n, err := copyUpload(e.Name(), gatectl.MaxImport-total)
		if err != nil {
			return nil, err
		}
		total += n
		names = append(names, e.Name())
	}
	return names, nil
}

func copyUpload(name string, limit int64) (int64, error) {
	in, err := os.OpenFile(filepath.Join(gatectl.ImportDir, name), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return 0, gatectl.Errorf("%s cannot be read", name)
	}
	defer in.Close()
	info, err := in.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Sys().(*syscall.Stat_t).Nlink != 1 {
		return 0, gatectl.Errorf("%s is not a regular file", name)
	}
	if info.Size() > limit {
		return 0, gatectl.Errorf("the uploaded files are too large")
	}
	out, err := os.OpenFile(filepath.Join(stagedDir, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return 0, err
	}
	n, err := io.Copy(out, io.LimitReader(in, limit+1))
	if err == nil && n > limit {
		err = gatectl.Errorf("the uploaded files are too large")
	}
	return n, errors.Join(err, out.Close())
}

func checkUpload(r runner) (*gatectl.UpdatePlan, *staged, error) {
	names, err := takeUploads()
	if err != nil {
		return nil, nil, err
	}
	u, err := classify(names)
	if err != nil {
		return nil, nil, err
	}
	switch u.kind {
	case gatectl.UpdateProduct:
		return checkProduct(r, u.archive)
	case gatectl.UpdateSystem:
		return checkPatches(u)
	default:
		return checkPackages(r, u)
	}
}

// checkProduct verifies the release in stagedDir.
func checkProduct(r runner, archive string) (*gatectl.UpdatePlan, *staged, error) {
	rel, bundle, version, err := verifyRelease(r, stagedDir, archive)
	if err != nil {
		return nil, nil, err
	}
	notes, err := releaseNotes(bundle)
	if err != nil {
		return nil, nil, err
	}
	plan := &gatectl.UpdatePlan{Kind: gatectl.UpdateProduct, Product: rel.product, From: productVersion(rel.product),
		To: version, Notes: notes, Key: filepath.Base(rel.key)}
	if notes == "" {
		plan.Warnings = append(plan.Warnings, gatectl.Textf("The release contains no release notes."))
	}
	return plan, &staged{Archive: archive, Version: version}, nil
}

func syspatchKey(rev string) string { return "/etc/signify/openbsd-" + rev + "-syspatch.pub" }

// listedPatches verifies the list of patches in stagedDir and returns those
// that are not installed and the checksums of all.
func listedPatches(rev string) ([]string, map[string]string, error) {
	list, err := signedMessage(syspatchKey(rev), filepath.Join(stagedDir, "SHA256.sig"))
	if err != nil {
		return nil, nil, gatectl.Errorf("invalid signature of the system patches: %w", err)
	}
	installed, err := command.Run(queryTime, "/usr/sbin/syspatch", "-l")
	if err != nil {
		return nil, nil, err
	}
	sums := sha256List(list)
	missing := missingPatches(sums, rev, patchIDs(installed))
	if len(missing) == 0 {
		return nil, nil, gatectl.Errorf("all system patches of this list are already installed")
	}
	return missing, sums, nil
}

// checkPatches verifies uploaded binary patches: the signed list of the
// release, the checksum and architecture of each file and that every
// patch that is not installed is present. That includes those of sets that
// are not installed: syspatch looks into each file to find out, and a
// missing one makes it stop with status 1 and without a message.
func checkPatches(u upload) (*gatectl.UpdatePlan, *staged, error) {
	rel, machine, err := osRelease()
	if err != nil {
		return nil, nil, err
	}
	rev := strings.ReplaceAll(rel, ".", "")
	if u.release != rev {
		return nil, nil, gatectl.Errorf("the system patches are for OpenBSD %s.%s, installed is %s", u.release[:1], u.release[1:], rel)
	}
	missing, sums, err := listedPatches(rev)
	if err != nil {
		return nil, nil, err
	}
	var absent []string
	plan := &gatectl.UpdatePlan{Kind: gatectl.UpdateSystem, Key: filepath.Base(syspatchKey(rev))}
	stg := &staged{Release: rel, Machine: machine, Files: []string{"SHA256.sig"}}
	for _, id := range missing {
		file, ok := u.patches[id]
		if !ok {
			absent = append(absent, id)
			continue
		}
		applies, err := checkPatchFile(file, sums[file], machine)
		if err != nil {
			return nil, nil, err
		}
		stg.Files = append(stg.Files, file)
		if !applies {
			plan.Warnings = append(plan.Warnings, gatectl.Textf("%s belongs to a set that is not installed and is skipped", id))
			continue
		}
		item := gatectl.UpdateItem{Kind: gatectl.UpdateSystem, Name: id}
		if info, err := os.Stat(filepath.Join(stagedDir, file)); err == nil {
			item.Size = info.Size()
		}
		if e, ok := u.errata[id]; ok {
			if text, err := signedMessage(baseKey(rel), filepath.Join(stagedDir, e)); err == nil {
				describePatch(&item, text)
			} else {
				plan.Warnings = append(plan.Warnings, gatectl.Textf("description %s cannot be verified and is not shown", e))
			}
		}
		plan.Items = append(plan.Items, item)
	}
	if len(absent) > 0 {
		return nil, nil, gatectl.Errorf("patches %s are missing; upload all files of the directory syspatch/%s/%s of the mirror",
			strings.Join(absent, ", "), rel, machine)
	}
	for id := range u.patches {
		if !slices.Contains(missing, id) {
			plan.Warnings = append(plan.Warnings, gatectl.Textf("%s is already installed and is skipped", id))
		}
	}
	sortTexts(plan.Warnings)
	fitNotes(plan.Items, rel)
	return plan, stg, nil
}

// checkPatchFile checks the checksum and the architecture of a binary
// patch and reports whether it applies to this system.
func checkPatchFile(file, sum, machine string) (bool, error) {
	f, err := os.Open(filepath.Join(stagedDir, file))
	if err != nil {
		return false, err
	}
	defer f.Close()
	h := sha256.New()
	if _, err = io.Copy(h, f); err != nil {
		return false, err
	}
	if hex.EncodeToString(h.Sum(nil)) != sum {
		return false, gatectl.Errorf("the checksum of %s does not match the signed list", file)
	}
	if _, err = f.Seek(0, io.SeekStart); err != nil {
		return false, err
	}
	return checkArch(f, machine, func(p string) bool {
		info, err := os.Stat(p)
		return err == nil && info.Mode().IsRegular()
	})
}

// signedMessage verifies a file with an embedded signify signature and
// returns the signed text.
func signedMessage(key, file string) (string, error) {
	if !exists(key) {
		return "", gatectl.Errorf("key %s is missing", key)
	}
	cmd := command.Detached("/usr/bin/signify", "-V", "-e", "-q", "-p", key, "-x", file, "-m", "-")
	var out, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &command.LimitWriter{W: &out, Left: 1 << 20}, &stderr
	if err := cmd.Run(); err != nil {
		return "", gatectl.Errorf("signature of %s not valid: %w %s", filepath.Base(file), err, clean(stderr.String(), 200))
	}
	return out.String(), nil
}

// checkPackages lets pkg_add check the uploaded packages without
// installing them: signature, architecture and dependencies.
func checkPackages(r runner, u upload) (*gatectl.UpdatePlan, *staged, error) {
	list, err := command.Run(queryTime, "/usr/sbin/pkg_info", "-q")
	if err != nil {
		return nil, nil, err
	}
	installed := map[string]bool{}
	for _, s := range installedStems(list) {
		installed[s] = true
	}
	plan := &gatectl.UpdatePlan{Kind: gatectl.UpdatePackages}
	var stems []string
	for stem := range u.pkgs {
		if installed[stem] {
			stems = append(stems, stem)
		} else {
			plan.Warnings = append(plan.Warnings, gatectl.Textf("%s is not installed and only serves as a dependency", stem))
		}
	}
	if len(stems) == 0 {
		return nil, nil, gatectl.Errorf("none of the packages is installed")
	}
	sort.Strings(stems)
	sortTexts(plan.Warnings)
	out, err := r.query(false, []string{"PKG_PATH=" + stagedDir + "/"}, "/usr/sbin/pkg_add", append([]string{"-Iun"}, stems...)...)
	notes, err := pkgOutcome(out, err)
	if err != nil {
		return nil, nil, gatectl.Errorf("pkg_add rejects the packages: %s", clean(lastLines(out, 8), 1500))
	}
	plan.Warnings = append(plan.Warnings, notes...)
	if plan.Items, err = pkgUpdates(out); err != nil {
		return nil, nil, err
	}
	if len(plan.Items) == 0 {
		return nil, nil, gatectl.Errorf("the packages are not newer than the installed ones")
	}
	for i := range plan.Items {
		item := &plan.Items[i]
		describeInstalled(item)
		f, err := os.Open(filepath.Join(stagedDir, u.pkgs[item.Name]))
		if err != nil {
			continue
		}
		if info, err := f.Stat(); err == nil {
			item.Size = info.Size()
		}
		item.Date = signedDate(f)
		f.Close()
	}
	return plan, &staged{Stems: stems}, nil
}

func lastLines(s string, n int) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}

// WebStart starts the installation of the checked plan.
func WebStart() error {
	return startRun(func(st webState) (*gatectl.UpdateRun, error) {
		if st.Plan == nil {
			return nil, gatectl.Errorf("there is no checked update")
		}
		return &gatectl.UpdateRun{Kind: st.Plan.Kind, Summary: summary(st.Plan)}, nil
	})
}

// WebRestore starts the restore of the product before its last update.
func WebRestore() error {
	return startRun(func(st webState) (*gatectl.UpdateRun, error) {
		r := st.restorable()
		if r == nil {
			return nil, gatectl.Errorf("there is no saved installation to go back to")
		}
		return &gatectl.UpdateRun{Kind: "restore", Summary: gatectl.Textf("restore %s %s", r.Product, r.Version)}, nil
	})
}

// startRun starts the change that choose finds in the state.
func startRun(choose func(webState) (*gatectl.UpdateRun, error)) error {
	return start(logFile, func(st *webState) (*gatectl.UpdateRun, error) {
		if err := maintenance.Check(); err != nil {
			return nil, err
		}
		run, err := choose(*st)
		st.Run, st.Job, st.Task = run, nil, nil
		return run, err
	})
}

func summary(p *gatectl.UpdatePlan) gatectl.Text {
	switch p.Kind {
	case gatectl.UpdateProduct:
		return gatectl.Textf("replace %s %s by %s", p.Product, p.From, p.To)
	case gatectl.UpdateSystem:
		return gatectl.Textf("install %d system patches", len(p.Items))
	}
	if len(p.Items) == 1 {
		return gatectl.Textf("update package %s", p.Items[0].Name)
	}
	return gatectl.Textf("update %d packages", len(p.Items))
}

// start records a run with its log file and launches the detached worker.
// prepare puts the run into the state, which nobody else changes meanwhile.
func start(logName string, prepare func(*webState) (*gatectl.UpdateRun, error)) error {
	// The lock refuses while another run holds it, and it keeps a second
	// start from passing the check before this one is recorded.
	l, err := lock()
	if err != nil {
		return err
	}
	defer l.Close()
	st := loadState()
	if st.running() {
		return gatectl.Errorf("an update is already running")
	}
	run, err := prepare(&st)
	if err != nil {
		return err
	}
	log, err := os.OpenFile(logName, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer log.Close()
	run.State, run.Started, st.PID = "running", time.Now(), 0
	if err = st.save(); err != nil {
		return err
	}
	cmd := command.Detached(gatectlBin, "_update")
	cmd.Stdout, cmd.Stderr = log, log
	l.Close() // the worker takes it
	if err = cmd.Start(); err != nil {
		run.State, run.Error, run.Finished = "failed", gatectl.TextOf(err), time.Now()
		_ = st.save()
		return err
	}
	// The worker records its process number itself: from here on the state
	// file belongs to it.
	return cmd.Process.Release()
}

// webWorker carries out the run the state file describes; l is the
// update lock.
func webWorker(l *os.File) (err error) {
	st := loadState()
	if st.active() == nil {
		return gatectl.Errorf("no job")
	}
	st.PID = os.Getpid()
	_ = st.save()
	r := runner{out: os.Stdout, net: updateNet(), step: func(s gatectl.Text) {
		cur := loadState()
		if a := cur.active(); a != nil {
			a.Step = s
			_ = cur.save()
		}
	}}
	if st.active() == st.Job {
		return webJob(r, st)
	}
	run := *st.Run
	if run.Kind != "restore" && st.Plan == nil {
		return gatectl.Errorf("there is no checked update")
	}
	dir, werr := workDir()
	if werr == nil {
		_ = record(dir, "before.txt", inventory())
	}
	defer func() {
		cur := loadState()
		if werr == nil {
			_ = record(dir, "after.txt", inventory())
		}
		run.Step, run.Finished, run.State = gatectl.Text{}, time.Now(), "done"
		if err != nil {
			run.State, run.Error = "failed", gatectl.TextOf(err)
		}
		var done []string
		if err == nil && run.Kind == gatectl.UpdatePackages {
			done = st.Staged.Stems
		}
		settle(cur.Latest, done) // also after a failure: part of it may be installed
		if run.Kind != "restore" {
			cur.Plan, cur.Staged = nil, nil
			_ = os.RemoveAll(stagedDir)
		}
		cur.Run = &run
		_ = cur.save()
		syslog.Logf("update through the web interface: %s: %s %s", run.Summary, run.State, run.Error)
	}()
	m, err := maintenance.Lock()
	if err != nil {
		return err
	}
	defer m.Close()
	switch run.Kind {
	case "restore":
		if st.Restore == nil {
			return gatectl.Errorf("there is no saved installation to go back to")
		}
		if err = restoreProduct(r, st.Restore.Product, st.Restore.Backup, ""); err != nil {
			return err
		}
		return saveRestore(nil)
	case gatectl.UpdateProduct:
		return workProduct(r, st, &run)
	case gatectl.UpdateSystem:
		return workPatches(r, st, &run)
	case gatectl.UpdatePackages:
		if st.Staged == nil || len(st.Staged.Stems) == 0 {
			return gatectl.Errorf("there are no checked files")
		}
		_, err = installPackages(r, stagedDir, st.Staged.Stems)
		return err
	}
	return gatectl.Errorf("unknown job")
}

func workProduct(r runner, st webState, run *gatectl.UpdateRun) error {
	if st.Staged == nil || st.Staged.Archive == "" {
		return gatectl.Errorf("there are no checked files")
	}
	// Verified again: the plan may be older than a key or product change.
	rel, bundle, version, err := verifyRelease(r, stagedDir, st.Staged.Archive)
	if err != nil {
		return err
	}
	if version != st.Staged.Version {
		return gatectl.Errorf("the version differs from the check")
	}
	restore, restored, err := installProduct(r, rel, bundle, version)
	run.Restored = restored
	if err != nil {
		return err
	}
	if restore != nil {
		return saveRestore(restore)
	}
	return nil
}

func workPatches(r runner, st webState, run *gatectl.UpdateRun) error {
	if st.Staged == nil || len(st.Staged.Files) == 0 {
		return gatectl.Errorf("there are no checked files")
	}
	if err := useMirror(st.Staged); err != nil {
		return err
	}
	_, reboot, err := installPatches(r, false)
	run.Reboot = reboot
	return errors.Join(err, recoverMirror())
}

// useMirror places the checked patches in a local mirror that syspatch
// reads instead of the one in /etc/installurl. The original file is kept
// in sysset.SavedMirror; recoverMirror puts it back, also after an interruption.
func useMirror(s *staged) error {
	dir := filepath.Join(mirrorRoot, "syspatch", s.Release, s.Machine)
	if err := os.RemoveAll(mirrorRoot); err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	for _, d := range []string{mirrorRoot, filepath.Join(mirrorRoot, "syspatch"), filepath.Dir(dir), dir} {
		if err := os.Chmod(d, 0755); err != nil {
			return err
		}
	}
	for _, f := range s.Files {
		dst := filepath.Join(dir, f)
		if err := errors.Join(os.Rename(filepath.Join(stagedDir, f), dst), os.Chmod(dst, 0644)); err != nil {
			return err
		}
	}
	old, err := os.ReadFile(installURL)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err = change.WriteFile(sysset.SavedMirror, old, 0600); err != nil {
		return err
	}
	return change.WriteFile(installURL, []byte("file://"+mirrorRoot+"\n"), 0644)
}

func recoverMirror() error {
	old, err := os.ReadFile(sysset.SavedMirror)
	if errors.Is(err, os.ErrNotExist) {
		return os.RemoveAll(mirrorRoot)
	}
	if err != nil {
		return err
	}
	if len(old) == 0 {
		err = os.Remove(installURL)
		if errors.Is(err, os.ErrNotExist) {
			err = nil
		}
	} else {
		err = change.WriteFile(installURL, old, 0644)
	}
	if err != nil {
		return err
	}
	return errors.Join(os.Remove(sysset.SavedMirror), os.RemoveAll(mirrorRoot))
}

func sortTexts(list []gatectl.Text) {
	sort.Slice(list, func(i, j int) bool { return list[i].String() < list[j].String() })
}
