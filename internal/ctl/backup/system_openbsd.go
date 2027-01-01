//go:build openbsd

package backup

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/fromix-de/gateos/internal/change"
	"github.com/fromix-de/gateos/internal/command"
	"github.com/fromix-de/gateos/internal/ctl/console"
	"github.com/fromix-de/gateos/internal/ctl/maintenance"
	"github.com/fromix-de/gateos/internal/ctl/netcfg"
	"github.com/fromix-de/gateos/internal/ctl/offsite"
	"github.com/fromix-de/gateos/internal/ctl/startup"
	"github.com/fromix-de/gateos/internal/profile"
	"github.com/fromix-de/gateos/internal/sysbackup"
	"github.com/fromix-de/libgate/atomicfile"
	"github.com/fromix-de/libgate/gatectl"
)

const (
	stageRoot = "/var/db/gateos-restore"
	extraList = "/etc/gateos/backup.extra"
	// ownersFile in the stage records the changed owners for the way back.
	ownersFile = "owners.json"
)

// installed returns the product of the system; ok is false without one. Its
// data is captured while its service is stopped, so the database is
// consistent. During a restore all its services are stopped, so nothing
// writes restored files.
func installed() (p profile.Profile, ok bool) {
	p, err := profile.Installed()
	if err != nil || !p.HasProduct() {
		return p, false
	}
	_, err = os.Stat("/etc/rc.d/" + p.Name)
	return p, err == nil
}

// productServices are the services stopped during a restore.
func productServices() []string {
	p, _ := installed()
	return p.Services()
}

func components() []sysbackup.Component {
	c := []sysbackup.Component{
		{Path: "/etc", Purpose: "system, accounts, SSH, packet filter, network, roles, product", Required: true},
		{Path: "/var/unbound/etc", Purpose: "resolver", Required: true},
		{Path: "/var/cron/tabs", Purpose: "scheduled jobs"},
		{Path: "/root/.ssh", Purpose: "SSH keys of root"},
	}
	homes, _ := filepath.Glob("/home/*/.ssh")
	for _, h := range homes {
		c = append(c, sysbackup.Component{Path: h, Purpose: "SSH keys"})
	}
	if p, ok := installed(); ok {
		c = append(c, sysbackup.Component{Path: p.Data(), Purpose: "data of " + p.Name, Required: true})
	}
	// Local additions: one absolute path per line, # starts a comment.
	if data, err := os.ReadFile(extraList); err == nil {
		for line := range strings.SplitSeq(string(data), "\n") {
			line, _, _ = strings.Cut(line, "#")
			if line = strings.TrimSpace(line); line != "" {
				c = append(c, sysbackup.Component{Path: line, Purpose: "local addition", Required: true})
			}
		}
	}
	return c
}

func currentSystem() (system, error) {
	var s system
	var err error
	if s.Release, err = command.Output(time.Minute, "/usr/bin/uname", "-r"); err != nil {
		return s, err
	}
	if s.Machine, err = command.Output(time.Minute, "/usr/bin/uname", "-m"); err != nil {
		return s, err
	}
	pkgs, err := command.Output(time.Minute, "/usr/sbin/pkg_info", "-q")
	if err != nil {
		return s, err
	}
	if pkgs != "" {
		s.Packages = strings.Split(pkgs, "\n")
		sort.Strings(s.Packages)
	}
	s.Products = map[string]string{}
	if p, ok := installed(); ok {
		if s.Products[p.Name], err = command.Output(time.Minute, p.Program(), "-version"); err != nil {
			return s, err
		}
	}
	cards, err := net.Interfaces()
	if err != nil {
		return s, err
	}
	for _, c := range cards {
		if len(c.HardwareAddr) == 6 && !strings.HasPrefix(c.Name, "carp") {
			s.Interfaces = append(s.Interfaces, sysbackup.Interface{Name: c.Name, Lladdr: c.HardwareAddr.String()})
		}
	}
	return s, nil
}

// roles reads the cards of the roles.
func roles(root string) map[string]string {
	read := func(path string) string {
		data, _ := os.ReadFile(path)
		return string(data)
	}
	var installed []string
	files, _ := filepath.Glob(filepath.Join(root, "etc/gateos/*.conf"))
	for _, f := range files {
		installed = append(installed, read(f))
	}
	hostnames := map[string]string{}
	files, _ = filepath.Glob(filepath.Join(root, "etc/hostname.*"))
	for _, f := range files {
		hostnames[strings.TrimPrefix(filepath.Base(f), "hostname.")] = read(f)
	}
	return cardRoles(read(filepath.Join(root, "etc/gateos/roles")), installed, hostnames)
}

func owner(info fs.FileInfo) (int, int) {
	st := info.Sys().(*syscall.Stat_t)
	return int(st.Uid), int(st.Gid)
}

// accounts reads the accounts below root.
func accounts(root string) (a sysbackup.Accounts, err error) {
	users, err := os.ReadFile(stagedPath(root, "/etc/master.passwd"))
	if err != nil {
		return a, err
	}
	groups, err := os.ReadFile(stagedPath(root, "/etc/group"))
	return sysbackup.Accounts{Users: sysbackup.ParseIDs(string(users)), Groups: sysbackup.ParseIDs(string(groups))}, err
}

// mntLocal is MNT_LOCAL of mount(2).
const mntLocal = 0x1000

// ownDirectory reports whether the owners below a directory follow the
// accounts of this system. Devices are set at every start, file systems of
// other machines have their own accounts.
func ownDirectory() func(string, fs.FileInfo) bool {
	local := map[int32]bool{}
	return func(p string, info fs.FileInfo) bool {
		if p == "/dev" || p == stageRoot {
			return false
		}
		dev := info.Sys().(*syscall.Stat_t).Dev
		ok, known := local[dev]
		if !known {
			var st syscall.Statfs_t
			ok = syscall.Statfs(p, &st) == nil && st.F_flags&mntLocal != 0
			local[dev] = ok
		}
		return ok
	}
}

// moveOwners gives everything outside skip to the numbers its owners have
// after the change from before to after.
func moveOwners(before, after sysbackup.Accounts, skip map[string]bool) ([]sysbackup.Move, error) {
	return sysbackup.Moves("/", before, after, skip, ownDirectory(), owner)
}

func applyMoves(moves []sysbackup.Move) error {
	return sysbackup.ApplyMoves(moves, owner, os.Lchown, atomicfile.SyncDir)
}

// stop stops an installed, running service and reports whether it ran.
func stop(service string) (bool, error) {
	if _, err := os.Stat("/etc/rc.d/" + service); err != nil {
		return false, nil
	}
	if _, err := command.Output(time.Minute, "/usr/sbin/rcctl", "check", service); err != nil {
		return false, nil
	}
	_, err := command.Output(time.Minute, "/usr/sbin/rcctl", "stop", service)
	return err == nil, err
}

func lock() (*os.File, error) {
	if err := os.MkdirAll(stageRoot, 0700); err != nil {
		return nil, err
	}
	info, err := os.Lstat(stageRoot)
	if err != nil {
		return nil, err
	}
	if st := info.Sys().(*syscall.Stat_t); !info.IsDir() || st.Uid != 0 || info.Mode().Perm() != 0700 {
		return nil, gatectl.Errorf("unsafe permissions of %s", stageRoot)
	}
	f, err := os.Open(stageRoot)
	if err != nil {
		return nil, err
	}
	return f, change.Lock(f, 0, gatectl.Errorf("a backup or restore is already running"))
}

func systemCommand(args []string, dry bool) error {
	if os.Geteuid() != 0 {
		return gatectl.Errorf("only root may do this")
	}
	l, err := lock()
	if err != nil {
		return err
	}
	defer l.Close()
	switch {
	case len(args) == 2 && args[0] == "create":
		pass, err := passphrase(true)
		if err != nil {
			return err
		}
		return create(args[1], withPassphrase(pass), os.Stdout)
	case len(args) == 1 && args[0] == "send":
		if err = offsite.Transfer(forServer); err != nil {
			return err
		}
		console.Detail("stored", "see gatectl show backup")
		return nil
	case len(args) >= 2 && args[0] == "restore":
		o, err := parseRestore(args[1:])
		if err != nil {
			return err
		}
		return restore(o, dry)
	case len(args) == 1 && args[0] == "rollback":
		return rollback()
	}
	return console.UsageError(Usage)
}

// sealing encrypts what is written into w.
type sealing func(w io.Writer) (io.WriteCloser, error)

func withPassphrase(pass []byte) sealing {
	return func(w io.Writer) (io.WriteCloser, error) { return sysbackup.Seal(w, pass) }
}

// forServer creates the backup that offsite transfers.
func forServer(file string, to sysbackup.Recipient) error {
	return create(file, func(w io.Writer) (io.WriteCloser, error) { return sysbackup.SealFor(w, to) }, io.Discard)
}

// reserve is the space a backup leaves free: a full /var would stop the
// product and the system log.
const reserve = 256 << 20

// room refuses a backup that does not fit into the file system of dir.
func room(dir string, parts []sysbackup.Component) error {
	var need int64
	for _, c := range parts {
		err := filepath.WalkDir(c.Path, func(_ string, d fs.DirEntry, err error) error {
			if err == nil && d.Type().IsRegular() {
				var info fs.FileInfo
				if info, err = d.Info(); err == nil {
					need += info.Size() + 1024 // header and padding of tar
				}
			}
			if errors.Is(err, fs.ErrNotExist) {
				return nil // optional, or removed meanwhile
			}
			return err
		})
		if err != nil {
			return err
		}
	}
	var disk syscall.Statfs_t
	if err := syscall.Statfs(dir, &disk); err != nil {
		return err
	}
	if free := disk.F_bavail * int64(disk.F_bsize); free < need+reserve {
		return gatectl.Errorf("not enough space in %s: the backup needs up to %d MB, %d MB are free and %d MB have to stay free", dir, need>>20, free>>20, reserve>>20)
	}
	return nil
}

// create writes a backup of this system. Nothing may stop it between the stop
// and the start of the product. A report nobody reads any more spoils no
// complete backup.
func create(file string, seal sealing, report io.Writer) (err error) {
	report = command.TryWriter{W: report}
	end, err := maintenance.Begin()
	if err != nil {
		return err
	}
	defer end()
	cur, err := currentSystem()
	if err != nil {
		return err
	}
	host, _ := os.Hostname()
	m := &sysbackup.Manifest{Format: sysbackup.FormatVersion, Created: time.Now().UTC(), Host: host,
		Release: cur.Release, Machine: cur.Machine, Packages: cur.Packages, Products: cur.Products}
	r := roles("/")
	for _, i := range cur.Interfaces {
		i.Role = r[i.Name]
		m.Interfaces = append(m.Interfaces, i)
	}
	abs, err := filepath.Abs(file)
	if err != nil {
		return err
	}
	parts := components()
	for _, c := range parts {
		if abs == c.Path || strings.HasPrefix(abs, c.Path+"/") {
			return gatectl.Errorf("the target file is inside %s, which is part of the backup", c.Path)
		}
	}
	if err = room(filepath.Dir(abs), parts); err != nil {
		return err
	}
	out, err := os.OpenFile(file, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	kept := false // an incomplete backup stays for inspection
	defer func() {
		err = errors.Join(err, out.Close())
		if err != nil && !kept {
			_ = os.Remove(file)
		}
	}()
	sealed, err := seal(out)
	if err != nil {
		return err
	}
	w := sysbackup.NewWriter(sealed, m, owner)
	// Product data is captured with the service stopped and restarted
	// afterwards. Its other services keep running.
	for _, c := range parts {
		p, ok := installed()
		running := false
		if ok && p.Data() == c.Path {
			if running, err = stop(p.Name); err != nil {
				return err
			}
		}
		err = w.AddTree(c, []string{stageRoot})
		if running {
			_, e := command.Output(time.Minute, "/usr/sbin/rcctl", "start", p.Name)
			err = errors.Join(err, e)
		}
		if err != nil {
			return err
		}
	}
	if err = w.Close(); err != nil {
		return err
	}
	if err = sealed.Close(); err != nil {
		return err
	}
	if err = out.Sync(); err != nil {
		return err
	}
	if err = summary(report, *m); err != nil {
		return err
	}
	if missing := m.Complete(); len(missing) > 0 {
		kept = true
		return gatectl.Errorf("incomplete backup, missing: %s. The file is not a complete backup", strings.Join(missing, ", "))
	}
	fmt.Fprintln(report)
	console.Fdetail(report, "saved", file)
	console.Fdetail(report, "note", "keep the file away from this system and the passphrase in another place")
	console.Fdetail(report, "to check it", "gatectl backup verify "+file)
	return nil
}

func restore(o restoreOptions, dry bool) (err error) {
	started := time.Now()
	f, err := os.Open(o.file)
	if err != nil {
		return err
	}
	defer f.Close()
	pass, err := passphrase(false)
	if err != nil {
		return err
	}
	plain, _, err := sysbackup.Open(f, pass)
	if err != nil {
		return err
	}
	stage := filepath.Join(stageRoot, time.Now().UTC().Format("20060102-150405"))
	if err = os.Mkdir(stage, 0700); err != nil {
		return err
	}
	keep := false
	defer func() {
		if !keep {
			err = errors.Join(err, os.RemoveAll(stage))
		}
	}()
	files := filepath.Join(stage, "files")
	m, err := sysbackup.Extract(plain, files)
	if err != nil {
		return err
	}
	if err = summary(os.Stdout, m); err != nil {
		return err
	}
	fmt.Println()
	cur, err := currentSystem()
	if err != nil {
		return err
	}
	blocking, warnings := compatibility(m, cur, o.mapping)
	for _, w := range warnings {
		console.Detail("warning", w)
	}
	if len(blocking) > 0 {
		return gatectl.Errorf("restore not possible:\n  %s", strings.Join(blocking, "\n  "))
	}
	original := sysbackup.Paths(m)
	report, err := sysbackup.Remap(files, &m, o.mapping, rewritten)
	if err != nil {
		return err
	}
	for _, line := range report {
		console.Detail("renamed", strings.Split(line, "\n")...)
	}
	changes, err := sysbackup.Plan(files, original, m)
	if err != nil {
		return err
	}
	for i, c := range changes {
		if aggrFile.MatchString(c.Path) && c.Type == sysbackup.TypeFile {
			own, err := changes[i].Edit(func(text string) string { return ownAddress(text, netcfg.CardAddress) })
			if err != nil {
				return err
			}
			if own {
				console.Detail("adapted", c.Path+": MAC address of this machine")
			}
		}
	}
	changes, left := withoutDevice(changes)
	if len(left) > 0 {
		console.Detail("kept", append(left, "(bound to this machine)")...)
	}
	var dropped []string // keys of this system, replaced with -k
	if o.rekey {
		changes = withoutIdentity(changes)
		if dropped, err = identityFiles("/"); err != nil {
			return err
		}
		console.Detail("new identity", "SSH host keys and web certificate of this system and of the backup are replaced",
			"the new ones are in use after the reboot", "replace the inspection CA in the web interface")
	}
	if err = accessReview(os.Stdout, files, m); err != nil {
		return err
	}
	before, err := accounts("/")
	if err != nil {
		return err
	}
	after, err := accounts(files)
	if err != nil {
		return err
	}
	if lines := sysbackup.Renumbered(before, after); len(lines) > 0 {
		console.Detail("owners", append(lines, "(files outside the backup follow the accounts)")...)
	}
	passwd, err := os.ReadFile(stagedPath(files, "/etc/master.passwd"))
	if err != nil {
		return err
	}
	changes = sysbackup.MissingHomes("/", string(passwd), changes)
	staged := roles(files)
	for _, c := range changes {
		if strings.HasPrefix(c.Path, "/etc/hostname.") && slices.Contains(strings.Fields(staged[strings.TrimPrefix(c.Path, "/etc/hostname.")]), "MGMT") {
			if data, e := os.ReadFile(c.Source); e == nil {
				console.Detail("management", append([]string{c.Path}, strings.Split(strings.TrimSpace(string(data)), "\n")...)...)
			}
		}
	}
	console.Detail("change", fmt.Sprintf("%d objects will be overwritten", len(changes)))
	console.Detail("services", "those of the product are stopped")
	if dry {
		console.Detail("result", "checked only, nothing was changed")
		return nil
	}
	if err = console.Ask("Restore?"); err != nil {
		return err
	}
	end, err := maintenance.Begin()
	if err != nil {
		return err
	}
	defer end()
	keep = true
	var stopped []string
	unchanged := func(err error) error {
		keep = false
		for _, s := range stopped {
			_, e := command.Output(time.Minute, "/usr/sbin/rcctl", "start", s)
			err = errors.Join(err, e)
		}
		return err
	}
	for _, s := range productServices() {
		ran, e := stop(s)
		if e != nil {
			return unchanged(e)
		}
		if ran {
			stopped = append(stopped, s)
		}
	}
	previous := filepath.Join(stage, "previous.tar")
	if err = sysbackup.SavePrevious(previous, "", append(slices.Clone(changes), asChanges(dropped)...), owner); err != nil {
		return unchanged(gatectl.Errorf("the previous state could not be saved, nothing was changed: %w", err))
	}
	skip := map[string]bool{}
	for _, c := range changes {
		skip[c.Path] = true
	}
	moves, err := moveOwners(before, after, skip)
	if err == nil {
		err = sysbackup.SaveMoves(filepath.Join(stage, ownersFile), moves)
	}
	if err != nil {
		return unchanged(gatectl.Errorf("the owners of the files could not be determined, nothing was changed: %w", err))
	}
	err = sysbackup.Install("/", changes, os.Chown)
	if err == nil {
		err = applyMoves(moves)
	}
	if err == nil && o.rekey {
		err = dropIdentity(dropped)
	}
	if err != nil {
		back := rollbackStage(stage)
		return errors.Join(gatectl.Errorf("restore aborted: %w", err), back)
	}
	_, err = command.Output(time.Minute, "/usr/sbin/pwd_mkdb", "-p", "/etc/master.passwd")
	if err = change.SyncAccounts(err); err != nil {
		return err
	}
	// The backup may hold another rc.local.
	if err = startup.Install(); err != nil {
		return err
	}
	if err = os.WriteFile(filepath.Join(stage, "installed"), []byte(o.file+"\n"), 0600); err != nil {
		return err
	}
	if err = change.SyncChanged(started, "/etc", "/root", "/home", "/var/db", "/var/cron", "/var/unbound/etc"); err != nil {
		return err
	}
	console.Detail("restored", o.file)
	console.Detail("next", "reboot", "check management access, packet filter, product and certificates", "remove temporary access of the installation")
	console.Detail("to go back", "gatectl backup rollback")
	return nil
}

// dropIdentity removes the keys this system had until now and creates new SSH
// host keys at once, so that new SSH connections work before the reboot. The
// product creates its web certificate at the next start.
func dropIdentity(paths []string) error {
	for _, p := range paths {
		if err := os.Remove(p); err != nil {
			return err
		}
	}
	_, err := command.Output(time.Minute, "/usr/bin/ssh-keygen", "-A")
	return err
}

func latestStage() (string, error) {
	dirs, err := filepath.Glob(filepath.Join(stageRoot, "*", "previous.tar"))
	if err != nil || len(dirs) == 0 {
		return "", gatectl.Errorf("there is no saved state to go back to")
	}
	sort.Strings(dirs)
	return filepath.Dir(dirs[len(dirs)-1]), nil
}

// undoMoves gives back what the restore gave to other numbers, and moves what
// was created since then. The paths in restored are right already.
func undoMoves(moves []sysbackup.Move, before sysbackup.Accounts, restored []string) error {
	after, err := accounts("/")
	if err != nil {
		return err
	}
	skip := map[string]bool{}
	for _, p := range restored {
		skip[p] = true
	}
	for _, m := range moves {
		skip[m.Path] = true
	}
	later, err := moveOwners(before, after, skip)
	if err != nil {
		return err
	}
	return applyMoves(append(sysbackup.Reverse(moves), later...))
}

func rollbackStage(stage string) error {
	dir := filepath.Join(stage, "rollback")
	if err := os.RemoveAll(dir); err != nil {
		return err
	}
	moves, err := sysbackup.LoadMoves(filepath.Join(stage, ownersFile))
	if err != nil {
		return err
	}
	before, err := accounts("/")
	if err != nil {
		return err
	}
	restored, err := sysbackup.Rollback(filepath.Join(stage, "previous.tar"), dir, "/", os.Chown)
	if err == nil {
		err = undoMoves(moves, before, restored)
	}
	if err != nil {
		return gatectl.Errorf("the previous state was not completely restored, %s is kept: %w", stage, err)
	}
	_, err = command.Output(time.Minute, "/usr/sbin/pwd_mkdb", "-p", "/etc/master.passwd")
	if err = change.SyncAccounts(err); err != nil {
		return err
	}
	return os.Rename(filepath.Join(stage, "previous.tar"), filepath.Join(stage, "previous.tar.done"))
}

func rollback() error {
	stage, err := latestStage()
	if err != nil {
		return err
	}
	console.Detail("change", "back to the state before the last restore")
	console.Detail("from", stage)
	console.Detail("services", "those of the product are stopped")
	if err = console.Ask("Restore?"); err != nil {
		return err
	}
	end, err := maintenance.Begin()
	if err != nil {
		return err
	}
	defer end()
	for _, s := range productServices() {
		if _, err = stop(s); err != nil {
			return err
		}
	}
	if err = rollbackStage(stage); err != nil {
		return err
	}
	console.Detail("restored", stage)
	console.Detail("next", "reboot", "check the access")
	return nil
}
