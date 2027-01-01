//go:build openbsd

package update

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/fromix-de/gateos/internal/change"
	"github.com/fromix-de/gateos/internal/command"
	"github.com/fromix-de/gateos/internal/ctl/console"
	"github.com/fromix-de/gateos/internal/ctl/maintenance"
	"github.com/fromix-de/gateos/internal/ctl/syslog"
	"github.com/fromix-de/gateos/internal/ctl/sysset"
	"github.com/fromix-de/gateos/internal/profile"
	"github.com/fromix-de/libgate/gatectl"
)

const (
	workRoot   = "/var/db/gateos-update" // lock, records of each run, staged files
	stagedDir  = workRoot + "/staged"
	mirrorRoot = "/var/db/gatectl-mirror" // local OpenBSD mirror for uploaded patches
	installURL = "/etc/installurl"
	libSh      = "/usr/local/libexec/gateos/lib.sh"
	fetchUser  = "_pkgfetch"
)

// queryTime limits a read-only query.
const queryTime = 5 * time.Minute

// netEnv is the way to the update servers: the routing domain and the HTTP
// proxy gateOS configured for fw_update, syspatch and pkg_add.
type netEnv struct {
	rdomain int
	proxy   string // host:port, possibly with user:password@
}

// updateNet determines the way to the update servers: over the HTTP proxy
// of the gateOS configuration, which is in the management network, otherwise
// in the routing domain with a default route, first that of the management.
func updateNet() netEnv {
	p := sysset.Proxy()
	n := netEnv{proxy: p.Address()}
	if n.proxy != "" && p.User != "" {
		n.proxy = p.User + ":" + p.Password + "@" + n.proxy
	}
	if n.proxy == "" && !defaultRoute(0) && defaultRoute(1) {
		n.rdomain = 1
	}
	return n
}

// defaultRoute reports whether a routing domain has a default route.
func defaultRoute(rdomain int) bool {
	for _, family := range []string{"-inet", "-inet6"} {
		if _, err := command.Run(10*time.Second, "/sbin/route", "-T", strconv.Itoa(rdomain), "-n", "get", family, "default"); err == nil {
			return true
		}
	}
	return false
}

// command wraps a program that reaches the update servers.
func (n netEnv) command(name string, args ...string) (string, []string) {
	if n.rdomain == 0 {
		return name, args
	}
	return "/sbin/route", append([]string{"-T", strconv.Itoa(n.rdomain), "exec", name}, args...)
}

func (n netEnv) vars() []string {
	if n.proxy == "" {
		return nil
	}
	return []string{"http_proxy=http://" + n.proxy, "https_proxy=http://" + n.proxy}
}

// runner runs the tools of an update: on the terminal for the command
// line, into the log file for the web interface. They read no input.
type runner struct {
	out  io.Writer
	net  netEnv
	step func(gatectl.Text)
}

func (r runner) progress(text gatectl.Text) {
	fmt.Fprintf(r.out, "== %s\n", text)
	if r.step != nil {
		r.step(text)
	}
}

// run runs a changing tool; network places it on the way to the update
// servers.
func (r runner) run(network bool, extra []string, name string, args ...string) error {
	vars, name, args := r.prepare(network, extra, name, args)
	cmd := command.Detached(name, args...)
	cmd.Env = vars
	cmd.Stdout, cmd.Stderr = r.out, r.out
	fmt.Fprintf(r.out, "$ %s %s\n", name, strings.Join(args, " "))
	if err := cmd.Run(); err != nil {
		return gatectl.Errorf("%s: %w", filepath.Base(name), err)
	}
	return nil
}

// prepare returns the environment and the command line of a tool.
func (r runner) prepare(network bool, extra []string, name string, args []string) ([]string, string, []string) {
	vars := slices.Clone(command.Env)
	if network {
		vars = append(vars, r.net.vars()...)
		name, args = r.net.command(name, args...)
	}
	return append(vars, extra...), name, args
}

// runCapture is run that also returns the output.
func (r runner) runCapture(network bool, extra []string, name string, args ...string) (string, error) {
	var b strings.Builder
	r.out = io.MultiWriter(r.out, &b)
	err := r.run(network, extra, name, args...)
	return b.String(), err
}

// query runs a read-only tool, on the way to the update servers if
// network is set.
func (r runner) query(network bool, extra []string, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	vars, name, args := r.prepare(network, extra, name, args)
	cmd := command.New(ctx, name, args...)
	cmd.Env = vars
	out, err := cmd.CombinedOutput()
	text := strings.TrimSpace(string(out))
	if err != nil {
		return text, gatectl.Errorf("%s: %w", filepath.Base(name), err)
	}
	return text, nil
}

// fetch downloads url into w as the unprivileged user of pkg_add, on the
// way to the update servers. ftp(1) checks the certificate of https and
// finds the proxy in the environment, where its password does not show in
// the list of processes.
func (r runner) fetch(url string, w io.Writer, limit int64) error {
	name, args := r.net.command("/usr/bin/su", "-s", "/bin/sh", fetchUser, "-c",
		`exec /usr/bin/ftp -N gatectl -w 20 -MVo - "$1"`, "sh", url)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	cmd := command.New(ctx, name, args...)
	var stderr bytes.Buffer
	lw := &command.LimitWriter{W: w, Left: limit}
	cmd.Env, cmd.Stdout, cmd.Stderr = append(append([]string(nil), command.Env...), r.net.vars()...), lw, &stderr
	err := cmd.Run()
	if lw.Exceeded {
		return gatectl.Errorf("%s is larger than expected", url)
	}
	if err != nil && notFound(stderr.String()) {
		return gatectl.Errorf("%s: %w", url, errNotFound)
	}
	if err != nil {
		return gatectl.Errorf("%s cannot be fetched: %s", url, clean(stderr.String(), 300))
	}
	return nil
}

// lock takes the update lock and repairs what an interrupted run left: the
// replaced /etc/installurl and the local mirror.
func lock() (*os.File, error) {
	if os.Geteuid() != 0 {
		return nil, gatectl.Errorf("only root may do this")
	}
	if err := os.MkdirAll(workRoot, 0700); err != nil {
		return nil, err
	}
	f, err := os.Open(workRoot)
	if err != nil {
		return nil, err
	}
	if err = change.Lock(f, 0, gatectl.Errorf("an update is already running")); err != nil {
		return nil, err
	}
	if err = recoverMirror(); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// Run executes gatectl update. With dry an update ends after its checks.
func Run(args []string, dry, asJSON bool) error {
	if len(args) == 0 || asJSON && args[0] != "check" || dry && args[0] != "system" && args[0] != "product" {
		return console.UsageError(Usage)
	}
	l, err := lock()
	if err != nil {
		return err
	}
	defer l.Close()
	r := runner{out: command.TryWriter{W: os.Stdout}, net: updateNet()}
	switch {
	case len(args) == 1 && args[0] == "check":
		return checkCLI(r, asJSON)
	case len(args) == 1 && args[0] == "system":
		return systemCLI(r, dry)
	case len(args) == 3 && args[0] == "product":
		return productCLI(r, args[1], args[2], dry)
	case len(args) == 1 && args[0] == "rollback":
		return rollbackCLI(r)
	}
	return console.UsageError(Usage)
}

// Worker carries out the run started by the web interface.
func Worker() error {
	l, err := lock()
	if err != nil {
		return err
	}
	defer l.Close()
	return webWorker(l)
}

// inventory is the version record kept before and after each update.
func inventory() string {
	var b strings.Builder
	for _, q := range [][]string{
		{"/usr/bin/uname", "-srm"}, {"/usr/sbin/syspatch", "-l"}, {"/usr/sbin/pkg_info", "-q"},
	} {
		out, err := command.Run(queryTime, q[0], q[1:]...)
		if err != nil {
			out = "error: " + err.Error()
		}
		fmt.Fprintf(&b, "## %s\n%s\n", strings.Join(q, " "), out)
	}
	for _, p := range sortedProducts() {
		if installedProduct(p) {
			fmt.Fprintf(&b, "## %s\n%s\n", p, productVersion(p))
		}
	}
	return b.String()
}

func sortedProducts() []string {
	var out []string
	for _, p := range products {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

func productVersion(p string) string {
	if checkProductName(p) != nil {
		return "?"
	}
	name, arg := "/usr/local/bin/"+p, "-version"
	if p == system {
		name, arg = gatectlBin, "version"
	}
	v, err := command.Run(queryTime, name, arg)
	if err != nil {
		return "?"
	}
	return v
}

// installedProduct reports whether a product is on this system.
func installedProduct(p string) bool {
	if p == system {
		return exists(libSh)
	}
	return exists("/etc/rc.d/" + p)
}

func exists(p string) bool { _, err := os.Stat(p); return err == nil }

func workDir() (string, error) {
	base := filepath.Join(workRoot, time.Now().UTC().Format("20060102-150405"))
	dir, err := base, os.Mkdir(base, 0700)
	for i := 2; i < 10 && errors.Is(err, os.ErrExist); i++ {
		dir = fmt.Sprintf("%s-%d", base, i)
		err = os.Mkdir(dir, 0700)
	}
	return dir, err
}

func record(dir, name, text string) error {
	return os.WriteFile(filepath.Join(dir, name), []byte(text), 0600)
}

// osRelease returns the release ("8.0") and the architecture of the
// running system.
func osRelease() (string, string, error) {
	rel, err := command.Run(queryTime, "/usr/bin/uname", "-r")
	if err != nil {
		return "", "", err
	}
	machine, err := command.Run(queryTime, "/usr/bin/uname", "-m")
	return rel, machine, err
}

// reachable finds out within seconds whether the mirror, or the HTTP proxy
// before it, answers. The tools of OpenBSD themselves wait for minutes.
func (r runner) reachable() error {
	host, port := mirrorHost(sysset.Mirror(), r.net.proxy)
	if host == "" {
		return nil // a local mirror
	}
	name, args := r.net.command("/usr/bin/nc", "-z", "-w", "5", host, port)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := command.New(ctx, name, args...)
	if err := cmd.Run(); err != nil {
		return gatectl.Errorf("%s port %s cannot be reached, check /etc/installurl, the proxy and the network", host, port)
	}
	return nil
}

// Installed describes the installed versions without using the network.
func Installed() []console.Section {
	versions := console.Section{Name: "versions", Columns: []string{"COMPONENT", "VERSION"}}
	add := func(name string, args ...string) {
		out, err := command.Run(queryTime, args[0], args[1:]...)
		if err != nil {
			out = "error: " + err.Error()
		}
		versions.Add(name, out)
	}
	add("openbsd", "/usr/bin/uname", "-r")
	if out, err := command.Run(queryTime, "/usr/sbin/syspatch", "-l"); err != nil {
		versions.Add("syspatch", "error: "+err.Error())
	} else if patches := strings.Fields(out); len(patches) == 0 {
		versions.Add("syspatch", "none")
	} else {
		versions.Add("syspatch", fmt.Sprintf("%s (%d installed)", patches[len(patches)-1], len(patches)))
	}
	for _, p := range sortedProducts() {
		if installedProduct(p) {
			versions.Add(p, productVersion(p))
		}
	}
	state := WebState()
	status := console.Section{Name: "status", Record: true}
	status.Add("mirror", state.Mirror)
	status.Add("proxy", cmp.Or(state.Proxy.Address(), "none"))
	keys, _ := filepath.Glob("/etc/signify/fromix-*.pub")
	for i, k := range keys {
		keys[i] = filepath.Base(k)
	}
	status.Add("product keys", keys)
	if run := state.Run; run != nil {
		status.Add("last web update", fmt.Sprintf("%s, %s, %s", run.Started.Local().Format(time.DateTime), run.Summary, run.State))
	}
	if state.Restore != nil {
		status.Add("rollback to", state.Restore.Product+" "+state.Restore.Version)
	}
	return []console.Section{versions, status}
}

// confirm asks the administrator and starts the work that must not stop
// halfway. The returned function ends it.
func confirm(question string) (func(), error) {
	if err := console.Ask(question); err != nil {
		return nil, err
	}
	return maintenance.Begin()
}

// checkCLI lists the available patches and package updates.
func checkCLI(r runner, asJSON bool) error {
	if err := r.reachable(); err != nil {
		return err
	}
	list := console.Section{Name: "updates", Columns: []string{"TYPE", "NAME", "INSTALLED", "AVAILABLE"}}
	patches, err := availablePatches(r)
	if err != nil {
		return err
	}
	for _, id := range patches {
		list.Add("patch", id, "", id)
	}
	packages, _, err := packageUpdates(r)
	if err != nil {
		return err
	}
	for _, p := range packages {
		list.Add("package", p.Name, p.From, p.To)
	}
	if len(list.Rows) == 0 && !asJSON {
		console.Detail("result", "OpenBSD and packages are up to date")
		return nil
	}
	return console.Print(os.Stdout, asJSON, list)
}

// systemCLI installs the available OpenBSD patches and package updates.
func systemCLI(r runner, dry bool) error {
	if err := r.reachable(); err != nil {
		return err
	}
	available, err := availablePatches(r)
	if err != nil {
		return err
	}
	console.Detail("change", "install the patches and all package updates")
	if len(available) == 0 {
		console.Detail("patches", "none")
	} else {
		console.Detail("patches", available...)
	}
	if dry {
		console.Detail("result", "checked only, nothing was changed")
		return nil
	}
	console.Detail("before", "make a backup with gatectl backup create")
	end, err := confirm("Update?")
	if err != nil {
		return err
	}
	defer end()
	dir, err := workDir()
	if err != nil {
		return err
	}
	errs := []error{record(dir, "before.txt", inventory())}
	var reboot bool
	if len(available) > 0 {
		applied, kernel, err := installPatches(r, true)
		reboot = kernel
		if err != nil {
			errs = append(errs, err)
		} else if len(applied) > 0 {
			console.Detail("installed", applied...)
		}
	}
	if len(errs) == 1 && errs[0] == nil {
		if _, err := installPackages(r, "", nil); err != nil {
			errs = append(errs, err)
		}
	}
	errs = append(errs, record(dir, "after.txt", inventory()))
	var done []string
	if errors.Join(errs...) == nil {
		list, _ := command.Run(queryTime, "/usr/sbin/pkg_info", "-q")
		done = installedStems(list)
	}
	errs = append(errs, settleState(done))
	if reboot {
		console.Detail("next", "reboot, there is a new kernel", "check the access")
	}
	console.Detail("record", dir)
	return errors.Join(errs...)
}

// installPatches runs syspatch, from the update servers or, without
// network, from the local mirror prepared by the caller. It reports the
// installed patches and whether the kernel changed.
func installPatches(r runner, network bool) ([]string, bool, error) {
	before, _ := command.Run(queryTime, "/usr/sbin/syspatch", "-l")
	kernel := modTime("/bsd")
	r.progress(gatectl.Textf("installing system patches (syspatch)"))
	err := r.run(network, nil, "/usr/sbin/syspatch")
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.ExitCode() == 2 {
		err = nil // nothing to install
	}
	after, _ := command.Run(queryTime, "/usr/sbin/syspatch", "-l")
	applied := added(before, after)
	reboot := !modTime("/bsd").Equal(kernel)
	if err != nil && len(applied) == 0 {
		return applied, reboot, gatectl.Errorf("%w. No system patch was installed", err)
	}
	if err != nil {
		return applied, reboot, gatectl.Errorf("%w. Revert the last patch with syspatch -r", err)
	}
	return applied, reboot, nil
}

func modTime(p string) time.Time {
	info, err := os.Stat(p)
	if err != nil {
		return time.Time{}
	}
	return info.ModTime()
}

// installPackages updates installed packages with pkg_add: the given stems
// from the local directory pkgPath, or all from the update servers. The
// services of updated packages that were running are restarted.
func installPackages(r runner, pkgPath string, stems []string) ([]string, error) {
	before, _ := command.Run(queryTime, "/usr/sbin/pkg_info", "-q")
	running := map[string]bool{}
	for _, stem := range installedStems(before) {
		if exists("/etc/rc.d/" + stem) {
			if _, err := command.Run(queryTime, "/usr/sbin/rcctl", "check", stem); err == nil {
				running[stem] = true
			}
		}
	}
	r.progress(gatectl.Textf("updating packages (pkg_add)"))
	var out string
	var err error
	if pkgPath != "" {
		for _, args := range pkgSteps(stems) {
			var step string
			step, err = r.runCapture(false, []string{"PKG_PATH=" + pkgPath + "/"}, "/usr/sbin/pkg_add", args...)
			if out += step + "\n"; err != nil {
				break
			}
		}
	} else {
		out, err = r.runCapture(true, nil, "/usr/sbin/pkg_add", "-Iu")
	}
	after, _ := command.Run(queryTime, "/usr/sbin/pkg_info", "-q")
	updated := added(before, after)
	var errs []error
	if _, err = pkgOutcome(out, err); err != nil {
		errs = append(errs, gatectl.Errorf("%w. pkg_add reports changed configuration files, local files are kept", err))
	} else if len(updated) == 0 && len(stems) > 0 {
		errs = append(errs, gatectl.Errorf("pkg_add updated none of the checked packages"))
	}
	for _, stem := range installedStems(strings.Join(updated, "\n")) {
		if running[stem] {
			r.progress(gatectl.Textf("restarting service %s", stem))
			errs = append(errs, r.run(false, nil, "/usr/sbin/rcctl", "restart", stem))
		}
	}
	return updated, errors.Join(errs...)
}

// signed checks a file against the signed list SHA256.sig in the same
// directory and returns what signify says otherwise.
func signed(dir, key, file string) (string, bool) {
	cmd := command.Detached("/usr/bin/signify", "-C", "-q", "-p", key, "-x", "SHA256.sig", file)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	return clean(string(out), 300), err == nil
}

// verifyRelease checks the signature of a product release in dir (the
// archive and SHA256.sig, private copies) and unpacks it below dir.
func verifyRelease(r runner, dir, archive string) (release, string, string, error) {
	rel, err := parseRelease(archive)
	if err != nil {
		return rel, "", "", err
	}
	if !exists(rel.key) {
		return rel, "", "", gatectl.Errorf("key %s is missing. Install it only after comparing its fingerprint with FROMIX", rel.key)
	}
	if !installedProduct(rel.product) {
		return rel, "", "", gatectl.Errorf("%s is not installed", rel.product)
	}
	if problem, ok := signed(dir, rel.key, rel.archive); !ok {
		return rel, "", "", gatectl.Errorf("invalid signature, nothing installed: %s", problem)
	}
	unpacked := filepath.Join(dir, "bundle")
	_ = os.RemoveAll(unpacked)
	if err = os.Mkdir(unpacked, 0700); err != nil {
		return rel, "", "", err
	}
	if _, err = command.Run(queryTime, "/bin/tar", "-xzf", filepath.Join(dir, rel.archive), "-C", unpacked); err != nil {
		return rel, "", "", err
	}
	bundle, err := checkLayout(unpacked, rel.archive)
	if err != nil {
		return rel, "", "", err
	}
	version, err := bundleVersion(bundle)
	if err != nil {
		return rel, "", "", err
	}
	if err = newerVersion(productVersion(rel.product), version); err != nil {
		return rel, "", "", err
	}
	return rel, bundle, version, nil
}

var backupName = regexp.MustCompile(`^[a-z]+-[0-9]{8}-[0-9]{6}\.tgz$`)

func backupDir(product string) string { return "/var/backups/" + product }

func backups(product string) string {
	names, _ := filepath.Glob(filepath.Join(backupDir(product), product+"-*.tgz"))
	return strings.Join(names, "\n")
}

// installProduct runs the installer of a verified bundle, which keeps the
// configuration and saves the previous installation. If the service does
// not run afterwards or reports another version, the saved installation is
// restored at once.
func installProduct(r runner, rel release, bundle, version string) (*gatectl.UpdateRestore, bool, error) {
	previous := productVersion(rel.product)
	saved := backups(rel.product)
	r.progress(gatectl.Textf("installing %s %s", rel.product, version))
	var env []string
	if p, err := profile.Find(rel.product); err == nil {
		env = p.UpdateEnv()
	}
	runErr := r.run(false, env, "/bin/ksh", filepath.Join(bundle, "install.sh"))
	var backup string
	if n := added(saved, backups(rel.product)); len(n) == 1 {
		backup = n[0]
	}
	var errs []error
	if runErr != nil {
		errs = append(errs, runErr)
	}
	if rel.product != system {
		if _, e := command.Run(queryTime, "/usr/sbin/rcctl", "check", rel.product); e != nil {
			errs = append(errs, gatectl.Errorf("%s is not running", rel.product))
		}
	}
	if now := productVersion(rel.product); now != version {
		errs = append(errs, gatectl.Errorf("installed version %q instead of %s", now, version))
	}
	if err := errors.Join(errs...); err != nil {
		if backup == "" {
			if productVersion(rel.product) == previous {
				// The installer stopped before its backup, i.e. before it
				// changed anything.
				return nil, false, gatectl.Errorf("%w. The installer stopped before it changed anything; %s %s remains installed", err, rel.product, previous)
			}
			return nil, false, gatectl.Errorf("%w. No backup of the installer found; restore manually from %s as its output describes", err, backupDir(rel.product))
		}
		if rerr := restoreProduct(r, rel.product, backup, bundle); rerr != nil {
			return nil, false, gatectl.Errorf("%w. Restoring %s failed: %v", err, backup, rerr)
		}
		return nil, true, gatectl.Errorf("%w. Previous version %s restored", err, previous)
	}
	if backup == "" {
		return nil, false, nil
	}
	return &gatectl.UpdateRestore{Product: rel.product, Version: previous, Backup: backup, Saved: time.Now(), Updated: version}, false, nil
}

// restoreProduct restores a product from the backup its installer made:
// program, configuration, database and the system files it changed.
// Changes made after that backup are lost. For gateOS see restoreSystem;
// bundle is the package of an installation that failed, empty otherwise.
func restoreProduct(r runner, product, backup, bundle string) error {
	if filepath.Dir(backup) != backupDir(product) || !backupName.MatchString(filepath.Base(backup)) ||
		!strings.HasPrefix(filepath.Base(backup), product+"-") {
		return gatectl.Errorf("invalid backup %s", backup)
	}
	if info, err := os.Lstat(backup); err != nil || !info.Mode().IsRegular() {
		return gatectl.Errorf("backup %s is missing", backup)
	}
	f, err := os.Open(backup)
	if err != nil {
		return err
	}
	files, err := archiveFiles(f)
	f.Close()
	if err != nil {
		return gatectl.Errorf("backup %s is damaged, nothing was restored: %w", backup, err)
	}
	r.progress(gatectl.Textf("restoring %s from %s", product, filepath.Base(backup)))
	if product == system {
		err = restoreSystem(r, backup, files, bundle)
	} else {
		err = restoreService(r, product, backup)
	}
	if err == nil {
		syslog.Logf("%s restored from %s", product, backup)
	}
	return err
}

func restoreService(r runner, product, backup string) error {
	running := func() bool {
		_, err := command.Run(queryTime, "/usr/sbin/rcctl", "check", product)
		return err == nil
	}
	if running() {
		if err := r.run(false, nil, "/usr/sbin/rcctl", "stop", product); err != nil || running() {
			return errors.Join(gatectl.Errorf("%s does not stop, nothing was restored", product), err)
		}
	}
	// The journal of a service that ended without closing its database
	// belongs to the database that is replaced and would damage the other.
	for _, end := range []string{"-wal", "-shm", "-journal"} {
		names, _ := filepath.Glob("/var/db/" + product + "/*" + end)
		for _, name := range names {
			if err := os.Remove(name); err != nil {
				return err
			}
		}
	}
	// With a part of its files the service could damage its database.
	if err := r.run(false, nil, "/bin/tar", "-xzpf", backup, "-C", "/"); err != nil {
		return gatectl.Errorf("%s was not completely restored and stays stopped: %w", product, err)
	}
	return r.run(false, nil, "/usr/sbin/rcctl", "start", product)
}

// restoreSystem returns gateOS to the programs and templates of the backup.
// The configuration stays: old sources or cards of the management access
// could lock the administrator out. The earlier gatectl brings the packet
// filter files to its own templates with the present values, as in an
// update, and refuses that while a change is open.
func restoreSystem(r runner, backup string, files []string, bundle string) error {
	dir, err := os.MkdirTemp(workRoot, "restore-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	if err = r.run(false, nil, "/bin/tar", "-xzpf", backup, "-C", dir); err != nil {
		return err
	}
	earlier := filepath.Join(dir, "usr/local/sbin/gatectl")
	if !exists(earlier) {
		return gatectl.Errorf("backup %s holds no gatectl", backup)
	}
	if bundle != "" {
		// The failed installation may have changed the packet filter files
		// already. They are recognised by the templates they come from.
		p, err := profile.Installed()
		if err != nil {
			return err
		}
		for from, to := range map[string]string{"templates": "/etc/gateos/", "extensions/" + p.Name: "/etc/gateos/extensions/"} {
			if err = r.run(false, nil, "/bin/cp", "-R", filepath.Join(bundle, "system/etc/gateos", from), to); err != nil {
				return err
			}
		}
	}
	// The earlier rules may need destinations that only its own file has;
	// with the present rules that file can be refused, so the result counts
	// only after the rules went back.
	_ = r.run(false, nil, earlier, "sync")
	for _, command := range []string{"_templates", "sync"} {
		if err = r.run(false, nil, earlier, command); err != nil {
			return gatectl.Errorf("gateOS was not restored: %w", err)
		}
	}
	return r.run(false, nil, "/bin/tar", append([]string{"-xzpf", backup, "-C", "/"}, systemFiles(files)...)...)
}

// productCLI verifies a product release and installs it after
// confirmation.
func productCLI(r runner, archivePath, sigPath string, dry bool) error {
	// Verify private copies, so the checked file is the one unpacked.
	copies, err := os.MkdirTemp(workRoot, "release-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(copies)
	for src, dst := range map[string]string{archivePath: filepath.Base(archivePath), sigPath: "SHA256.sig"} {
		if err = copyFile(src, filepath.Join(copies, dst)); err != nil {
			return err
		}
	}
	rel, bundle, version, err := verifyRelease(r, copies, filepath.Base(archivePath))
	if err != nil {
		return err
	}
	if notes, _ := releaseNotes(bundle); notes != "" {
		fmt.Printf("\n%s\n\n", notes)
	}
	console.Detail("change", "update "+rel.product)
	console.Detail("old", productVersion(rel.product))
	console.Detail("new", version)
	console.Detail("signature", "valid, "+filepath.Base(rel.key))
	console.Detail("configuration", "kept, the current state is saved")
	if dry {
		console.Detail("result", "checked only, nothing was changed")
		return nil
	}
	end, err := confirm("Update?")
	if err != nil {
		return err
	}
	defer end()
	dir, err := workDir()
	if err != nil {
		return err
	}
	if err = record(dir, "before.txt", inventory()); err != nil {
		return err
	}
	restore, _, err := installProduct(r, rel, bundle, version)
	errs := []error{err, record(dir, "after.txt", inventory())}
	if restore != nil {
		errs = append(errs, saveRestore(restore))
	}
	errs = append(errs, settleState(nil))
	if err = errors.Join(errs...); err != nil {
		return err
	}
	console.Detail("active", rel.product+" "+version)
	console.Detail("next", "check a permitted and a blocked access")
	console.Detail("record", dir)
	console.Detail("to go back", "gatectl update rollback")
	return nil
}

// rollbackCLI restores the product as it was before its last update.
func rollbackCLI(r runner) error {
	st := loadState()
	if st.restorable() == nil {
		return gatectl.Errorf("there is no saved installation to go back to")
	}
	console.Detail("change", "return to the version before the last update of "+st.Restore.Product)
	console.Detail("old", productVersion(st.Restore.Product))
	console.Detail("new", st.Restore.Version)
	console.Detail("from", st.Restore.Backup)
	if st.Restore.Product == system {
		console.Detail("configuration", "kept, only programs and templates go back")
	} else {
		console.Detail("note", "changes made since the update are lost")
	}
	end, err := confirm("Restore?")
	if err != nil {
		return err
	}
	defer end()
	if err := restoreProduct(r, st.Restore.Product, st.Restore.Backup, ""); err != nil {
		return err
	}
	console.Detail("restored", st.Restore.Product+" "+st.Restore.Version)
	return errors.Join(saveRestore(nil), settleState(nil))
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	if info, e := in.Stat(); e != nil || !info.Mode().IsRegular() {
		return gatectl.Errorf("%s is not a regular file", src)
	}
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, in)
	return errors.Join(err, out.Sync(), out.Close())
}
