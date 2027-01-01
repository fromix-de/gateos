package inventory

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/fromix-de/gateos/internal/command"
	"github.com/fromix-de/gateos/internal/ctl/accounts"
	"github.com/fromix-de/gateos/internal/ctl/sysset"
	"github.com/fromix-de/gateos/internal/profile"
	"github.com/fromix-de/libgate/gatectl"
	"github.com/fromix-de/libgate/redact"
)

const (
	maxFile   = 256 << 10 // a larger configuration file is named, not included
	maxOutput = 512 << 10
)

// source is a configuration file or a pattern of files. A missing required
// file is listed as such.
type source struct {
	pattern  string
	required bool
}

var sources = []source{
	{"/etc/pf.conf", true}, {"/etc/pf.d/*.conf", false},
	{"/etc/ssh/sshd_config", true}, {"/etc/doas.conf", true},
	{"/var/gatepair/.ssh/authorized_keys", false}, {"/var/cron/tabs/root", false},
	{"/etc/mail/smtpd.conf", false}, {"/etc/syslog.conf", true}, {"/etc/gateos/syslog-ca.pem", false}, {"/etc/newsyslog.conf", true}, {"/etc/ntpd.conf", true}, {"/etc/snmpd.conf", false},
	{"/etc/rc.conf.local", true}, {"/etc/rc.local", false}, {"/etc/sysctl.conf", false},
	{"/etc/hostname.*", false}, {"/etc/mygate", false}, {"/etc/resolv.conf", false},
	{"/var/unbound/etc/unbound.[0-9]*.conf", false}, {"/etc/installurl", false}, {"/etc/profile", false},
	{"/etc/gateos/system.conf", false}, {"/etc/gateos/node.conf", false},
}

func output(name string, args ...string) (string, error) {
	out, err := command.Output(30*time.Second, name, args...)
	if err != nil {
		return "", err
	}
	if len(out) > maxOutput {
		return "", gatectl.Errorf("%s: output too large", filepath.Base(name))
	}
	return out, nil
}

// Read collects the inventory; parts that fail are listed in Errors.
func Read() gatectl.Inventory {
	var v gatectl.Inventory
	run := func(name string, args ...string) string {
		out, err := output(name, args...)
		if err != nil {
			v.Errors = append(v.Errors, gatectl.TextOf(err))
		}
		return out
	}
	sysctl := func(name string) string { return run("/sbin/sysctl", "-n", name) }

	if version, err := readFile("/etc/gateos/version"); err == nil {
		v.Platform = strings.TrimSpace(string(version))
	} else {
		v.Errors = append(v.Errors, gatectl.TextOf(err))
	}
	v.Kernel, _, _ = strings.Cut(sysctl("kern.version"), "\n")
	// Vendor and product are missing on some machines.
	vendor, _ := output("/sbin/sysctl", "-n", "hw.vendor")
	product, _ := output("/sbin/sysctl", "-n", "hw.product")
	v.Machine = strings.TrimSpace(vendor + " " + product)
	v.Processor, v.Processors = sysctl("hw.model"), sysctl("hw.ncpuonline")
	if n, err := strconv.ParseInt(sysctl("hw.physmem"), 10, 64); err == nil {
		v.Memory = fmt.Sprintf("%d MiB", n>>20)
	}
	var err error
	if v.Boot, err = sysset.Booted(); err != nil {
		v.Errors = append(v.Errors, gatectl.Textf("%s: %s", "kern.boottime", err))
	}
	v.SecureLevel = sysctl("kern.securelevel")
	v.Patches = lines(run("/usr/sbin/syspatch", "-l"))
	v.Packages = lines(run("/usr/sbin/pkg_info", "-q"))
	v.Mounts = mounts(run("/sbin/mount"))
	v.Rules = run("/sbin/pfctl", "-sr")

	v.RuleTables = map[string][]string{}
	for _, table := range ruleTables(v.Rules) {
		v.RuleTables[table] = strings.Fields(run("/sbin/pfctl", "-t", table, "-T", "show"))
	}

	logins := readLogins()
	v.Users, v.ServiceAccounts, v.RuleUsers = logins.users, logins.others, ruleUsers(v.Rules, logins.passwd)
	v.Errors = append(v.Errors, logins.errors...)
	v.Listeners = listeners(run("/usr/bin/fstat", "-n"), logins.names)

	hostKeys, _ := filepath.Glob("/etc/ssh/ssh_host_*_key.pub")
	for _, path := range hostKeys {
		data, err := readFile(path)
		if err != nil {
			v.Errors = append(v.Errors, gatectl.TextOf(err))
		}
		for _, key := range accounts.PublicKeys(string(data)) {
			key.Name = path
			v.HostKeys = append(v.HostKeys, key)
		}
	}
	anchors, _ := filepath.Glob("/etc/signify/*.pub")
	for _, path := range anchors {
		data, err := readFile(path)
		if err != nil {
			v.Errors = append(v.Errors, gatectl.TextOf(err))
			continue
		}
		if key, ok := signifyKey(path, string(data)); ok {
			v.TrustAnchors = append(v.TrustAnchors, key)
		}
	}
	all := slices.Clone(sources)
	if p, err := profile.Installed(); err != nil {
		v.Errors = append(v.Errors, gatectl.TextOf(err))
	} else {
		for _, pattern := range p.Inventory() {
			all = append(all, source{pattern, false})
		}
	}
	for _, s := range all {
		paths, _ := filepath.Glob(s.pattern)
		if len(paths) == 0 && s.required {
			v.Files = append(v.Files, redact.File{Path: s.pattern, Error: "missing"})
		}
		for _, path := range paths {
			v.Files = append(v.Files, configFile(path))
		}
	}
	return v
}

func configFile(path string) redact.File {
	data, info, err := open(path)
	if err != nil {
		return redact.File{Path: path, Error: err.Error()}
	}
	st := info.Sys().(*syscall.Stat_t)
	owner := strconv.FormatUint(uint64(st.Uid), 10)
	if u, err := user.LookupId(owner); err == nil {
		owner = u.Username
	}
	group := strconv.FormatUint(uint64(st.Gid), 10)
	if g, err := user.LookupGroupId(group); err == nil {
		group = g.Name
	}
	return redact.NewFile(path, owner+":"+group, fmt.Sprintf("%04o", info.Mode().Perm()), data)
}

func readFile(path string) ([]byte, error) {
	data, _, err := open(path)
	return data, err
}

// open reads a file as root for an answer to an unprivileged service. A
// service or user that owns the directory could otherwise place a link to a
// protected file there: links and files with further names are refused, and
// in a directory that does not belong to root the file must belong to the
// owner of the directory.
func open(path string) ([]byte, os.FileInfo, error) {
	dir, err := os.Stat(filepath.Dir(path))
	if err != nil {
		return nil, nil, err
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, nil, err
	}
	st, dst := info.Sys().(*syscall.Stat_t), dir.Sys().(*syscall.Stat_t)
	switch {
	case !info.Mode().IsRegular() || st.Nlink != 1:
		return nil, nil, gatectl.Errorf("%s: not a regular file, not read", path)
	case dst.Uid != 0 && st.Uid != dst.Uid:
		return nil, nil, gatectl.Errorf("%s: the owner differs from that of the directory, not read", path)
	case info.Size() > maxFile:
		return nil, nil, gatectl.Errorf("%s: larger than %d KiB, not included", path, maxFile>>10)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxFile+1))
	if err != nil {
		return nil, nil, err
	}
	if len(data) > maxFile {
		return nil, nil, gatectl.Errorf("%s: larger than %d KiB, not included", path, maxFile>>10)
	}
	return data, info, nil
}

// loginAccounts are the accounts with a login shell and what else
// master.passwd tells.
type loginAccounts struct {
	users  []gatectl.LocalUser
	names  []string // of all accounts
	others int      // accounts without a login shell
	passwd string
	errors []gatectl.Text
}

func readLogins() loginAccounts {
	var a loginAccounts
	read := func(path string) string {
		data, err := readFile(path)
		if err != nil {
			a.errors = append(a.errors, gatectl.TextOf(err))
		}
		return string(data)
	}
	a.passwd = read("/etc/master.passwd")
	logins, names, others := users(a.passwd, read("/etc/group"))
	a.names, a.others = names, others
	for _, l := range logins {
		keys, err := readFile(filepath.Join(l.home, ".ssh", "authorized_keys"))
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			a.errors = append(a.errors, gatectl.TextOf(err))
		}
		l.Keys = accounts.PublicKeys(string(keys))
		a.users = append(a.users, l.LocalUser)
	}
	return a
}

// Users returns the accounts with a login shell and their SSH keys.
func Users() ([]gatectl.LocalUser, error) {
	a := readLogins()
	var errs []error
	for _, e := range a.errors {
		errs = append(errs, e.Err())
	}
	return a.users, errors.Join(errs...)
}
