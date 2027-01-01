// Package backup implements gatectl backup. It creates, verifies and restores the encrypted
// one-file backup of a gateOS appliance. Only root on the local system may
// use it; the product services gain no access to the protected files.
package backup

import (
	"fmt"
	"io"
	"maps"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/fromix-de/gateos/internal/ctl/console"
	"github.com/fromix-de/gateos/internal/ctl/offsite"
	"github.com/fromix-de/gateos/internal/ctl/snmp"
	"github.com/fromix-de/gateos/internal/sysbackup"
	"github.com/fromix-de/libgate/gatectl"
)

const (
	usageCreate   = "backup create file"
	usageVerify   = "backup verify file"
	usageRestore  = "[-n] backup restore [-k] file [old=new ...]"
	usageRollback = "backup rollback"
	usageTest     = "backup test"
	usageSend     = "backup send"
)

// Usage lists the forms of gatectl backup.
const Usage = usageCreate + "\n       gatectl " + usageVerify + "\n       gatectl " + usageRestore + "\n       gatectl " + usageRollback +
	"\n       gatectl " + usageTest + "\n       gatectl " + usageSend

// OffsiteCron names cron(8) as the caller of the nightly backup.
const OffsiteCron = "cron"

// Run executes gatectl backup. With dry a restore ends before it writes.
func Run(args []string, dry bool) error {
	if len(args) == 0 || dry && args[0] != "restore" {
		return console.UsageError(Usage)
	}
	if len(args) == 2 && args[0] == "verify" {
		return verify(args[1], os.Stdout)
	}
	if len(args) == 1 && args[0] == "test" {
		text, err := offsite.Test()
		if err == nil {
			console.Detail("result", text.String())
		}
		return err
	}
	return systemCommand(args, dry)
}

// Passphrase asks for the passphrase of the nightly backups.
func Passphrase() ([]byte, error) { return passphrase(true) }

// passphrase reads from the terminal without echo. With confirm the
// passphrase is entered twice and checked against the minimum length.
func passphrase(confirm bool) ([]byte, error) {
	pass, err := console.Secret("Passphrase of the backup: ")
	if err != nil || !confirm {
		return []byte(pass), err
	}
	if err = sysbackup.CheckPassphrase([]byte(pass)); err != nil {
		return nil, err
	}
	again, err := console.Secret("Repeat the passphrase: ")
	if err != nil {
		return nil, err
	}
	if again != pass {
		return nil, gatectl.Errorf("the passphrases do not match")
	}
	return []byte(pass), nil
}

// verify authenticates and checks the complete file without writing.
func verify(file string, out io.Writer) error {
	f, err := os.Open(file)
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
	m, err := sysbackup.Extract(plain, "")
	if err != nil {
		return err
	}
	summary(out, m)
	if missing := m.Complete(); len(missing) > 0 {
		return gatectl.Errorf("incomplete backup, missing: %s", strings.Join(missing, ", "))
	}
	fmt.Fprintln(out)
	console.Fdetail(out, "result", "passphrase, integrity and table of contents verified")
	return nil
}

// restoreOptions are the arguments of a restore. rekey replaces host keys and
// the web certificate: neither those of the backup nor those of this system
// stay in use.
type restoreOptions struct {
	file    string
	rekey   bool
	mapping map[string]string
}

func parseRestore(args []string) (restoreOptions, error) {
	o := restoreOptions{mapping: map[string]string{}}
	given, args, ok := console.Flags(args, "k")
	if !ok || len(args) == 0 {
		return o, console.UsageError(usageRestore)
	}
	_, o.rekey = given['k']
	o.file, args = args[0], args[1:]
	for _, a := range args {
		old, next, ok := strings.Cut(a, "=")
		if !ok || old == "" || next == "" || o.mapping[old] != "" {
			return o, gatectl.Errorf("invalid mapping %q, expected old=new", a)
		}
		o.mapping[old] = next
	}
	return o, nil
}

// identityPatterns name the SSH host keys, the web certificate and the key
// for the server of the nightly backup.
var identityPatterns = []string{"/etc/ssh/ssh_host_*", "/var/db/*/webui.key", "/var/db/*/webui.crt", "/etc/gateos/offsite_key*"}

// identityFiles returns the keys and certificates present below root.
func identityFiles(root string) ([]string, error) {
	var out []string
	for _, p := range identityPatterns {
		found, err := filepath.Glob(filepath.Join(root, filepath.FromSlash(p)))
		if err != nil {
			return nil, err
		}
		out = append(out, found...)
	}
	return out, nil
}

// withoutIdentity drops the host keys and web certificates of a backup.
func withoutIdentity(changes []sysbackup.Change) []sysbackup.Change {
	return slices.DeleteFunc(slices.Clone(changes), func(c sysbackup.Change) bool {
		return slices.ContainsFunc(identityPatterns, func(p string) bool {
			ok, _ := path.Match(p, c.Path)
			return ok
		})
	})
}

// asChanges names paths for SavePrevious, which reads the present objects.
func asChanges(paths []string) []sysbackup.Change {
	out := make([]sysbackup.Change, len(paths))
	for i, p := range paths {
		out[i].Path = p
	}
	return out
}

// system is the current state the backup is compared with.
type system struct {
	Release, Machine string
	Packages         []string
	Products         map[string]string
	Interfaces       []sysbackup.Interface // present cards with link address
}

var pkgVersion = regexp.MustCompile(`^(.+?)-([0-9][^-]*)((?:-[a-z][a-z0-9_]*)*)$`)

// pkgStem strips the version but keeps flavors, so squid-6.10-ldap and
// squid-6.12-ldap compare as the same package.
func pkgStem(name string) string {
	if m := pkgVersion.FindStringSubmatch(name); m != nil {
		return m[1] + m[3]
	}
	return name
}

// compatibility lists blocking problems and warnings for a restore.
func compatibility(m sysbackup.Manifest, cur system, mapping map[string]string) (blocking, warnings []string) {
	if missing := m.Complete(); len(missing) > 0 {
		blocking = append(blocking, "incomplete backup, missing: "+strings.Join(missing, ", "))
	}
	if m.Release != cur.Release || m.Machine != cur.Machine {
		blocking = append(blocking, fmt.Sprintf("the backup is for OpenBSD %s/%s, installed is %s/%s", m.Release, m.Machine, cur.Release, cur.Machine))
	}
	have := map[string]string{}
	for _, p := range cur.Packages {
		have[pkgStem(p)] = p
	}
	for _, p := range m.Packages {
		switch now, ok := have[pkgStem(p)]; {
		case !ok:
			blocking = append(blocking, "missing package: "+p)
		case now != p:
			warnings = append(warnings, fmt.Sprintf("different package version: saved %s, installed %s", p, now))
		}
	}
	names := make([]string, 0, len(m.Products))
	for n := range m.Products {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		switch now, ok := cur.Products[n]; {
		case !ok:
			blocking = append(blocking, "missing product: "+n+" "+m.Products[n])
		case now != m.Products[n]:
			warnings = append(warnings, fmt.Sprintf("%s: saved %s, installed %s", n, m.Products[n], now))
		}
	}
	present := map[string]bool{}
	for _, i := range cur.Interfaces {
		present[i.Name] = true
	}
	for _, i := range m.Interfaces {
		target := i.Name
		if mapped, ok := mapping[i.Name]; ok {
			target = mapped
		}
		switch {
		case present[target] || i.Role == "" && softwareCard.MatchString(target):
		case i.Role == "":
			warnings = append(warnings, fmt.Sprintf("there is no interface %s; if a link aggregation or VLAN uses it, give the mapping %s=new", target, i.Name))
		default:
			blocking = append(blocking, fmt.Sprintf("role %s: there is no interface %s, give the mapping %s=new", i.Role, target, i.Name))
		}
	}
	for old := range mapping {
		found := false
		for _, i := range m.Interfaces {
			found = found || i.Name == old
		}
		if !found {
			blocking = append(blocking, "mapping of an unknown interface "+old)
		}
	}
	return blocking, warnings
}

func summary(out io.Writer, m sysbackup.Manifest) error {
	head := console.Section{Name: "backup", Record: true}
	head.Add("created", m.Created.Local().Format(time.DateTime))
	head.Add("host", m.Host)
	head.Add("system", "OpenBSD "+m.Release+" "+m.Machine)
	for _, n := range slices.Sorted(maps.Keys(m.Products)) {
		head.Add("product", n+" "+m.Products[n])
	}
	head.Add("format", m.Format)
	head.Add("objects", len(m.Entries))
	head.Add("packages", len(m.Packages))
	if len(m.Skipped) > 0 {
		head.Add("skipped (no file)", m.Skipped)
	}
	parts := console.Section{Name: "components", Columns: []string{"PATH", "STATE", "PURPOSE"}}
	for _, c := range m.Components {
		state := "saved"
		if !c.Present {
			state = "absent"
			if c.Required {
				state = "MISSING"
			}
		}
		parts.Add(c.Path, state, c.Purpose)
	}
	cards := console.Section{Name: "interfaces", Columns: []string{"INTERFACE", "LLADDR", "ROLES"}}
	for _, i := range m.Interfaces {
		cards.Add(i.Name, i.Lladdr, strings.ToLower(i.Role))
	}
	return console.Print(out, false, head, parts, cards)
}

// accessReview lists accounts, key files and the access of SNMP, so access revoked since the
// backup can be identified before the restored system goes live.
func accessReview(out io.Writer, dir string, m sysbackup.Manifest) error {
	list := console.Section{Name: "access", Columns: []string{"ACCESS", "NAME", "SHELL"}}
	if data, err := os.ReadFile(stagedPath(dir, "/etc/master.passwd")); err == nil {
		for line := range strings.SplitSeq(string(data), "\n") {
			f := strings.Split(line, ":")
			if len(f) == 10 && f[9] != "/sbin/nologin" && f[9] != "/usr/sbin/nologin" && f[1] != "*" && !strings.HasPrefix(f[1], "*") {
				list.Add("account", f[0], f[9])
			}
		}
	}
	for _, e := range m.Entries {
		if strings.HasSuffix(e.Path, "/.ssh/authorized_keys") || e.Path == "/etc/doas.conf" {
			list.Add("file", e.Path, "")
		}
	}
	fmt.Fprintln(out)
	if err := console.Print(out, false, list); err != nil {
		return err
	}
	fmt.Fprintln(out)
	read := func(p string) string {
		data, _ := os.ReadFile(stagedPath(dir, p)) // missing: not in the backup
		return string(data)
	}
	if text := snmp.Restored(read("/etc/snmpd.conf"), read("/etc/pf.d/snmp.conf"), read("/etc/rc.conf.local")); text != "" {
		console.Fdetail(out, "snmp", text)
	}
	console.Fdetail(out, "note", "check these entries before the system goes live")
	return nil
}

func stagedPath(dir, p string) string { return filepath.Join(dir, filepath.FromSlash(p)) }

var (
	roleLine = regexp.MustCompile(`^([A-Z]+)_IF=([a-z]+[0-9]+)$`)
	// Interfaces made by software exist only after the restore.
	softwareCard = regexp.MustCompile(`^(carp|vlan|trunk|aggr|veb|vport|bridge)[0-9]+$`)
)

// cardRoles returns the roles by network card, several separated by blanks.
// current is /etc/gateos/roles, which gatectl keeps when roles move; the
// files of the installation count for systems whose roles are on interfaces
// made by software and do not name the network cards below. hostnames has
// the files hostname.if by interface: that of a shared address, of a VLAN and
// of a link aggregation names what it is on.
func cardRoles(current string, installed []string, hostnames map[string]string) map[string]string {
	var resolved []string
	for line := range strings.SplitSeq(current, "\n") {
		if m := roleLine.FindStringSubmatch(strings.TrimSpace(line)); m != nil {
			for _, name := range cardsBelow(m[2], hostnames, 0) {
				resolved = append(resolved, m[1]+"_IF="+name)
			}
		}
	}
	current = strings.Join(resolved, "\n")
	read := func(texts ...string) (map[string]string, bool) {
		r, hardware := map[string]string{}, true
		for line := range strings.SplitSeq(strings.Join(texts, "\n"), "\n") {
			if m := roleLine.FindStringSubmatch(strings.TrimSpace(line)); m != nil {
				r[m[2]] = strings.TrimSpace(r[m[2]] + " " + m[1])
				hardware = hardware && !softwareCard.MatchString(m[2])
			}
		}
		return r, hardware
	}
	if r, hardware := read(current); len(r) > 0 && hardware {
		return r
	}
	r, _ := read(installed...)
	return r
}

var (
	aggrFile  = regexp.MustCompile(`^/etc/hostname\.aggr[0-9]$`)
	aggrLine  = regexp.MustCompile(`(?m)^lladdr ([0-9a-f:]{17})$`)
	firstPort = regexp.MustCompile(`(?m)^trunkport ([a-z]+[0-9]+)$`)
)

// ownAddress gives a restored link aggregation the MAC address of its first
// network card on this machine: that of the saved machine may still be in
// the network. address returns "" for a card that is not there.
func ownAddress(text string, address func(string) string) string {
	m := firstPort.FindStringSubmatch(text)
	old := aggrLine.FindStringSubmatch(text)
	if m == nil || old == nil {
		return text
	}
	for _, port := range firstPort.FindAllStringSubmatch(text, -1) {
		if address(port[1]) == old[1] {
			return text
		}
	}
	if mac := address(m[1]); mac != "" {
		return strings.Replace(text, "lladdr "+old[1], "lladdr "+mac, 1)
	}
	return text
}

var belowLine = regexp.MustCompile(`(?m)^(?:[^#\n]* )?(?:carpdev|parent|trunkport) ([a-z]+[0-9]+)(?: |$)`)

// cardsBelow returns the network cards an interface uses, itself if its file
// names none.
func cardsBelow(name string, hostnames map[string]string, depth int) []string {
	found := belowLine.FindAllStringSubmatch(hostnames[name], -1)
	if !softwareCard.MatchString(name) || len(found) == 0 || depth > 3 {
		return []string{name}
	}
	var out []string
	for _, m := range found {
		out = append(out, cardsBelow(m[1], hostnames, depth+1)...)
	}
	return out
}

// rewritten selects the files whose interface names follow a remapping.
func rewritten(p string) bool {
	switch {
	case p == "/etc/pf.conf", p == "/etc/rc.conf.local", p == "/etc/mygate", p == "/etc/gateos/roles":
		return true
	case strings.HasPrefix(p, "/etc/pf.d/"), strings.HasPrefix(p, "/etc/gateos/") && strings.HasSuffix(p, ".conf"):
		return true
	case strings.HasPrefix(p, "/etc/hostname."):
		return true
	}
	return false
}

// deviceFiles belong to the installed device, not to the configuration:
// the disk identifiers in fstab, the boot console, the firmware for the
// hardware and the random seed. A restore keeps those of the target.
var deviceFiles = []string{"/etc/fstab", "/etc/boot.conf", "/etc/firmware", "/etc/random.seed"}

// withoutDevice leaves out the files bound to the device and returns those
// that were left out.
func withoutDevice(changes []sysbackup.Change) (kept []sysbackup.Change, left []string) {
	for _, c := range changes {
		i := slices.IndexFunc(deviceFiles, func(p string) bool { return c.Path == p || strings.HasPrefix(c.Path, p+"/") })
		if i < 0 {
			kept = append(kept, c)
		} else if !slices.Contains(left, deviceFiles[i]) {
			left = append(left, deviceFiles[i])
		}
	}
	return kept, left
}
