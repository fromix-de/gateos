package pair

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/fromix-de/gateos/internal/change"
	"github.com/fromix-de/gateos/internal/command"
	"github.com/fromix-de/gateos/internal/cron"
	"github.com/fromix-de/gateos/internal/ctl/accounts"
	"github.com/fromix-de/gateos/internal/ctl/dns"
	"github.com/fromix-de/gateos/internal/ctl/maintenance"
	"github.com/fromix-de/gateos/internal/ctl/mgmt"
	"github.com/fromix-de/gateos/internal/ctl/netcfg"
	"github.com/fromix-de/gateos/internal/ctl/syslog"
	"github.com/fromix-de/gateos/internal/ctl/sysset"
	"github.com/fromix-de/gateos/internal/profile"
	"github.com/fromix-de/gateos/internal/sshclient"
	"github.com/fromix-de/libgate/atomicfile"
	"github.com/fromix-de/libgate/gatectl"
	"github.com/fromix-de/libgate/rootfile"
)

const (
	dir        = change.Dir + "/pair" // root only
	recordFile = dir + "/pair.json"
	stageFile  = dir + "/stage.json"
	identity   = dir + "/id_ed25519"
	knownHosts = dir + "/known_hosts"
	onceKey    = dir + "/once"
	onceHosts  = dir + "/once_hosts"

	home       = "/var/gatepair"
	keysFile   = home + "/.ssh/authorized_keys"
	hostKeyPub = "/etc/ssh/ssh_host_ed25519_key.pub"
	doasFile   = "/etc/doas.conf"
	pfFile     = "/etc/pf.conf"
	pfTable    = "pair_node"

	systemFile = "/etc/gateos/system.conf"
	nodeFile   = "/etc/gateos/node.conf"
	// OrderFile holds card, address and code for the first start of a second
	// node; the installer writes it.
	OrderFile = "/etc/gateos/pair-join"

	lockWait = 10 * time.Second
	answers  = 30 * time.Second // an answer of the partner
	adopting = 3 * time.Minute  // an answer that waits for the product
)

func run(name string, args ...string) error {
	out, problem, err := command.Exchange(2*time.Minute, nil, 1<<20, name, args...)
	if err != nil {
		return fmt.Errorf("%w %s", err, sshclient.Printable(problem+" "+string(out)))
	}
	return nil
}

func root() error {
	if os.Geteuid() != 0 {
		return errors.New("only root may do this")
	}
	return nil
}

// installed is the product of this appliance.
func installed() (product, error) {
	d, err := profile.Installed()
	if err != nil {
		return product{}, err
	}
	if !d.HasProduct() {
		return product{}, errors.New("a pair needs a product, this system has none")
	}
	p := product{
		data: d.Data(), exchange: "pair", secretDir: d.SecretDir(), secrets: d.Secrets(), section: d.ListenSection(),
		config: d.Config(), settings: d.Settings(),
		wait: 2 * time.Minute, poll: time.Second,
		reload: func() error {
			args, input := d.Reload()
			_, problem, err := command.Exchange(2*time.Minute, []byte(input), 1<<20, d.Program(), append([]string{"-config", d.Config()}, args...)...)
			if err != nil {
				return fmt.Errorf("the product did not take over the new private files: %w %s", err, sshclient.Printable(problem))
			}
			return nil
		},
	}
	reader := d.SecretUser()
	if reader == "" {
		reader = d.Account()
	}
	var ok [4]bool
	p.uid, ok[0] = rootfile.LookupUID(d.Account())
	p.gid, ok[1] = rootfile.LookupGID(d.Account())
	p.secretUID, ok[2] = rootfile.LookupUID(reader)
	p.secretGID, ok[3] = rootfile.LookupGID(reader)
	if slices.Contains(ok[:], false) {
		return p, errors.New("the accounts of the product are missing, is it installed?")
	}
	return p, nil
}

// --- Record -------------------------------------------------------------------

func readRecord() (*record, error) {
	if _, err := os.Lstat(recordFile); errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	r := new(record)
	return r, change.ReadJSON(recordFile, r)
}

// update changes the record while no other process does. fn gets nil without
// a pair and returns the record to keep.
func update(fn func(*record) (*record, error)) error {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	unlock, err := gatectl.LockDir(dir, lockWait)
	if err != nil {
		return err
	}
	defer unlock()
	r, err := readRecord()
	if err != nil {
		return err
	}
	if r, err = fn(r); err != nil {
		return err
	}
	if r == nil {
		return ignoreMissing(os.Remove(recordFile))
	}
	return change.WriteJSON(recordFile, r)
}

// --- Access of the partner ------------------------------------------------------

// allow lets the partner log in with one line of authorized_keys that runs
// gatectl with argument.
func allow(keys, argument string) error {
	if _, err := user.Lookup(Account); errors.As(err, new(user.UnknownUserError)) {
		// The password stays locked. sshd(8) runs the forced command with
		// the login shell; the files belong to root, so that the account
		// cannot change what it may do.
		if err = change.SyncAccounts(run("/usr/sbin/useradd", "-d", home, "-g", "=uid", "-L", "daemon", "-s", "/bin/sh", "-c", "gateOS partner node", Account)); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	for _, d := range []string{home, filepath.Dir(keysFile)} {
		if err := os.MkdirAll(d, 0755); err != nil {
			return err
		}
		if err := errors.Join(os.Chown(d, 0, 0), os.Chmod(d, 0755)); err != nil {
			return err
		}
	}
	other := Pairing
	if argument == Pairing {
		other = Serve
	}
	if err := setDoas(map[string]bool{doasRule(argument): true, doasRule(other): false}); err != nil {
		return err
	}
	return change.WriteFile(keysFile, []byte(keys), 0644)
}

// deny ends every access of the partner; the key goes first.
func deny() error {
	errs := []error{ignoreMissing(os.Remove(keysFile)),
		setDoas(map[string]bool{doasRule(Pairing): false, doasRule(Serve): false})}
	if _, err := user.Lookup(Account); err == nil {
		errs = append(errs, change.SyncAccounts(run("/usr/sbin/userdel", Account)))
	}
	return errors.Join(append(errs, os.RemoveAll(home), setTable(""))...)
}

func setDoas(rules map[string]bool) error {
	text, _, err := change.ReadText(doasFile)
	if err != nil {
		return err
	}
	next := text
	for _, line := range []string{doasRule(Pairing), doasRule(Serve)} {
		next = change.WithLine(next, line, rules[line])
	}
	if next == text {
		return nil
	}
	work, err := os.MkdirTemp("", "gatectl-pair-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)
	if err = change.ValidateFile(work, "doas.conf", next, "/usr/bin/doas", "-C"); err != nil {
		return err
	}
	return change.WriteFile(doasFile, []byte(next), 0600)
}

// setTable tells the packet filter the address of the partner. The table is
// empty after a start of the system; Boot fills it again.
func setTable(address string) error {
	if address == "" {
		return run("/sbin/pfctl", "-q", "-t", pfTable, "-T", "flush")
	}
	return run("/sbin/pfctl", "-q", "-t", pfTable, "-T", "replace", address)
}

func checkRules() error {
	text, err := os.ReadFile(pfFile)
	if err != nil {
		return err
	}
	if !strings.Contains(string(text), "from <"+pfTable+"> ") || !strings.Contains(string(text), rulesInclude) {
		return fmt.Errorf("%s has no rules for the partner node; it has local changes, compare it with %s.gateos-new", pfFile, pfFile)
	}
	return nil
}

func setCron(present bool) error { return cron.Set(cronLine, present) }

// --- Connection to the partner --------------------------------------------------

func call(address, identity, hosts string, learn bool, q request) (answer, error) {
	data, err := json.Marshal(q)
	if err != nil {
		return answer{}, err
	}
	timeout := answers
	if q.Op == opAdopt || q.Op == opJoin || q.Op == opApply || q.Op == opConfirm {
		timeout = adopting
	}
	out, problem, err := command.Exchange(timeout, data, maxMessage, "/usr/bin/ssh", sshArgs(address, identity, hosts, learn)...)
	if err != nil {
		if strings.Contains(problem, "Permission denied") {
			return answer{}, errDenied
		}
		if problem == "" {
			problem = err.Error()
		}
		return answer{}, fmt.Errorf("%w to %s: %s", errUnreachable, address, sshProblem(problem))
	}
	var a answer
	if err = json.Unmarshal(out, &a); err != nil {
		return answer{}, fmt.Errorf("unexpected answer of %s: %w", address, err)
	}
	return a, nil
}

func partnerOf(r *record, mine func() (status, error)) remote {
	return remote{mine: mine, call: func(q request) (answer, error) {
		a, err := call(r.Address, identity, knownHosts, false, q)
		if errors.Is(err, errDenied) {
			err = errors.New("the partner refuses the key of this node; was the pair ended there?")
		}
		return a, err
	}}
}

// newIdentity creates the lasting key of this node.
func newIdentity() (string, error) {
	for _, path := range []string{identity, identity + ".pub"} {
		if err := ignoreMissing(os.Remove(path)); err != nil {
			return "", err
		}
	}
	if err := run("/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "gateOS pair", "-f", identity); err != nil {
		return "", err
	}
	if err := errors.Join(atomicfile.SyncDir(identity), atomicfile.SyncDir(identity+".pub")); err != nil {
		return "", err
	}
	return readKey(identity + ".pub")
}

func readKey(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	key, err := parseKey(string(data))
	if err != nil {
		return "", fmt.Errorf("%s: %w", path, err)
	}
	return sshclient.KeyLine(key), nil
}

// --- First node -------------------------------------------------------------------

// Plan is the check of Add for the question before the change.
type Plan struct {
	Name, Address string
	Cards         []string
	link          string
	node          []card
}

// PlanAdd checks a new second node. link names a free card between the
// nodes; without it they use the management network.
func PlanAdd(link, host string, addresses []string) (*Plan, error) {
	if err := errors.Join(root(), checkRules()); err != nil {
		return nil, err
	}
	r, err := readRecord()
	if err != nil {
		return nil, err
	}
	if r != nil && (r.Phase == phasePaired || !r.First) {
		return nil, fmt.Errorf("this node is paired with %s, end the pair first", r.Partner)
	}
	if err = sysset.ValidHost(host); err != nil {
		return nil, err
	}
	if host == sysset.Info("").Hostname {
		return nil, errors.New("the second node needs another host name")
	}
	s, err := netcfg.State()
	if err != nil {
		return nil, err
	}
	own, err := cards(s)
	if err != nil {
		return nil, err
	}
	p := &Plan{Name: host, link: link}
	if p.node, err = partnerCards(own, addresses); err != nil {
		return nil, err
	}
	for _, c := range p.node {
		p.Cards = append(p.Cards, c.name+" "+c.addresses().String())
	}
	if p.Address = managementOf(p.node); link != "" {
		p.Address = linkSecond
		return p, checkLink(s, link)
	}
	return p, nil
}

// checkLink: the card is free or was the connection of an earlier pair,
// which leaves the address on it.
func checkLink(s gatectl.State, link string) error {
	for _, i := range s.Interfaces {
		if i.Name != link {
			continue
		}
		if i.Mode == gatectl.ModeUnused || len(i.Roles) == 0 && i.Rdomain == 0 &&
			(i.Address == linkFirst+linkPrefix || i.Address == linkSecond+linkPrefix) {
			return nil
		}
		return fmt.Errorf("%s is in use, the connection between the nodes needs a free network card", link)
	}
	return fmt.Errorf("there is no network card %s", link)
}

func setLink(link, address string) error {
	s, err := netcfg.State()
	if err != nil {
		return err
	}
	if err = checkLink(s, link); err != nil {
		return err
	}
	change := gatectl.NetChange{Kind: gatectl.KindAdd, Interface: link, Mode: "static", Address: address + linkPrefix}
	for _, i := range s.Interfaces {
		if i.Name != link || i.Mode == gatectl.ModeUnused {
			continue
		}
		if i.Address == change.Address {
			return nil
		}
		change.Kind = gatectl.KindAddress
	}
	_, _, err = netcfg.Apply([]gatectl.NetChange{change}, s.Revision, "gatectl ha")
	return err
}

// Add opens the pairing and returns the code and its end.
func Add(p *Plan, actor string) (string, time.Time, error) {
	product, err := installed()
	if err != nil {
		return "", time.Time{}, err
	}
	code := newCode()
	s, err := derive(code)
	if err != nil {
		return "", time.Time{}, err
	}
	public, err := publicKey(s.login)
	if err != nil {
		return "", time.Time{}, err
	}
	if p.link != "" {
		if err = setLink(p.link, linkFirst); err != nil {
			return "", time.Time{}, err
		}
	}
	if err = product.create(); err != nil {
		return "", time.Time{}, err
	}
	until := time.Now().Add(Validity).Truncate(time.Second)
	err = update(func(r *record) (*record, error) {
		if r != nil && r.Phase == phasePaired {
			return nil, errors.New("this node has been paired in the meantime")
		}
		r = &record{Phase: phaseWaiting, First: true, Partner: p.Name, Address: p.Address, Link: p.link, Expires: until, Proof: s.proof}
		for _, c := range p.node {
			r.Node = append(r.Node, c.offer()...)
		}
		if err := errors.Join(allow(authorizedKey(public, p.Address, Pairing, until), Pairing), setTable(p.Address)); err != nil {
			return nil, errors.Join(err, deny())
		}
		return r, nil
	})
	if err != nil {
		return "", time.Time{}, err
	}
	syslog.Logf("%s: pairing with %s (%s) opened until %s", actor, p.Name, p.Address, until.Format(time.DateTime))
	return code, until, nil
}

// waiting returns the record while a code is open.
func waiting(r *record) error {
	if r == nil || !r.First || !r.open(time.Now()) {
		return errors.New("no pairing is open")
	}
	return nil
}

func offer() ([]byte, error) {
	r, err := readRecord()
	if err == nil {
		err = waiting(r)
	}
	if err != nil {
		return nil, err
	}
	line, err := readKey(hostKeyPub)
	if err != nil {
		return nil, err
	}
	host, err := parseKey(line)
	if err != nil {
		return nil, err
	}
	return proveWith(r.Proof, host), nil
}

// accept exchanges the lasting keys. The code is used up when the answer is
// ready, whether the second node receives it or not.
func accept(j joinRequest) (*welcome, error) {
	var w *welcome
	err := update(func(r *record) (*record, error) {
		if err := waiting(r); err != nil {
			return nil, err
		}
		host, err := parseKey(j.HostKey)
		if err != nil {
			return nil, err
		}
		public, err := parseKey(j.PublicKey)
		if err != nil {
			return nil, err
		}
		v, err := current(r)
		if err != nil {
			return nil, err
		}
		if err = matchCards(v.cards, j.Cards); err != nil {
			return nil, err
		}
		answer := &welcome{Name: sysset.Info("").Hostname}
		if answer.SystemConf, err = v.systemConf(); err != nil {
			return nil, err
		}
		product, err := installed()
		if err != nil {
			return nil, err
		}
		if answer.Secrets, err = product.Secrets(); err != nil {
			return nil, err
		}
		if answer.PublicKey, err = newIdentity(); err != nil {
			return nil, err
		}
		if err = change.WriteFile(knownHosts, []byte(r.Address+" "+sshclient.KeyLine(host)+"\n"), 0600); err != nil {
			return nil, err
		}
		if err = allow(authorizedKey(sshclient.KeyLine(public), r.Address, Serve, time.Time{}), Serve); err != nil {
			return nil, err
		}
		if err = setCron(true); err != nil {
			return nil, err
		}
		r.joined(sshclient.KeyLine(host), sshclient.KeyLine(public))
		// The answer has only what a new system needs; the first
		// comparisons bring the rest.
		r.Open = slices.Sorted(maps.Keys(systemGroups))
		w = answer
		return r, nil
	})
	if err != nil {
		syslog.Logf("pairing refused: %s", sshclient.Printable(err.Error()))
		return nil, err
	}
	syslog.Logf("pairing: keys exchanged with the second node")
	return w, nil
}

// current reads the values of this node the partner starts with. They come
// from the files in use, not from the installation.
func current(r *record) (values, error) {
	s, err := netcfg.State()
	if err != nil {
		return values{}, err
	}
	own, err := cards(s)
	if err != nil {
		return values{}, err
	}
	p, err := profile.Installed()
	if err != nil {
		return values{}, err
	}
	info, access := sysset.Info(""), mgmt.Access()
	if err = access.Error.Err(); err != nil {
		return values{}, err
	}
	system, err := os.ReadFile(systemFile)
	if err != nil {
		return values{}, err
	}
	conf := parseConf(string(system))
	v := values{host: r.Partner, domain: info.Domain, ntp: info.NTPServers, zone: info.Zone, proxy: conf["HTTP_PROXY"],
		extensions: conf["EXTENSIONS"], management: access.Sources, clientACL: access.Clients, clientsName: p.ClientsName()}
	var given []string
	for _, n := range r.Node {
		name, address, _ := strings.Cut(n, "=")
		role := map[string]string{"svc": "int", "all": "mgmt"}[name]
		if role == "" {
			role = name
		}
		given = append(given, role+"="+address)
	}
	if v.cards, err = partnerCards(own, given); err != nil {
		return values{}, err
	}
	local := dns.Local()
	if err = local.Error.Err(); err != nil {
		return values{}, err
	}
	v.dns = local.Servers
	if s.ServiceRdomain() == 1 {
		if v.serviceDNS, err = dns.Servers(); err != nil {
			return values{}, err
		}
	}
	v.admin, v.hash, err = administrator(conf["ADMIN_USER"])
	return v, err
}

// administrator returns the account the partner starts with: the one of the
// installation, or the first one if it no longer exists.
func administrator(first string) (name, hash string, err error) {
	list, err := accounts.List(accounts.Admin)
	if err != nil {
		return "", "", err
	}
	if len(list) == 0 {
		return "", "", errors.New("there is no administrator account")
	}
	name = list[0].Name
	if slices.ContainsFunc(list, func(a gatectl.Account) bool { return a.Name == first }) {
		name = first
	}
	hash, err = passwordOf(name)
	return name, hash, err
}

// --- Second node ------------------------------------------------------------------

// CheckJoin checks whether this node can join a pair.
func CheckJoin(link, address string) (string, error) {
	if err := errors.Join(root(), checkRules()); err != nil {
		return "", err
	}
	if r, err := readRecord(); err != nil {
		return "", err
	} else if r != nil {
		return "", errors.New("this node belongs to a pair, end it first")
	}
	s, err := netcfg.State()
	if err != nil {
		return "", err
	}
	if s.Pending != nil || mgmt.Pending() != nil {
		return "", errors.New("a change is waiting for confirmation")
	}
	if link != "" {
		return linkFirst, checkLink(s, link)
	}
	ip, err := nodeAddress(address)
	return ip.String(), err
}

// Join exchanges the keys with the first node and configures this one. The
// system restarts afterwards.
func Join(link, address, code string) error {
	if link != "" {
		if err := setLink(link, linkSecond); err != nil {
			return err
		}
	}
	if err := exchange(link, address, code); err != nil {
		return err
	}
	if err := finish(); err != nil {
		return fmt.Errorf("the keys are exchanged, but the configuration is not complete; restart the system to continue: %w", err)
	}
	return nil
}

// exchange uses the code and keeps the answer of the first node.
func exchange(link, address, code string) (err error) {
	s, err := derive(code)
	if err != nil {
		return err
	}
	if err = os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	remove := func() error {
		return errors.Join(ignoreMissing(os.Remove(onceKey)), ignoreMissing(os.Remove(onceHosts)))
	}
	if err = remove(); err != nil {
		return err
	}
	defer func() { err = errors.Join(err, remove()) }()
	key, err := privateKey(s.login)
	if err != nil {
		return err
	}
	if err = change.WriteFile(onceKey, key, 0600); err != nil {
		return err
	}
	ask := func(learn bool, q request) (answer, error) {
		a, err := call(address, onceKey, onceHosts, learn, q)
		if err == nil && a.Error != "" {
			err = fmt.Errorf("the first node refuses: %s", sshclient.Printable(a.Error))
		}
		return a, err
	}
	// The first connection only asks for the proof over the host key. The
	// second one accepts no other key.
	a, err := ask(true, request{Op: opOffer})
	if err != nil {
		return err
	}
	recorded, err := os.ReadFile(onceHosts)
	if err != nil {
		return err
	}
	host, err := recordedKey(recorded, address)
	if err != nil {
		return err
	}
	if !s.proven(host, a.Proof) {
		return errors.New("the system that answers does not know the code, nothing was sent to it")
	}
	state, err := netcfg.State()
	if err != nil {
		return err
	}
	j := joinRequest{Cards: offered(state)}
	if j.HostKey, err = readKey(hostKeyPub); err != nil {
		return err
	}
	if j.PublicKey, err = newIdentity(); err != nil {
		return err
	}
	if a, err = ask(false, request{Op: opJoin, Join: &j}); err != nil {
		return err
	}
	if a.Welcome == nil {
		return errors.New("the first node sent no configuration")
	}
	if _, err = parseKey(a.Welcome.PublicKey); err != nil {
		return err
	}
	if err = sysset.ValidHost(a.Welcome.Name); err != nil {
		return err
	}
	return change.WriteJSON(stageFile, stage{Welcome: *a.Welcome, Address: address, Link: link, HostKey: sshclient.KeyLine(host)})
}

// finish applies the answer of the first node. Every step can be repeated,
// so a restart in between continues here.
func finish() error {
	started := time.Now().Add(-time.Minute) // the exchange of the keys included
	data, err := os.ReadFile(stageFile)
	if err != nil {
		return err
	}
	var s stage
	if err = json.Unmarshal(data, &s); err != nil {
		return fmt.Errorf("%s: %w", stageFile, err)
	}
	m, err := maintenance.Lock()
	if err != nil {
		return err
	}
	defer m.Close()
	product, err := installed()
	if err != nil {
		return err
	}
	if err = configure(s.Welcome.SystemConf); err != nil {
		return err
	}
	if err = product.writeSecrets(s.Welcome.Secrets); err != nil {
		return err
	}
	if err = product.create(); err != nil {
		return err
	}
	host, err := parseKey(s.HostKey)
	if err != nil {
		return err
	}
	public, err := parseKey(s.Welcome.PublicKey)
	if err != nil {
		return err
	}
	if err = change.WriteFile(knownHosts, []byte(s.Address+" "+sshclient.KeyLine(host)+"\n"), 0600); err != nil {
		return err
	}
	if err = allow(authorizedKey(sshclient.KeyLine(public), s.Address, Serve, time.Time{}), Serve); err != nil {
		return err
	}
	if err = setCron(true); err != nil {
		return err
	}
	r := &record{Partner: s.Welcome.Name, Address: s.Address, Link: s.Link}
	r.joined(sshclient.KeyLine(host), sshclient.KeyLine(public))
	if err = update(func(*record) (*record, error) { return r, nil }); err != nil {
		return err
	}
	if err = bindProduct(product); err != nil {
		return err
	}
	syslog.Logf("pairing: configuration of %s adopted, the system restarts", r.Partner)
	// The stage is the only way back after a power failure: it goes last.
	if err = change.SyncChanged(started, "/etc", "/var/db", "/var/cron", "/var/unbound/etc", "/var/gatepair"); err != nil {
		return err
	}
	if err = errors.Join(ignoreMissing(os.Remove(OrderFile)), os.Remove(stageFile), m.Close()); err != nil {
		return err
	}
	_, err = sysset.Power("reboot")
	return err
}

// bindProduct lets the product listen on the addresses of the cards. Its
// service stays off until the system has restarted.
func bindProduct(p product) error {
	s, err := netcfg.State()
	if err != nil {
		return err
	}
	own, err := cards(s)
	if err != nil {
		return err
	}
	if err = run("/usr/sbin/rcctl", "stop", filepath.Base(p.data)); err != nil {
		return err
	}
	return p.bind(own)
}

// configure writes the native files from the system.conf of the first node,
// in the same way as the installer.
func configure(text string) error {
	conf := parseConf(text)
	admin, hash := conf["ADMIN_USER"], conf["ADMIN_HASH"]
	if err := errors.Join(accounts.ValidName(admin), accounts.ValidHash(hash)); err != nil {
		return err
	}
	if p, err := profile.Installed(); err != nil || conf["EXTENSIONS"] != p.Name {
		return errors.Join(err, errors.New("the first node has another product"))
	}
	s, err := netcfg.State()
	if err != nil {
		return err
	}
	node, err := os.ReadFile(nodeFile)
	if err != nil {
		return err
	}
	if err = change.WriteFile(nodeFile, []byte(withInterfaces(string(node), s)), 0600); err != nil {
		return err
	}
	next := systemFile + ".pair"
	if err := change.WriteFile(next, []byte(text), 0600); err != nil {
		return err
	}
	if err := run("/usr/local/sbin/gateos-config", "check", next); err != nil {
		return errors.Join(err, os.Remove(next))
	}
	if err := os.Rename(next, systemFile); err != nil {
		return err
	}
	if err := run("/usr/bin/env", "GATEOS_INSTALLING=yes", "/usr/local/sbin/gateos-config", "install"); err != nil {
		return err
	}
	// gateos-config keeps the password of an account that exists.
	if err := accounts.SetHash(admin, hash); err != nil {
		return err
	}
	list, err := accounts.List(accounts.Admin)
	if err != nil {
		return err
	}
	for _, a := range list {
		if a.Name == admin {
			continue
		}
		if _, err = accounts.Sync(accounts.Admin, gatectl.Account{Name: a.Name}); err != nil {
			return err
		}
	}
	// The last change of the network belongs to the replaced configuration.
	return ignoreMissing(os.Remove(change.Dir + "/net-previous.json"))
}

// --- Both nodes -------------------------------------------------------------------

// node is the product state of this node together with its system settings.
type node struct {
	product
	record *record
}

func (n node) Status() (status, error) {
	s, err := n.product.Status()
	if err != nil {
		return s, err
	}
	state, err := netcfg.State()
	if err != nil {
		return s, err
	}
	v, err := look()
	if err != nil {
		return s, err
	}
	s.Host = sysset.Info("").Hostname
	s.System, s.Cards, s.Groups, s.Open = Version, offered(state), systemGroups.digests(), n.record.Open
	s.Active, s.Held = v.active, v.held
	return s, nil
}

// Answer serves the partner; sshd(8) runs it for the account.
func Answer(argument string, in io.Reader, out io.Writer) error {
	if err := root(); err != nil {
		return err
	}
	product, err := installed()
	if err != nil {
		return err
	}
	r, err := readRecord()
	if err != nil {
		return err
	}
	if r == nil {
		r = &record{}
	}
	s := server{offer: offer, join: accept, local: node{product, r}, leave: func() error { return end("the partner") },
		read: readSetting, apply: applySetting, confirm: confirmChange,
		ready: ready, yield: yield, prefer: func(side string, wait int) error { return setPrefer(side, wait, "the partner") }}
	s.contact = func(mine, theirs status) error {
		err := update(func(r *record) (*record, error) {
			if r == nil {
				return nil, errors.New("this node belongs to no pair")
			}
			r.contacted(mine, theirs, time.Now())
			return r, nil
		})
		if err == nil {
			err = refreshStatus()
		}
		return err
	}
	return s.serve(argument, in, out)
}

// refreshStatus notes the role of this node and tells the product.
func refreshStatus() error { return watch(nil) }

// watch notes the role of this node after a contact with the partner, or
// after an attempt with a problem.
func watch(problem error) error {
	v, err := look()
	if err != nil {
		return err
	}
	if v.active && v.stay {
		// The partner failed: this node is the master again.
		if err = ignoreMissing(os.Remove(stayMark)); err != nil {
			return err
		}
		v.stay = false
	}
	var now *record
	err = update(func(r *record) (*record, error) {
		if r == nil {
			return nil, nil
		}
		for _, line := range r.observe(v, problem != nil, time.Now()) {
			syslog.Logf("pair with %s: %s", r.Partner, line)
		}
		now = r
		return r, nil
	})
	if err != nil || now == nil {
		return err
	}
	if now.release(problem != nil, v.heldSince, time.Now()) {
		if err = demote(heldMark, demoteHeld, false); err != nil {
			return err
		}
		now.Held = false
		if err = update(func(r *record) (*record, error) {
			if r != nil {
				r.Held = false
			}
			return r, nil
		}); err != nil {
			return err
		}
	}
	product, err := installed()
	if err != nil {
		return err
	}
	return product.tell(now.status(sysset.Info("").Hostname, time.Now()))
}

// Sync is the work of a minute on each node: it sends changed settings,
// compares the product states on the second node, and notes the role. cron(8)
// runs it without prefer, which decides a conflict. A problem is noted in
// the record and logged when it changes.
func Sync(prefer string) error {
	if err := root(); err != nil {
		return err
	}
	r, err := readRecord()
	if err != nil || r == nil || r.Phase == phaseWaiting {
		return err
	}
	if err = maintenance.Check(); err != nil {
		return errors.Join(err, watch(nil))
	}
	unlock, err := lockSync()
	if err != nil {
		return err
	}
	defer unlock()
	// A change of the roles that was interrupted.
	if err = demote(switchMark, demoteSwitch, false); err != nil {
		return err
	}
	return errors.Join(work(prefer), comeBack(), unite())
}

func work(prefer string) error {
	r, err := readRecord()
	if err != nil || r == nil {
		return err
	}
	problem := settle(r, prefer)
	if r, err = readRecord(); err != nil || r == nil {
		return errors.Join(problem, err)
	}
	// A group the partner refuses does not keep the product state from it.
	if (!r.First || prefer != "") && !errors.Is(problem, errUnreachable) {
		return errors.Join(compare(r, prefer, problem), syncRules(r.Link))
	}
	// The partner starts the comparisons. This node asks only when it has
	// just become the active one: is the partner still there?
	v, err := look()
	if err != nil {
		return errors.Join(problem, err)
	}
	err = noteProblem(problem)
	if problem == nil && r.takeover(v) {
		// Is the partner gone? Then its state may be newer, see observe.
		if lost := meet(); !errors.Is(lost, errUnreachable) {
			err = errors.Join(err, lost)
		}
	} else {
		err = errors.Join(err, watch(problem))
	}
	return errors.Join(problem, err, syncRules(r.Link))
}

// settle sends the settings changed here, or decides a conflict.
func settle(r *record, prefer string) error {
	switch prefer {
	case preferLocal:
		r.Open = with(r.Open, r.Different...)
		if err := markOpen(r.Open...); err != nil {
			return err
		}
		return sendOpen(r, true)
	case preferPartner:
		return fetch(r)
	}
	return sendOpen(r, false)
}

func noteProblem(problem error) error {
	return update(func(r *record) (*record, error) {
		if r == nil {
			return nil, nil
		}
		before := r.Error
		if r.Error = ""; problem != nil {
			r.Error = sshclient.Printable(problem.Error())
		}
		if r.Error != before {
			syslog.Logf("pair with %s: %s", r.Partner, describe(r, ""))
		}
		return r, nil
	})
}

// compare compares the product states once. unsent is the problem of the
// settings that were to be sent before.
func compare(r *record, prefer string, unsent error) error {
	product, err := installed()
	if err != nil {
		return err
	}
	if !r.First && r.Synced.IsZero() && prefer == "" {
		prefer = preferPartner // the second node starts with the state of the first
	}
	mine := node{product, r}
	c, problem := synchronize(mine, partnerOf(r, mine.Status), r.Secrets, prefer)
	err = update(func(now *record) (*record, error) {
		if now == nil {
			return nil, nil // the pair ended meanwhile
		}
		before := now.Result + now.Error
		if problem != nil {
			now.Error = sshclient.Printable(problem.Error())
		} else {
			now.compared(c.result, c.status, c.partner, time.Now())
			if unsent != nil {
				now.Error = sshclient.Printable(unsent.Error())
			}
		}
		if after := now.Result + now.Error; after != before || c.adopted != "" {
			syslog.Logf("pair with %s: %s", now.Partner, describe(now, c.adopted))
		}
		return now, nil
	})
	return errors.Join(unsent, problem, err, watch(problem))
}

// Leave ends the pair on both nodes. An unreachable partner does not keep
// this node from leaving; told then is false.
func Leave(actor string) (told bool, err error) {
	if err = root(); err != nil {
		return false, err
	}
	r, err := readRecord()
	if err != nil {
		return false, err
	}
	if r == nil {
		return false, errors.New("this node belongs to no pair")
	}
	if r.Phase != phaseWaiting {
		_, problem := partnerOf(r, nil).ask(request{Op: opLeave})
		told = problem == nil
	}
	return told, end(actor)
}

// giveUp leaves the shared addresses to the active node, which keeps them
// for the clients and for a new partner.
func giveUp() error {
	list, err := netcfg.Shares()
	if err != nil || len(list) == 0 {
		return err
	}
	want := netcfg.Sharing{}
	if viewOf(list).active {
		want.Shares = list
	}
	p, err := setSharing(want, "", "gatectl ha")
	if err == nil && p != nil {
		err = netcfg.Confirm(p.Token, "gatectl ha") // no address of its own changes
	}
	return errors.Join(err, demote(heldMark, demoteHeld, false), demote(switchMark, demoteSwitch, false), ignoreMissing(os.Remove(stayMark)))
}

func end(actor string) error {
	if err := giveUp(); err != nil {
		return err
	}
	product, err := installed()
	if err == nil {
		err = product.remove()
	}
	err = errors.Join(err, deny(), setCron(false))
	for _, path := range []string{identity, identity + ".pub", knownHosts} {
		err = errors.Join(err, ignoreMissing(os.Remove(path)))
	}
	if err == nil {
		err = update(func(*record) (*record, error) { return nil, nil })
	}
	if err == nil {
		syslog.Logf("%s: pair ended", actor)
	}
	return err
}

// Present reports whether this node belongs to a pair.
func Present() (bool, error) {
	r, err := readRecord()
	return r != nil, err
}

// Section describes the pair for gatectl show.
func Section() (Report, error) {
	r, err := readRecord()
	if err != nil {
		return Report{}, err
	}
	if r != nil {
		if v, problem := look(); problem != nil {
			r.Error = strings.TrimPrefix(r.Error+"; role not read: "+problem.Error(), "; ")
		} else {
			r.live(v)
		}
	}
	return report(r, sysset.Info("").Hostname, time.Now()), nil
}

// noteStart forgets the role and the comparison from before the start. The
// web interface would otherwise accept changes until the first comparison.
func noteStart() error {
	var now *record
	err := update(func(r *record) (*record, error) {
		if r != nil {
			r.started(time.Now())
		}
		now = r
		return r, nil
	})
	if err != nil || now == nil {
		return err
	}
	product, err := installed()
	if err != nil {
		return err
	}
	return product.tell(now.status(sysset.Info("").Hostname, time.Now()))
}

// Boot allows the partner in the packet filter and, on a second node that is
// not paired yet, exchanges the keys. The console asks for a new code until
// this succeeds: without it the node has no configuration.
func Boot() error {
	if err := root(); err != nil {
		return err
	}
	if _, err := os.Stat(stageFile); err == nil {
		return finish()
	}
	text, err := os.ReadFile(OrderFile)
	if errors.Is(err, fs.ErrNotExist) {
		r, err := readRecord()
		if err != nil {
			return err
		}
		if r == nil {
			// A restored backup has the account of the former partner.
			if _, err = user.Lookup(Account); err != nil {
				return nil
			}
			return errors.Join(deny(), setCron(false))
		}
		if err = setTable(r.Address); err != nil || r.Phase != phasePaired {
			return err
		}
		// The partner may have been changed while this node was down.
		if list, err := netcfg.Shares(); err != nil || len(list) == 0 {
			return err
		}
		return errors.Join(demote(heldMark, demoteHeld, true), noteStart())
	}
	if err != nil {
		return err
	}
	o, err := parseOrder(string(text))
	if err != nil {
		return err
	}
	console, err := os.OpenFile("/dev/console", os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer console.Close()
	if err = attend(console, o, func(code string) error { return exchange(o.link, o.address, code) }, time.Sleep); err != nil {
		return err
	}
	return finish()
}
