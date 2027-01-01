//go:build openbsd

package netcfg

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"maps"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/fromix-de/gateos/internal/change"
	"github.com/fromix-de/gateos/internal/command"
	"github.com/fromix-de/gateos/internal/ctl/dns"
	"github.com/fromix-de/gateos/internal/ctl/mgmt"
	"github.com/fromix-de/gateos/internal/ctl/snmp"
	"github.com/fromix-de/gateos/internal/ctl/syslog"
	"github.com/fromix-de/libgate/atomicfile"
	"github.com/fromix-de/libgate/gatectl"
)

const (
	pendingFile  = mgmt.NetPending
	previousFile = change.Dir + "/net-previous.json"
	lockFile     = change.Dir + "/net.lock"
	lockWait     = 2 * time.Minute // longer than a change that is taken back
	binary       = "/usr/local/sbin/gatectl"
	bootMessages = "/var/run/dmesg.boot"

	// A way back that fails, for example while the packet filter files are
	// locked, is tried again before it is given up.
	revertTries = 20
	revertPause = 30 * time.Second
)

// fileChange is one file of a change with its full text before and after.
type fileChange struct {
	Path         string      `json:"path"`
	Before       string      `json:"before"`
	BeforeExists bool        `json:"before_exists"`
	After        string      `json:"after"`
	AfterExists  bool        `json:"after_exists"`
	Mode         os.FileMode `json:"mode"`
}

// record is a change in progress or the last completed change.
type record struct {
	Token    string       `json:"token"`
	Deadline time.Time    `json:"deadline"`
	Summary  gatectl.Text `json:"summary"`
	Warning  gatectl.Text `json:"warning,omitzero"` // found while activating
	Undo     bool         `json:"undo,omitempty"`   // takes back the last change
	Mgmt     bool         `json:"mgmt"`
	Actor    string       `json:"actor"`
	Files    []fileChange `json:"files"`
	Servers  []string     `json:"servers,omitempty"` // DNS servers of the services

	State   serviceState `json:"state"`   // values for the way back
	Restore serviceState `json:"restore"` // values to set again (Rollback)
}

// lock serializes all network changes. The returned function unlocks.
func lock() (func(), error) {
	if os.Geteuid() != 0 {
		return nil, gatectl.Errorf("only root may do this")
	}
	f, err := change.LockFile(lockFile, lockWait, gatectl.Errorf("another change of the network is running"))
	if err != nil {
		return nil, err
	}
	return func() { f.Close() }, nil
}

// readConfig reads /etc/hostname.<if> of all interfaces and /etc/mygate.
func readConfig() (*config, error) {
	paths, err := filepath.Glob("/etc/hostname.*")
	if err != nil {
		return nil, err
	}
	files := map[string]file{}
	for _, p := range append(paths, mygate, dns.LocalFile, dns.ServiceFile) {
		optional := p == mygate || resolverOf(p) != ""
		if !optional && !validName(strings.TrimPrefix(p, "/etc/hostname.")) {
			continue
		}
		text, stamp, err := change.ReadText(p)
		if errors.Is(err, os.ErrNotExist) && optional {
			continue
		}
		if err != nil {
			return nil, err
		}
		files[p] = file{Text: text, Stamp: stamp}
	}
	c, err := parse(files)
	if err == nil {
		err = c.readHardware()
		c.resolvers, c.localDNS = earlierResolvers(), dns.LocalResolver()
	}
	return c, err
}

func (c *config) readHardware() error {
	var text [2]string
	for i, args := range [][]string{nil, {"-C"}} {
		out, err := command.Output(10*time.Second, "/sbin/ifconfig", args...)
		if err != nil {
			return err
		}
		text[i] = out
	}
	c.hardware, c.carpStates, c.links = parseHardware(text[0], text[1]), parseCarpStates(text[0]), map[string]hardware{}
	for _, h := range parseInterfaces(text[0]) {
		c.links[h.name] = h
	}
	messages, err := os.ReadFile(bootMessages)
	if err != nil {
		return err
	}
	for i, h := range c.hardware {
		// A card in a link aggregation shows the address of that one.
		if _, ok := c.bundleOf(h.name); ok {
			c.hardware[i].mac = bootAddress(string(messages), h.name)
		}
	}
	return nil
}

// CardAddress returns the MAC address of a network card itself, "" for one
// that is not there.
func CardAddress(name string) string {
	messages, err := os.ReadFile(bootMessages)
	if err != nil {
		return ""
	}
	return bootAddress(string(messages), name)
}

func live(name string) []string {
	i, err := net.InterfaceByName(name)
	if err != nil {
		return nil
	}
	addrs, err := i.Addrs()
	if err != nil {
		return nil
	}
	var out []string
	for _, a := range addrs {
		out = append(out, a.String())
	}
	return out
}

func readRecord(path string) (*record, error) {
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	var r record
	if err := change.ReadJSON(path, &r); err != nil || r.Token == "" {
		return nil, gatectl.Errorf("%s cannot be read, check it manually", path)
	}
	return &r, nil
}

func writeRecord(path string, r *record) error { return change.WriteJSON(path, r) }

// State reads the configuration together with an open or the last change.
func State() (gatectl.State, error) {
	unlock, err := lock()
	if err != nil {
		return gatectl.State{}, err
	}
	defer unlock()
	c, err := readConfig()
	if err != nil {
		return gatectl.State{}, err
	}
	s := c.state(live)
	if r, err := readRecord(pendingFile); err != nil {
		return s, err
	} else if r != nil {
		s.Pending = r.pending()
	}
	if r, err := readRecord(previousFile); err != nil {
		return s, err
	} else if r != nil {
		s.Previous, s.PreviousToken = r.Summary, r.Token
	}
	return s, nil
}

// Apply writes and activates changes in one step. When they touch the
// management network they stay open until Confirm; the returned Pending names
// them. They are taken back together.
func Apply(changes []gatectl.NetChange, revision, actor string) (*gatectl.Pending, gatectl.Text, error) {
	return apply(actor, func(before *config) (plan, error) {
		if revision == "" || revision != before.revision() {
			return plan{}, gatectl.Errorf("the network configuration has changed since it was shown")
		}
		return before.apply(changes...)
	})
}

func apply(actor string, compute func(*config) (plan, error)) (*gatectl.Pending, gatectl.Text, error) {
	unlock, err := lock()
	if err != nil {
		return nil, gatectl.Text{}, err
	}
	defer unlock()
	if r, err := readRecord(pendingFile); err != nil || r != nil {
		return nil, gatectl.Text{}, errors.Join(err, gatectl.Errorf("a change of the management network is open, confirm it first or wait until its time has run out"))
	}
	before, err := readConfig()
	if err != nil {
		return nil, gatectl.Text{}, err
	}
	p, err := compute(before)
	if err != nil {
		return nil, gatectl.Text{}, err
	}
	return execute(newRecord(before, p, actor), before)
}

// Shares reads the shared addresses and their state on this node.
func Shares() ([]Share, error) {
	unlock, err := lock()
	if err != nil {
		return nil, err
	}
	defer unlock()
	c, err := readConfig()
	if err != nil {
		return nil, err
	}
	if c.foreignCarp {
		return nil, errForeignCarp
	}
	return c.shares(), nil
}

// SetSharing sets up the shared addresses. Nothing to change is no error.
func SetSharing(want Sharing, actor string) (*gatectl.Pending, gatectl.Text, error) {
	p, summary, err := apply(actor, func(before *config) (plan, error) { return before.share(want) })
	if errors.Is(err, errNoChange) {
		return nil, gatectl.Text{}, nil
	}
	return p, summary, err
}

// PlanSharing checks the shared addresses without writing them.
func PlanSharing(want Sharing) (*Planned, error) {
	c, err := readConfig()
	if err != nil {
		return nil, err
	}
	p, err := c.share(want)
	if err != nil {
		return nil, err
	}
	return c.planned(p)
}

func newRecord(before *config, p plan, actor string) *record {
	r := &record{Summary: p.summary, Mgmt: p.mgmt, Actor: actor, Servers: p.servers}
	for path, text := range p.files {
		fc := fileChange{Path: path, After: text, AfterExists: text != "", Mode: 0640}
		if f, ok := before.files[path]; ok {
			fc.Before, fc.BeforeExists = f.Text, true
			if info, err := os.Stat(path); err == nil {
				fc.Mode = info.Mode().Perm()
			}
		} else if path == mygate {
			fc.Mode = 0644
		}
		r.Files = append(r.Files, fc)
	}
	return r
}

// begin checks that the services can follow the change, writes the open
// record and starts its guard. The lock of the packet filter files is held
// for all of it: a change of the access lists that is open blocks this one,
// since its worker could not recognise its rules after a new address, and
// afterwards the open record blocks those (package mgmt).
func begin(r *record, step *serviceStep) error {
	if err := r.checkResolvers(); err != nil {
		return err
	}
	held, err := change.LockRules(change.RulesWait)
	if err != nil {
		return err
	}
	defer held.Close()
	if step != nil {
		if r.State, err = step.check(); err != nil {
			return err
		}
	}
	if err = writeRecord(pendingFile, r); err != nil {
		return err
	}
	// Before the first change: the guard also takes back what this process
	// leaves unfinished if it ends early.
	if err = startGuard(r); err != nil {
		return errors.Join(err, os.Remove(pendingFile))
	}
	return nil
}

// checkResolvers lets unbound check the files with new DNS servers.
func (r *record) checkResolvers() error {
	for _, fc := range r.Files {
		if resolverOf(fc.Path) == "" || !fc.AfterExists {
			continue
		}
		dir, err := os.MkdirTemp("", "gatectl-dns-")
		if err != nil {
			return err
		}
		err = change.ValidateFile(dir, filepath.Base(fc.Path), fc.After, "/usr/sbin/unbound-checkconf")
		if err = errors.Join(err, os.RemoveAll(dir)); err != nil {
			return gatectl.Errorf("unbound rejects the configuration: %w", err)
		}
	}
	return nil
}

// silentServers names new DNS servers of the system that do not answer. They
// are reported, not refused: a server may only be down at the moment.
func (r *record) silentServers() gatectl.Text {
	for _, fc := range r.Files {
		if fc.Path == dns.LocalFile && fc.AfterExists {
			if silent := dns.Silent(dns.Local().Servers, "53", 3*time.Second); len(silent) > 0 {
				return gatectl.Textf("No answer from the DNS servers %s, check their address and reachability", strings.Join(silent, ", "))
			}
		}
	}
	return gatectl.Text{}
}

// execute installs a record, activates it and either completes it or, for
// the management network, leaves it open with a guard process.
func execute(r *record, before *config) (*gatectl.Pending, gatectl.Text, error) {
	defer change.Uninterrupted()()
	after, err := configAfter(before, r, false)
	if err != nil {
		return nil, gatectl.Text{}, err
	}
	token := make([]byte, 8)
	if _, err = rand.Read(token); err != nil {
		return nil, gatectl.Text{}, err
	}
	r.Token = hex.EncodeToString(token)
	r.setDeadline()
	cmds := commands(before, after)
	step := stepOf(cmds)
	if step != nil {
		step.restore = r.Restore
	}
	if err = begin(r, step); err != nil {
		return nil, gatectl.Text{}, err
	}
	if err = install(r, false); err != nil {
		return nil, gatectl.Text{}, errors.Join(err, install(r, true), os.Remove(pendingFile))
	}
	if err = run(cmds); err != nil {
		syslog.Logf("%s: %s failed: %v", r.Actor, r.Summary, err)
		if back := takeBack(r); back != nil {
			return nil, gatectl.Text{}, errors.Join(gatectl.Errorf("activation failed: %w", err), back)
		}
		return nil, gatectl.Text{}, gatectl.Errorf("activation failed, previous state restored: %w", err)
	}
	if step != nil && step.warning != nil {
		r.Warning = gatectl.Textf("the service of the product does not run, check it: %s", step.warning)
	}
	r.Warning = gatectl.JoinText(". ", r.Warning, r.silentServers(), duplicates())
	if err = snmp.Follow(); err != nil {
		r.Warning = gatectl.JoinText(". ", r.Warning, gatectl.TextOf(err))
	}
	// The time to confirm starts now, not before the services restarted.
	r.setDeadline()
	if err = writeRecord(pendingFile, r); err != nil {
		return nil, gatectl.Text{}, errors.Join(err, takeBack(r))
	}
	syslog.Logf("%s: %s", r.Actor, r.report())
	if !r.Mgmt {
		return nil, r.report(), complete()
	}
	return r.pending(), r.report(), nil
}

// report names the change with the warnings of its activation. They do not
// belong to the summary, which also names the change when it is taken back.
func (r *record) report() gatectl.Text { return gatectl.JoinText(". ", r.Summary, r.Warning) }

func (r *record) pending() *gatectl.Pending {
	return &gatectl.Pending{Token: r.Token, Deadline: r.Deadline, Summary: r.report(), Active: r.Deadline.Add(-gatectl.ConfirmWindow)}
}

func (r *record) setDeadline() {
	r.Deadline = time.Now().Add(gatectl.ConfirmWindow).UTC().Truncate(time.Second)
}

func startGuard(r *record) error {
	guard := command.Detached(binary, "_guard", r.Token)
	if err := guard.Start(); err != nil {
		return gatectl.Errorf("the watch over the time to confirm did not start: %w", err)
	}
	return guard.Process.Release()
}

// takeBack reverts a record and leaves what fails to the guard.
func takeBack(r *record) error {
	err := revert(r)
	if err == nil {
		return nil
	}
	r.Deadline = time.Now().UTC().Truncate(time.Second)
	return errors.Join(gatectl.Errorf("not completely taken back, trying again: %w", err), writeRecord(pendingFile, r), startGuard(r))
}

// stepOf returns the step of the services among commands.
func stepOf(cmds []step) *serviceStep {
	for _, c := range cmds {
		if c.services != nil {
			return c.services
		}
	}
	return nil
}

// installed reports whether all files are as the record left them.
func installed(r *record, c *config) bool {
	for _, fc := range r.Files {
		if f, ok := c.files[fc.Path]; ok != fc.AfterExists || f.Text != fc.After {
			return false
		}
	}
	return true
}

// configAfter parses the files of the configuration after the record, or
// before it when back is set.
func configAfter(base *config, r *record, back bool) (*config, error) {
	files := map[string]file{}
	maps.Copy(files, base.files)
	for _, fc := range r.Files {
		text, exists := fc.After, fc.AfterExists
		if back {
			text, exists = fc.Before, fc.BeforeExists
		}
		if exists {
			files[fc.Path] = file{Text: text}
		} else {
			delete(files, fc.Path)
		}
	}
	c, err := parse(files)
	if err == nil && !back {
		c.servers = r.Servers
	}
	return c, err
}

// install writes the files after (or, back, before) the record. Each file
// must still have the other text: a local change in between stops it.
func install(r *record, back bool) error {
	for _, fc := range r.Files {
		want, wantExists := fc.Before, fc.BeforeExists
		text, exists := fc.After, fc.AfterExists
		if back {
			want, wantExists, text, exists = fc.After, fc.AfterExists, fc.Before, fc.BeforeExists
		}
		current, _, err := change.ReadText(fc.Path)
		currentExists := err == nil
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if currentExists == exists && current == text {
			continue
		}
		if back && resolverOf(fc.Path) != "" && (currentExists != wantExists || current != want) {
			// Servers changed meanwhile must not block the way back of the network.
			syslog.Logf("%s was edited since the change and is left as it is", fc.Path)
			continue
		}
		if currentExists != wantExists || current != want {
			return gatectl.Errorf("%s was modified locally, check the files manually", fc.Path)
		}
		if exists {
			err = change.WriteFile(fc.Path, []byte(text), fc.Mode)
		} else {
			err = errors.Join(os.Remove(fc.Path), atomicfile.SyncDir(filepath.Dir(fc.Path)))
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func run(cmds []step) error {
	var errs []error
	for _, c := range cmds {
		if c.services != nil {
			// Services do not follow cards that failed, except on the way back.
			if len(errs) == 0 || c.services.back {
				errs = append(errs, c.services.run())
			}
			continue
		}
		if c.resolver != "" {
			if err := dns.Restart(c.resolver); err != nil {
				errs = append(errs, err)
			}
			continue
		}
		if c.settle {
			settle()
			continue
		}
		if _, err := command.Run(time.Minute, c.args[0], c.args[1:]...); err != nil && !c.optional {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// settle waits until the kernel has checked that no other system has the new
// IPv6 addresses: before, no service can listen on them.
func settle() {
	for range 20 {
		time.Sleep(500 * time.Millisecond)
		if n, err := syscall.SysctlUint32("net.inet6.ip6.dad_pending"); err != nil || n == 0 {
			return
		}
	}
}

// duplicates names IPv6 addresses another system has already. They are
// reported, not refused: the card works with its other address.
func duplicates() gatectl.Text {
	list, err := command.Output(10*time.Second, "/sbin/ifconfig")
	if err != nil {
		return gatectl.TextOf(err)
	}
	if found := parseDuplicates(list); len(found) > 0 {
		return gatectl.Textf("Another system in the network already has %s", strings.Join(found, ", "))
	}
	return gatectl.Text{}
}

// revert restores and activates the files before an open record. On an error
// the record stays for another try. The commands come from the record, not from
// the files: after an interruption those are restored already, while cards,
// packet filter and services may still be in the new state.
func revert(r *record) error {
	defer change.Uninterrupted()()
	current, err := readConfig()
	if err != nil {
		return err
	}
	before, err := configAfter(current, r, true)
	if err != nil {
		return err
	}
	after, err := configAfter(current, r, false)
	if err != nil {
		return err
	}
	cmds := commands(after, before)
	if !installed(r, current) {
		cmds = again(cmds)
	}
	if step := stepOf(cmds); step != nil {
		step.back, step.restore = true, r.State
		if after.services().rdomain == serviceDomain {
			step.rejected = r.Servers
		}
	}
	if err = install(r, true); err != nil {
		syslog.Logf("taking back stopped: %v", err)
		return err
	}
	if err = run(cmds); err != nil {
		syslog.Logf("%s: %s not completely taken back: %v", r.Actor, r.Summary, err)
		return err
	}
	if step := stepOf(cmds); step != nil && step.warning != nil {
		syslog.Logf("check the product after the change was taken back: %s", step.warning)
	}
	if err = snmp.Follow(); err != nil {
		syslog.Logf("%v", err)
	}
	syslog.Logf("%s: %s taken back", r.Actor, r.Summary)
	return os.Remove(pendingFile)
}

// sharing reports whether the change concerns the shared addresses. Taking
// it back later on this node alone would give the address to both nodes.
func (r *record) sharing() bool {
	return slices.ContainsFunc(r.Files, func(fc fileChange) bool {
		name := strings.TrimPrefix(fc.Path, "/etc/hostname.")
		return strings.HasPrefix(name, "carp") || name == syncInterface
	})
}

// final reports whether Rollback must not offer the change: one of the shared
// addresses, or one that took back another. Taking that back would activate
// the unwanted change again.
func (r *record) final() bool { return r.Undo || r.sharing() }

// complete keeps the open record as the last change for Rollback.
func complete() error {
	r, err := readRecord(pendingFile)
	if err != nil {
		return err
	}
	if r != nil && r.final() {
		if err = os.Remove(previousFile); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return errors.Join(os.Remove(pendingFile), atomicfile.SyncDir(change.Dir))
	}
	if err := os.Rename(pendingFile, previousFile); err != nil {
		return err
	}
	return atomicfile.SyncDir(change.Dir)
}

// Confirm keeps an open change of the management network.
func Confirm(token, actor string) error {
	unlock, err := lock()
	if err != nil {
		return err
	}
	defer unlock()
	r, err := readRecord(pendingFile)
	if err != nil {
		return err
	}
	if r == nil || subtle.ConstantTimeCompare([]byte(r.Token), []byte(token)) != 1 {
		return gatectl.Errorf("no such change is waiting for confirmation")
	}
	if time.Now().After(r.Deadline) {
		return gatectl.Errorf("the time to confirm has run out, the change is being taken back")
	}
	syslog.Logf("%s: %s confirmed", actor, r.Summary)
	return complete()
}

// Guard waits for the deadline of an open change and takes it back when
// it is still unconfirmed. The deadline moves once the activation is done.
func Guard(token string) error {
	for try := 1; ; {
		r, err := readRecord(pendingFile)
		if err != nil || r == nil || r.Token != token {
			return err
		}
		if wait := time.Until(r.Deadline) + time.Second; wait > 0 {
			time.Sleep(wait)
			continue
		}
		open, err := guardStep(token, try == revertTries)
		if !open {
			return err
		}
		if err != nil {
			try++
			time.Sleep(revertPause)
		}
	}
}

// guardStep takes the change back once and reports whether it is still
// open. After the last try the record goes, so that the operator can correct
// the network with gatectl.
func guardStep(token string, last bool) (bool, error) {
	unlock, err := lock()
	if err != nil {
		return false, err
	}
	defer unlock()
	r, err := readRecord(pendingFile)
	if err != nil || r == nil || r.Token != token {
		return false, err
	}
	if time.Now().Before(r.Deadline) {
		return true, nil // moved while this waited for the lock
	}
	if err = revert(r); err == nil {
		return false, nil
	}
	if !last {
		return true, err
	}
	syslog.Logf("%s: gave up taking back %q, check network, packet filter and services manually: %v", r.Actor, r.Summary, err)
	return false, errors.Join(err, os.Remove(pendingFile))
}

// Boot takes back a change left open by a restart; rc.local runs it.
func Boot() error {
	unlock, err := lock()
	if err != nil {
		return err
	}
	defer unlock()
	r, err := readRecord(pendingFile)
	if err != nil || r == nil {
		return err
	}
	return takeBack(r)
}

// shown reports whether token names this change; "" names whichever is there.
// The web interface gives the change its page showed: another one must not be
// taken back in its place, such as the last one after the time of the open
// one has run out.
func (r *record) shown(token string) error {
	if token != "" && token != r.Token {
		return gatectl.Errorf("this change is no longer the last one, nothing was taken back")
	}
	return nil
}

// Rollback takes an open change back at once. Without one it restores the
// state before the last completed change; that is a change itself, with the
// same confirmation rule, after which there is nothing left to take back.
func Rollback(token, actor string) (*gatectl.Pending, gatectl.Text, error) {
	unlock, err := lock()
	if err != nil {
		return nil, gatectl.Text{}, err
	}
	defer unlock()
	open, err := readRecord(pendingFile)
	if err != nil {
		return nil, gatectl.Text{}, err
	}
	if open != nil {
		if err = open.shown(token); err != nil {
			return nil, gatectl.Text{}, err
		}
		syslog.Logf("%s: open change taken back before the deadline", actor)
		if err = takeBack(open); err != nil {
			return nil, gatectl.Text{}, err
		}
		return nil, gatectl.Textf("taken back: %s", open.Summary), nil
	}
	last, err := readRecord(previousFile)
	if err != nil {
		return nil, gatectl.Text{}, err
	}
	if last == nil {
		return nil, gatectl.Text{}, gatectl.Errorf("there is no change to take back")
	}
	if err = last.shown(token); err != nil {
		return nil, gatectl.Text{}, err
	}
	before, err := readConfig()
	if err != nil {
		return nil, gatectl.Text{}, err
	}
	return execute(last.undo(actor), before)
}

// undo returns the change that takes this one back.
func (r *record) undo(actor string) *record {
	back := &record{Summary: gatectl.Textf("taken back: %s", r.Summary), Undo: true, Mgmt: r.Mgmt, Actor: actor, Restore: r.State}
	for _, fc := range r.Files {
		back.Files = append(back.Files, fileChange{Path: fc.Path, Before: fc.After, BeforeExists: fc.AfterExists,
			After: fc.Before, AfterExists: fc.BeforeExists, Mode: fc.Mode})
	}
	return back
}

// Plan checks changes without writing them.
func Plan(changes []gatectl.NetChange, revision string) (*Planned, error) {
	c, err := readConfig()
	if err != nil {
		return nil, err
	}
	if revision == "" || revision != c.revision() {
		return nil, gatectl.Errorf("the network configuration has changed since it was shown")
	}
	p, err := c.apply(changes...)
	if err != nil {
		return nil, err
	}
	return c.planned(p)
}

func (c *config) planned(p plan) (*Planned, error) {
	r := newRecord(c, p, "")
	after, err := configAfter(c, r, false)
	if err != nil {
		return nil, err
	}
	if step := stepBetween(c, after); step != nil {
		if _, err = step.check(); err != nil {
			return nil, err
		}
	}
	if err = r.checkResolvers(); err != nil {
		return nil, err
	}
	out := &Planned{Summary: p.summary, Confirm: p.mgmt}
	for _, fc := range r.Files {
		out.Files = append(out.Files, FileText{fc.Path, fc.Before, fc.After})
	}
	slices.SortFunc(out.Files, func(a, b FileText) int { return strings.Compare(a.Path, b.Path) })
	return out, nil
}
