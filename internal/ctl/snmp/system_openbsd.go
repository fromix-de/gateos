package snmp

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"time"

	"github.com/fromix-de/gateos"
	"github.com/fromix-de/gateos/internal/change"
	"github.com/fromix-de/gateos/internal/command"
	"github.com/fromix-de/gateos/internal/ctl/mgmt"
	"github.com/fromix-de/gateos/internal/ctl/outbound"
	"github.com/fromix-de/gateos/internal/ctl/syslog"
	"github.com/fromix-de/libgate/atomicfile"
	"github.com/fromix-de/libgate/gatectl"
)

const (
	confFile  = "/etc/snmpd.conf"
	rulesFile = "/etc/pf.d/snmp.conf"
	pfFile    = "/etc/pf.conf"
	// The service must still run this long after its start.
	settle = 2 * time.Second

	// Longer than a change that fails and is taken back.
	lockWait = 45 * time.Second
)

// EnsureRules creates the file the packet filter rules include.
func EnsureRules() error { return outbound.EnsureRules(rulesFile, gateos.SNMPTemplate) }

func enabled() (bool, error) {
	flags, err := command.Run(time.Minute, "/usr/sbin/rcctl", "get", "snmpd", "flags")
	if flags == "NO" { // rcctl then ends with an error
		return false, nil
	}
	return err == nil, err
}

// Stored reads the settings with their secrets, for the partner node. Of a
// file by somebody else it knows nothing and returns ErrForeign.
func Stored() (gatectl.SNMP, error) {
	conf, err := change.ReadOptional(confFile)
	if err != nil {
		return gatectl.SNMP{}, err
	}
	rules, err := change.ReadOptional(rulesFile)
	if err != nil {
		return gatectl.SNMP{}, err
	}
	if foreign(conf) {
		return gatectl.SNMP{}, ErrForeign
	}
	s := parse(conf, rules)
	s.Enabled, err = enabled()
	return s, err
}

// State reads the settings without their secrets. For a file by somebody
// else it only tells whether the service is switched on.
func State() (*gatectl.SNMP, error) {
	s, err := Stored()
	if errors.Is(err, ErrForeign) {
		on, err := enabled()
		return &gatectl.SNMP{Enabled: on, Foreign: true, Sources: []string{}, Port: gatectl.SNMPPort, Hash: gatectl.SNMPHashes[0]}, err
	}
	if err != nil {
		return nil, err
	}
	p := public(s)
	p.Revision = revision(s)
	return p, nil
}

// lock serializes the changes until the file is closed.
func lock() (*os.File, error) {
	return change.LockFile(change.Dir+"/snmp.lock", lockWait, gatectl.Errorf("another change of SNMP is running"))
}

// addresses returns the addresses of the management interface.
func addresses() ([]string, error) {
	pf, err := os.ReadFile(pfFile)
	if err != nil {
		return nil, err
	}
	m := mgmtLine.FindSubmatch(pf)
	if m == nil {
		return nil, gatectl.Errorf("%s does not name the management interface", pfFile)
	}
	card, err := net.InterfaceByName(string(m[1]))
	if err != nil {
		return nil, err
	}
	list, err := card.Addrs()
	if err != nil {
		return nil, err
	}
	if hosts := mgmt.Hosts(list); len(hosts) > 0 {
		return hosts, nil
	}
	return nil, gatectl.Errorf("%s has no address", m[1])
}

// Set changes the settings and starts or stops the service. With dry it
// only checks them. Settings with a revision are refused if others apply by
// now.
func Set(next gatectl.SNMP, dry bool) (gatectl.Text, error) {
	if os.Geteuid() != 0 {
		return gatectl.Text{}, gatectl.Errorf("only root may do this")
	}
	defer change.Uninterrupted()()
	if !dry {
		held, err := lock()
		if err != nil {
			return gatectl.Text{}, err
		}
		defer held.Close()
	}
	old, err := Stored()
	if err != nil {
		return gatectl.Text{}, err
	}
	if next.Revision != "" && next.Revision != revision(old) {
		return gatectl.Text{}, errStale
	}
	next.Revision = ""
	before, err := change.ReadOptional(confFile)
	if err != nil {
		return gatectl.Text{}, err
	}
	if pureOff(next, old) {
		next, next.Enabled = old, false
	} else if next, err = complete(next, old); err != nil {
		return gatectl.Text{}, err
	}
	if !next.Enabled {
		return switchOff(next, old, before, dry)
	}
	if ok, err := outbound.Included(rulesFile); err != nil || !ok {
		if err == nil {
			err = gatectl.Errorf("%s does not include %s; it has local changes, compare it with %s.gateos-new", pfFile, rulesFile, pfFile)
		}
		return gatectl.Text{}, err
	}
	at, err := addresses()
	if err != nil {
		return gatectl.Text{}, err
	}
	conf := render(next, at)
	if err = check(conf); err != nil {
		return gatectl.Text{}, err
	}
	if dry {
		return gatectl.Text{}, outbound.CheckRules(rulesFile, rulesOf(next))
	}
	rules, err := change.ReadOptional(rulesFile)
	if err != nil {
		return gatectl.Text{}, err
	}
	if err = activate(conf, rulesOf(next)); err != nil {
		back := deactivate(before, rules)
		if old.Enabled {
			back = activate(before, rules)
		}
		if back != nil {
			err = errors.Join(err, gatectl.Errorf("not completely taken back: %w", back))
		}
		return gatectl.Text{}, gatectl.Errorf("SNMP taken back: %w", err)
	}
	syslog.Logf("SNMP %s", Describe(next))
	return gatectl.Textf("SNMP is switched on at %s, port %d", strings.Join(at, ", "), next.Port), nil
}

// switchOff ends the access whatever else is wrong: neither the address nor
// the packet filter rules may keep the service running, and nothing is taken
// back. Only new settings, which nothing uses yet, are checked before.
func switchOff(next, old gatectl.SNMP, before string, dry bool) (gatectl.Text, error) {
	conf := before
	old.Enabled = false
	if !reflect.DeepEqual(next, old) {
		at, err := addresses()
		if err != nil {
			for _, m := range listenLine.FindAllStringSubmatch(before, -1) {
				at, err = append(at, m[1]), nil
			}
		}
		if err != nil {
			return gatectl.Text{}, err
		}
		conf = render(next, at)
		if err = check(conf); err != nil {
			return gatectl.Text{}, err
		}
	}
	if dry {
		return gatectl.Text{}, nil
	}
	err := deactivate(conf, rulesOf(next))
	syslog.Logf("SNMP off, %s", details(next))
	if err != nil {
		return gatectl.Text{}, gatectl.Errorf("SNMP is not completely switched off: %w", err)
	}
	return gatectl.Textf("SNMP is switched off"), nil
}

// check validates a configuration with snmpd(8). The file holds secrets.
func check(conf string) error {
	work, err := os.MkdirTemp("", "gatectl-snmp-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)
	path := filepath.Join(work, "snmpd.conf")
	if err = os.WriteFile(path, []byte(conf), 0600); err != nil {
		return err
	}
	if _, err = command.Run(time.Minute, "/usr/sbin/snmpd", "-n", "-f", path); err != nil {
		return gatectl.Errorf("snmpd rejects the configuration: %w", err)
	}
	return nil
}

// activate writes the files and brings the service in line. The access is
// opened after the start of the service.
func activate(conf, rules string) error {
	if err := write(conf); err != nil {
		return err
	}
	if err := start(); err != nil {
		return err
	}
	return errors.Join(outbound.SetRules(rulesFile, rules), forget())
}

// deactivate closes the access and ends the service. Every step runs, also
// after an error of another one.
func deactivate(conf, rules string) error {
	return errors.Join(closeRules(rules), forget(), stop(), write(conf))
}

// closeRules replaces the rules. If those of the system do not use the file,
// there is nothing to load.
func closeRules(rules string) error {
	if err := EnsureRules(); err != nil {
		return err
	}
	if ok, err := outbound.Included(rulesFile); err != nil || ok {
		return errors.Join(err, outbound.SetRules(rulesFile, rules))
	}
	return change.WriteFile(rulesFile, []byte(rules), 0644)
}

// write replaces the configuration; empty removes it.
func write(conf string) error {
	if conf != "" {
		return change.WriteFile(confFile, []byte(conf), 0600)
	}
	if err := os.Remove(confFile); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return atomicfile.SyncDir(filepath.Dir(confFile))
}

// forget ends what the earlier rule had allowed: a source that is no longer
// named loses the access at once.
func forget() error {
	_, err := command.Run(time.Minute, "/sbin/pfctl", "-q", "-k", "label", "-k", ruleLabel)
	return err
}

func start() error {
	if _, err := command.Run(time.Minute, "/usr/sbin/rcctl", "enable", "snmpd"); err != nil {
		return err
	}
	if _, err := command.Run(time.Minute, "/usr/sbin/rcctl", "restart", "snmpd"); err != nil {
		return gatectl.Errorf("snmpd does not start: %w", err)
	}
	time.Sleep(settle)
	if !running() {
		return gatectl.Errorf("snmpd ended right after its start, see /var/log/daemon")
	}
	return nil
}

func stop() error {
	var stopped error
	if running() {
		_, stopped = command.Run(time.Minute, "/usr/sbin/rcctl", "stop", "snmpd")
	}
	_, err := command.Run(time.Minute, "/usr/sbin/rcctl", "disable", "snmpd")
	return errors.Join(stopped, err)
}

func running() bool {
	_, err := command.Run(time.Minute, "/usr/sbin/rcctl", "check", "snmpd")
	return err == nil
}

// Follow brings the service in line with the address of the management
// interface, after a change of the network and at the start of the system.
func Follow() error {
	defer change.Uninterrupted()()
	held, err := lock()
	if err != nil {
		return err
	}
	defer held.Close()
	if on, err := enabled(); err != nil || !on {
		return err
	}
	conf, err := change.ReadOptional(confFile)
	if err != nil {
		return err
	}
	if foreign(conf) {
		return nil
	}
	at, err := addresses()
	if err != nil {
		return gatectl.Errorf("SNMP: %w", err)
	}
	next := withAddresses(conf, at)
	if next == conf && running() {
		return nil
	}
	if err = write(next); err == nil {
		err = start()
	}
	if err != nil {
		return gatectl.Errorf("SNMP: %w", err)
	}
	syslog.Logf("SNMP follows the management address %s", strings.Join(at, ", "))
	return nil
}
