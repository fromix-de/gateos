package outbound

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/fromix-de/gateos"
	"github.com/fromix-de/gateos/internal/change"
	"github.com/fromix-de/gateos/internal/command"
	"github.com/fromix-de/gateos/internal/ctl/syslog"
	"github.com/fromix-de/gateos/internal/profile"
	"github.com/fromix-de/libgate/gatectl"
)

const (
	pfFile = "/etc/pf.conf"
	file   = "/etc/pf.d/outbound.conf"
)

func pfctl(args ...string) error {
	_, err := command.Run(20*time.Second, "/sbin/pfctl", args...)
	return err
}

// serviceInterface is the interface with the address for the clients: the
// card with the role INT, in a pair the carp(4) interface above it.
var serviceInterface = regexp.MustCompile(`(?m)^INT_IF=([a-z]+[0-9]+)$`)

func readNative() (native, error) {
	var n native
	var errs []error
	paths, _ := filepath.Glob("/var/unbound/etc/unbound.[0-9]*.conf")
	for _, path := range paths {
		text, err := change.ReadOptional(path)
		n.unbound, errs = append(n.unbound, text), append(errs, err)
	}
	for _, f := range []struct {
		path string
		text *string
	}{{"/etc/ntpd.conf", &n.ntpd}, {"/etc/syslog.conf", &n.syslog}, {"/etc/mail/smtpd.conf", &n.smtp}} {
		text, err := change.ReadOptional(f.path)
		*f.text, errs = text, append(errs, err)
	}
	roles, err := change.ReadOptional("/etc/gateos/roles")
	errs = append(errs, err)
	if m := serviceInterface.FindStringSubmatch(roles); m != nil {
		n.service, err = change.ReadOptional("/etc/hostname." + m[1])
		errs = append(errs, err)
	}
	return n, errors.Join(errs...)
}

// Sync brings the destinations in line with the native files, for example
// before a service restarts with a changed server. Without the file in the
// rules nothing depends on it and nothing happens.
func Sync() error {
	if err := update(nil, false); err != nil && !errors.Is(err, errUnmanaged) {
		return err
	}
	return nil
}

// Reload is Sync that also replaces the tables in the kernel, for the case
// that they were changed by hand.
func Reload() error {
	if err := update(nil, true); err != nil && !errors.Is(err, errUnmanaged) {
		return err
	}
	return nil
}

// Set takes over the destinations of the product and reads the native files
// again, so that a change at the console is picked up as well.
func Set(product gatectl.Outbound, actor string) error {
	err := update(&product, false)
	if err != nil {
		syslog.Logf("%s: outgoing destinations refused: %v", actor, err)
	}
	return err
}

// update writes the file and activates it: the tables are replaced in the
// kernel, the rules are loaded only for changed ports. force replaces the
// tables even if the file is current.
func update(product *gatectl.Outbound, force bool) error {
	if os.Geteuid() != 0 {
		return gatectl.Errorf("only root may do this")
	}
	pf, err := os.ReadFile(pfFile)
	if err != nil {
		return err
	}
	if !managed(string(pf)) {
		return errUnmanaged
	}
	compute := func() (current, next string, targets map[string]gatectl.Target, err error) {
		n, err := readNative()
		if err != nil {
			return "", "", nil, err
		}
		if current, err = change.ReadOptional(file); err != nil {
			return "", "", nil, err
		}
		if targets, err = wanted(n, current, product); err != nil {
			return "", "", nil, err
		}
		return current, render(targets), targets, nil
	}
	current, next, _, err := compute()
	if err != nil || current == next && !force {
		return err
	}
	held, err := change.LockRules(change.RulesWait)
	if err != nil {
		return err
	}
	defer held.Close()
	current, next, targets, err := compute()
	if err != nil || current == next && !force {
		return err
	}
	if err = check(next); err != nil {
		return err
	}
	if err = change.WriteFile(file, []byte(next), 0644); err != nil {
		return err
	}
	if err = activate(parse(current), targets); err != nil {
		err = gatectl.Errorf("outgoing destinations not set: %w", err)
		if current == "" {
			return err
		}
		return errors.Join(err, change.WriteFile(file, []byte(current), 0644), change.LoadRules())
	}
	if current != next {
		d, err := profile.Installed()
		if err != nil {
			return err
		}
		for _, s := range list(targets, string(pf)+d.Rules) {
			if old := parse(current)[s.Name]; describe(old) != describe(s.Target) {
				syslog.Logf("outgoing destinations of %s: %s instead of %s", s.Name, describe(s.Target), describe(old))
			}
		}
		for _, name := range []string{inTCP, inUDP} {
			if old := parse(current)[name].Ports; old != targets[name].Ports {
				syslog.Logf("ports for the clients, %s: %s instead of %s", name, targets[name].Ports, old)
			}
		}
	}
	return nil
}

// check validates the rules with the new file.
func check(next string) error {
	if err := CheckRules(file, next); err != nil {
		return gatectl.Errorf("the packet filter rules are invalid, outgoing destinations not set; pfctl -nf %s shows the line: %w", pfFile, err)
	}
	return nil
}

func tableOf(name string) string {
	if name == service6 {
		return name
	}
	return "out_" + name
}

func activate(old, next map[string]gatectl.Target) error {
	if reload(old, next) {
		return change.LoadRules()
	}
	for _, name := range append(slices.Clone(order), service6) {
		t := next[name]
		hosts := t.Hosts
		if t.Any {
			hosts = strings.Split(everywhere, ", ")
		}
		args := []string{"-q", "-t", tableOf(name), "-T", "replace"}
		if len(hosts) == 0 {
			args[4] = "flush"
		}
		if err := pfctl(append(args, hosts...)...); err != nil {
			return err
		}
	}
	return nil
}

// State reads the destinations of the current file.
func State() ([]gatectl.OutboundService, error) {
	pf, err := os.ReadFile(pfFile)
	if err != nil {
		return nil, err
	}
	if !managed(string(pf)) {
		return nil, errUnmanaged
	}
	text, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	d, err := profile.Installed()
	if err != nil {
		return nil, err
	}
	return list(parse(string(text)), gateos.PFTemplate+d.Rules), nil
}
