package netcfg

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/fromix-de/gateos/internal/change"
	"github.com/fromix-de/gateos/internal/command"
	"github.com/fromix-de/gateos/internal/ctl/dns"
	"github.com/fromix-de/gateos/internal/ctl/mgmt"
	"github.com/fromix-de/gateos/internal/ctl/outbound"
	"github.com/fromix-de/gateos/internal/ctl/syslog"
	"github.com/fromix-de/gateos/internal/profile"
	"github.com/fromix-de/libgate/atomicfile"
	"github.com/fromix-de/libgate/gatectl"
)

const (
	pfFile      = "/etc/pf.conf"
	rcFile      = "/etc/rc.conf.local"
	rolesFile   = "/etc/gateos/roles"
	serviceLink = "/etc/rc.d/unbound_1"

	// While the services share the resolver of the management, their own
	// configuration has a name that neither the packet filter nor the
	// documentation read, so that its DNS servers are not allowed any more.
	inactiveResolver = dns.ServiceFile + ".inactive"
)

func tool(limit time.Duration, name string, args ...string) error {
	_, err := command.Run(limit, name, args...)
	return err
}

// run adjusts the services. A new address alone is kept when the product fails for
// a reason of its own: the network must stay changeable then. A change of the
// roles stops at the first error, its way back tries every part.
func (s *serviceStep) run() error {
	if !s.roles {
		// The packet filter knows the IPv6 address of the service.
		if err := errors.Join(outbound.Sync(), s.moveService(false)); err != nil {
			s.warning = err
		}
		return nil
	}
	var errs []error
	for _, part := range []func() error{s.filter, s.system, func() error { return s.moveService(true) }} {
		if err := part(); err != nil {
			errs = append(errs, err)
			if !s.back {
				break
			}
		}
	}
	return errors.Join(errs...)
}

// check finds out before anything is written whether the services can
// follow, and returns what the way back needs.
func (s *serviceStep) check() (serviceState, error) {
	var state serviceState
	if s.roles {
		p, err := profile.Installed()
		if err != nil {
			return state, err
		}
		base, err := change.Read(pfFile, p.PFFile())
		if err != nil {
			return state, err
		}
		if _, err = mgmt.WithRoles(p, base, s.internal, s.external, s.proxy); err != nil {
			return state, gatectl.Errorf("packet filter: %w", err)
		}
		rc, _, err := change.ReadText(rcFile)
		if err != nil {
			return state, err
		}
		state.NTP = rcValue(rc, "ntpd_rtable")
	}
	p, err := profile.Installed()
	if err != nil {
		return state, err
	}
	text, _, err := readListen(p.ListenFile())
	if errors.Is(err, os.ErrNotExist) || err != nil && !s.roles {
		return state, nil // an address alone does not depend on the product
	}
	if err != nil {
		return state, err
	}
	next, err := proxyListen(text, s.addresses(), s.restore)
	state.Listen, state.ListenAfter = listenOf(text), listenOf(next)
	return state, err
}

// rewrite replaces a file of root by edit of its text and reports a change.
func rewrite(path string, edit func(string) (string, error)) (bool, error) {
	text, _, err := change.ReadText(path)
	if err != nil {
		return false, err
	}
	next, err := edit(text)
	if err != nil || next == text {
		return false, err
	}
	info, err := os.Stat(path)
	if err != nil {
		return false, err
	}
	return true, change.WriteFile(path, []byte(next), info.Mode().Perm())
}

// filter names the cards of the roles in the rules of the packet filter.
func (s *serviceStep) filter() error {
	held, err := change.LockRules(change.RulesWait)
	if err != nil {
		return err
	}
	defer held.Close()
	p, err := profile.Installed()
	if err != nil {
		return err
	}
	base, err := change.Read(pfFile, p.PFFile())
	if err != nil {
		return err
	}
	next, err := mgmt.WithRoles(p, base, s.internal, s.external, s.proxy)
	if err != nil {
		return gatectl.Errorf("packet filter: %w", err)
	}
	for path, text := range map[string][2]string{pfFile: {base.Primary, next.Primary}, p.PFFile(): {base.Related, next.Related}} {
		if text[0] != text[1] {
			if _, err = rewrite(path, func(string) (string, error) { return text[1], nil }); err != nil {
				return err
			}
		}
	}
	return change.LoadRules()
}

// system sets up or switches off the resolver of the service domain and
// records the cards of the roles for gateos-access.
func (s *serviceStep) system() error {
	p, err := profile.Installed()
	if err != nil {
		return err
	}
	separate := s.rdomain == serviceDomain
	if separate {
		if len(s.servers) > 0 {
			text, err := dns.ServiceProfile(s.servers)
			if err == nil {
				err = change.WriteFile(dns.ServiceFile, []byte(text), 0644)
			}
			if err != nil {
				return err
			}
		}
		if _, err := os.Lstat(dns.ServiceFile); errors.Is(err, os.ErrNotExist) {
			if err = os.Rename(inactiveResolver, dns.ServiceFile); err != nil {
				return err
			}
		}
		if err := tool(20*time.Second, "/usr/sbin/unbound-checkconf", dns.ServiceFile); err != nil {
			return err
		}
		if _, err := os.Lstat(serviceLink); errors.Is(err, os.ErrNotExist) {
			if err = os.Symlink("unbound", serviceLink); err != nil {
				return err
			}
		}
	} else if _, err := os.Lstat(serviceLink); err == nil {
		// Stopped while rc.conf.local still knows its flags.
		if err = tool(time.Minute, "/usr/sbin/rcctl", "stop", "unbound_1"); err != nil &&
			tool(20*time.Second, "/usr/sbin/rcctl", "check", "unbound_1") == nil {
			return err
		}
	}
	ntp := false
	_, err = rewrite(rcFile, func(text string) (string, error) {
		next := rcSettings(text, s.rdomain, s.restore.NTP, p.DomainServices())
		ntp = rcValue(text, "ntpd_rtable") != rcValue(next, "ntpd_rtable")
		return next, nil
	})
	if err != nil {
		return err
	}
	var errs []error
	if separate {
		errs = append(errs, tool(time.Minute, "/usr/sbin/rcctl", "restart", "unbound_1"))
	} else {
		for _, err = range []error{os.Remove(serviceLink), s.retireResolver()} {
			if err != nil && !errors.Is(err, os.ErrNotExist) {
				errs = append(errs, err)
			}
		}
	}
	if ntp {
		errs = append(errs, tool(time.Minute, "/usr/sbin/rcctl", "restart", "ntpd"))
	}
	_, err = rewrite(rolesFile, func(text string) (string, error) { return roleFile(text, s.services), nil })
	return errors.Join(append(errs, err, outbound.Sync())...)
}

// moveService moves the port of the product to the address of the internal
// card and restarts its services when the address or, with force, their
// routing domain changed. A product without a file for the address listens on
// all addresses of the domain. It holds the lock under which patchGate writes the file and reloads Squid
// until Squid runs again: two restarts at once fail. The directory belongs to
// the unprivileged product, so the wait for the lock ends in any case.
func (s *serviceStep) moveService(force bool) error {
	p, err := profile.Installed()
	if err != nil {
		return err
	}
	if p.ListenFile() == "" {
		if !force {
			return nil
		}
		return restart(p.DomainServices())
	}
	unlock, err := gatectl.LockDir(filepath.Dir(p.ListenFile()), 30*time.Second)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		syslog.Logf("lock of the product files not obtained, continuing without it: %v", err)
	} else {
		defer unlock()
	}
	changed, err := s.writeListen(p.ListenFile())
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil || !changed && !force {
		return err
	}
	return restart(p.DomainServices())
}

// restart restarts the services that are enabled.
func restart(services []string) error {
	for _, name := range services {
		if tool(20*time.Second, "/usr/sbin/rcctl", "get", name, "status") != nil {
			continue // switched off
		}
		if err := tool(2*time.Minute, "/usr/sbin/rcctl", "restart", name); err != nil {
			return err
		}
		// Squid reports a port it cannot open only after it is in the background.
		time.Sleep(2 * time.Second)
		if err := tool(20*time.Second, "/usr/sbin/rcctl", "check", name); err != nil {
			return gatectl.Errorf("%s does not run after the change: %w", name, err)
		}
	}
	return nil
}

// writeListen changes the proxy port in the file of the product.
func (s *serviceStep) writeListen(path string) (bool, error) {
	text, info, err := readListen(path)
	if err != nil {
		return false, err
	}
	next, err := proxyListen(text, s.addresses(), s.restore)
	if err != nil || next == text {
		return false, err
	}
	return true, replaceKeepingOwner(path, []byte(next), info)
}

// readListen reads the file of the product. Its directory belongs to the
// unprivileged product: links, FIFOs and devices are refused, not opened.
func readListen(path string) (string, os.FileInfo, error) {
	if path == "" {
		return "", nil, os.ErrNotExist
	}
	const limit = 4 << 20
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return "", nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > limit {
		return "", nil, gatectl.Errorf("%s is not a regular file of at most 4 MiB", path)
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err == nil && len(data) > limit {
		err = gatectl.Errorf("%s is too large", path)
	}
	return string(data), info, err
}

// retireResolver puts the resolver of the services aside. Servers of a
// change that is taken back are dropped, so that they neither replace the
// earlier ones nor are proposed again.
func (s *serviceStep) retireResolver() error {
	if len(s.rejected) > 0 {
		written, err := dns.ServiceProfile(s.rejected)
		if err != nil {
			return err
		}
		if text, err := os.ReadFile(dns.ServiceFile); err == nil && string(text) == written {
			return os.Remove(dns.ServiceFile)
		}
	}
	return os.Rename(dns.ServiceFile, inactiveResolver)
}

// replaceKeepingOwner replaces a file of the product. The directory belongs
// to the product: the temporary file is created exclusively and never
// followed through a link.
func replaceKeepingOwner(path string, data []byte, info os.FileInfo) error {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || st.Nlink != 1 {
		return gatectl.Errorf("%s is not a regular file", path)
	}
	return atomicfile.WriteOwned(path, data, info.Mode().Perm(), int(st.Uid), int(st.Gid))
}

// earlierResolvers returns the DNS servers a separation without new ones
// would use.
func earlierResolvers() []string {
	for _, path := range []string{dns.ServiceFile, inactiveResolver} {
		if servers, err := dns.ServiceServers(path); !errors.Is(err, os.ErrNotExist) {
			return servers
		}
	}
	return nil
}
