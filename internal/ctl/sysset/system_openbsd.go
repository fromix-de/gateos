//go:build openbsd

package sysset

import (
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/fromix-de/gateos/internal/change"
	"github.com/fromix-de/gateos/internal/command"
	"github.com/fromix-de/gateos/internal/ctl/maintenance"
	"github.com/fromix-de/gateos/internal/ctl/offsite"
	"github.com/fromix-de/gateos/internal/ctl/outbound"
	"github.com/fromix-de/gateos/internal/ctl/snmp"
	"github.com/fromix-de/gateos/internal/ctl/syslog"
	"github.com/fromix-de/gateos/internal/profile"
	"github.com/fromix-de/libgate/cert"
	"github.com/fromix-de/libgate/gatectl"
)

const (
	mynameFile = "/etc/myname"
	hostsFile  = "/etc/hosts"
	ntpdFile   = "/etc/ntpd.conf"
	syslogFile = "/etc/syslog.conf"
	syslogCA   = "/etc/gateos/syslog-ca.pem"
	profileNew = "/etc/profile.gateos-new" // written by gateos-config
	localtime  = "/etc/localtime"
	mirrorFile = "/etc/installurl"
	systemConf = "/etc/gateos/system.conf"
	zoneinfo   = "/usr/share/zoneinfo/"
	// SavedMirror is the copy of mirrorFile while an update uses a local one.
	SavedMirror = change.Dir + "/installurl.saved"
	maxOutput   = 16 << 10
	diagTimeout = 90 * time.Second
)

func read(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return string(data)
}

func root() error {
	if os.Geteuid() != 0 {
		return gatectl.Errorf("only root may do this")
	}
	return nil
}

// Info reads the system state; parts that fail are listed in Errors.
func Info(detail string) gatectl.SystemInfo {
	var s gatectl.SystemInfo
	fail := func(part string, err error) { s.Errors = append(s.Errors, gatectl.Textf("%s: %s", part, err)) }
	name := strings.TrimSpace(read(mynameFile))
	s.Hostname, s.Domain, _ = strings.Cut(name, ".")
	s.Time = time.Now()
	var err error
	if s.Version, err = command.Run(5*time.Second, "/usr/bin/uname", "-srm"); err != nil {
		fail("uname", err)
	}
	if v := strings.TrimSpace(read("/etc/gateos/version")); v != "" {
		s.Version = "gateOS " + v + " · " + s.Version
	}
	if link, err := os.Readlink(localtime); err == nil {
		s.Zone = strings.TrimPrefix(link, zoneinfo)
	} else {
		s.Zone = "UTC"
	}
	ntpd := read(ntpdFile)
	s.NTPServers, s.NTPTrust = ntpServers(ntpd), ntpTrust(ntpd)
	s.LogHost, s.LogPort, s.LogProto = logTarget(read(syslogFile))
	if s.LogProto == "tls" {
		if s.LogCA, err = activeCA(); err != nil {
			fail("syslogd", err)
		}
	}
	if s.SNMP, err = snmp.State(); err != nil {
		fail("snmpd", err)
	}
	if s.SSH, err = sshState(); err != nil {
		fail("sshd", err)
	}
	if st, err := command.Run(5*time.Second, "/usr/sbin/ntpctl", "-s", "status"); err == nil {
		s.NTPStatus = st
	} else {
		s.NTPStatus = "ntpd cannot be reached"
	}
	readServices := func() {
		if s.Services, s.Switches, err = services(); err != nil {
			fail("rcctl", err)
		}
		if s.Filter, err = filter(); err != nil {
			fail("pf", err)
		}
	}
	readLog := func() {
		if s.LogHost != "" {
			if s.LogLink, err = logLink(s.LogHost, s.LogPort, s.LogProto); err != nil {
				fail("syslogd", err)
			}
		}
	}
	readDisks := func() {
		if df, err := command.Run(10*time.Second, "/bin/df", "-k", "-P", "-l"); err == nil {
			s.Disks = disks(df)
		} else {
			fail("df", err)
		}
	}
	switch detail {
	case gatectl.DetailServices:
		readServices()
		return s
	case gatectl.DetailLog:
		readLog()
		return s
	case DetailWatch:
		readServices()
		readLog()
		readDisks()
		return s
	case gatectl.DetailStatus:
	default:
		return s
	}
	if s.Booted, err = Booted(); err != nil {
		fail("kern.boottime", err)
	}
	if s.Load, err = command.Run(5*time.Second, "/sbin/sysctl", "-n", "vm.loadavg"); err != nil {
		fail("load", err)
	}
	if s.RAM, err = memory(); err != nil {
		fail("top", err)
	}
	if sw, err := command.Run(5*time.Second, "/sbin/swapctl", "-s", "-k"); err == nil {
		s.Paging = parseSwap(sw)
	}
	readDisks()
	if s.Links, err = links(); err != nil {
		fail("ifconfig", err)
	}
	return s
}

// Booted returns the time of the last boot.
func Booted() (time.Time, error) {
	text, err := command.Run(5*time.Second, "/sbin/sysctl", "-n", "kern.boottime")
	if err != nil {
		return time.Time{}, err
	}
	return parseBoot(text)
}

func memory() (*gatectl.Memory, error) {
	size, err := command.Run(5*time.Second, "/sbin/sysctl", "-n", "hw.physmem")
	if err != nil {
		return nil, err
	}
	top, err := command.Run(10*time.Second, "/usr/bin/top", "-b", "-d", "1")
	if err != nil {
		return nil, err
	}
	bytes, _ := strconv.ParseInt(size, 10, 64)
	return parseMemory(top, bytes)
}

func links() ([]gatectl.Link, error) {
	devices, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var out []gatectl.Link
	for _, device := range devices {
		link := gatectl.Link{Name: device.Name, MTU: device.MTU}
		addresses, err := device.Addrs()
		if err != nil {
			return out, gatectl.Errorf("%s: %w", device.Name, err)
		}
		for _, address := range addresses {
			link.Addresses = append(link.Addresses, address.String())
		}
		out = append(out, link)
	}
	return out, nil
}

// disks converts df -k -P output into readable sizes.
func disks(df string) []gatectl.Disk {
	var out []gatectl.Disk
	for i, l := range strings.Split(df, "\n") {
		f := strings.Fields(l)
		if i == 0 || len(f) < 6 {
			continue
		}
		size, _ := strconv.ParseInt(f[1], 10, 64)
		used, _ := strconv.ParseInt(f[2], 10, 64)
		out = append(out, gatectl.Disk{Mount: f[5], Size: human(size), Used: human(used), Capacity: f[4]})
	}
	return out
}

// filter reads the state of pf(4) from the kernel.
func filter() (*gatectl.Filter, error) {
	info, err := command.Run(5*time.Second, "/sbin/pfctl", "-s", "info")
	if err != nil {
		return nil, err
	}
	rules, err := command.Run(5*time.Second, "/sbin/pfctl", "-s", "rules")
	if err != nil {
		return nil, err
	}
	return parseFilter(info, rules)
}

// enabled lists the enabled services and settings.
func enabled() ([]string, error) {
	list, err := command.Run(20*time.Second, "/bin/ksh", "-c", listEnabled)
	return strings.Fields(list), err
}

// services lists the enabled services and, separately, the enabled settings
// without a process. The scripts are asked at the same time, as "rcctl
// check" does it for one of them.
func services() ([]gatectl.Service, []string, error) {
	on, err := enabled()
	if err != nil {
		return nil, nil, err
	}
	names, switches := splitServices(on)
	out := make([]gatectl.Service, len(names))
	var group sync.WaitGroup
	for i, n := range names {
		group.Go(func() {
			_, err := command.Run(30*time.Second, "/etc/rc.d/"+n, "check")
			out[i] = gatectl.Service{Name: n, Running: err == nil, Restart: mayRestart(n)}
		})
	}
	group.Wait()
	return out, switches, nil
}

// Set changes one group of settings and returns a summary. With dry it only
// checks the values.
func Set(s gatectl.Setting, dry bool) (gatectl.Text, error) {
	if err := root(); err != nil {
		return gatectl.Text{}, err
	}
	switch s.Kind {
	case gatectl.SettingHostname:
		return setHostname(s.Hostname, s.Domain, dry)
	case gatectl.SettingTime:
		return setTime(s.Zone, s.Servers, s.Trusted, dry)
	case gatectl.SettingSyslog:
		return setSyslog(s.LogHost, s.LogPort, s.LogProto, s.LogCA, dry)
	case gatectl.SettingSNMP:
		if s.SNMP == nil {
			return gatectl.Text{}, gatectl.Errorf("the change is missing")
		}
		return snmp.Set(*s.SNMP, dry)
	case gatectl.SettingSSH:
		if s.SSH == nil {
			return gatectl.Text{}, gatectl.Errorf("the change is missing")
		}
		return SetKeyOnly(s.SSH.KeyOnly, true, dry)
	case gatectl.SettingOffsite:
		if s.Offsite == nil {
			return gatectl.Text{}, gatectl.Errorf("the change is missing")
		}
		return offsite.Set(*s.Offsite, dry)
	case gatectl.SettingSource:
		return setSource(strings.TrimRight(strings.TrimSpace(s.Mirror), "/"), s.Proxy, dry)
	}
	return gatectl.Text{}, gatectl.Errorf("unknown setting %q", s.Kind)
}

// Mirror reads the OpenBSD mirror of /etc/installurl.
func Mirror() string {
	for _, l := range lines(read(mirrorFile)) {
		if l, _, _ = strings.Cut(l, "#"); strings.TrimSpace(l) != "" {
			return strings.TrimSpace(l)
		}
	}
	return ""
}

// Proxy reads the HTTP proxy on the way to the updates, with its password.
func Proxy() gatectl.UpdateProxy { return readProxy(read(systemConf)) }

// setSource changes where updates come from: /etc/installurl, the mirror of
// syspatch and pkg_add, and the HTTP proxy of gateOS, which gateos-config
// also writes to /etc/profile for the command line. An interrupted web
// update may still have replaced the mirror by a local one; that run puts
// its saved copy back, so the change waits for it.
func setSource(mirror string, proxy *gatectl.UpdateProxy, dry bool) (gatectl.Text, error) {
	if mirror != "" {
		if err := ValidMirror(mirror); err != nil {
			return gatectl.Text{}, err
		}
		if _, err := os.Stat(SavedMirror); err == nil {
			return gatectl.Text{}, gatectl.Errorf("an update is using a local mirror at the moment")
		}
	}
	conf := read(systemConf)
	var p gatectl.UpdateProxy
	if proxy != nil {
		var err error
		if conf == "" {
			return gatectl.Text{}, gatectl.Errorf("%s cannot be read", systemConf)
		}
		if p, err = newProxy(*proxy, readProxy(conf)); err != nil {
			return gatectl.Text{}, err
		}
	}
	if dry {
		return gatectl.Text{}, nil
	}
	var done []gatectl.Text
	if proxy != nil {
		// Written even if unchanged, so a repeated call repairs /etc/profile.
		if err := setProxy(conf, writeProxy(conf, p)); err != nil {
			return gatectl.Text{}, err
		}
		name := p.Address()
		if name == "" {
			name = "none"
			done = append(done, gatectl.Textf("no HTTP proxy for updates"))
		} else {
			done = append(done, gatectl.Textf("HTTP proxy for updates %s", name))
		}
		syslog.Logf("HTTP proxy for updates %s", name)
	}
	if mirror != "" && mirror != Mirror() {
		if err := change.WriteFile(mirrorFile, []byte(mirror+"\n"), 0644); err != nil {
			return gatectl.Text{}, err
		}
		syslog.Logf("OpenBSD mirror %s", mirror)
		done = append(done, gatectl.Textf("OpenBSD mirror %s", mirror))
	}
	if _, err := os.Stat(profileNew); err == nil && proxy != nil {
		done = append(done, gatectl.Textf("/etc/profile has local changes and was kept, the new version is %s", profileNew))
	}
	return gatectl.JoinText(". ", done...), nil
}

// setProxy replaces system.conf and lets gateos-config check it and write
// /etc/profile; it puts the old file back if that fails.
func setProxy(old, next string) error {
	info, err := os.Stat(systemConf)
	if err != nil {
		return err
	}
	if err = change.WriteFile(systemConf, []byte(next), info.Mode().Perm()); err != nil {
		return err
	}
	if out, err := command.Run(time.Minute, "/usr/local/sbin/gateos-config", "profile"); err != nil {
		back := change.WriteFile(systemConf, []byte(old), info.Mode().Perm())
		return errors.Join(gatectl.Errorf("the proxy is not accepted: %s", out), back)
	}
	return nil
}

func setHostname(host, domain string, dry bool) (gatectl.Text, error) {
	host, domain = strings.ToLower(host), strings.ToLower(domain)
	if err := errors.Join(ValidHost(host), ValidDomain(domain)); err != nil {
		return gatectl.Text{}, err
	}
	if dry {
		return gatectl.Text{}, nil
	}
	fqdn := host + "." + domain
	oldName, _, err := change.ReadText(mynameFile)
	if err != nil {
		return gatectl.Text{}, err
	}
	oldHosts, _, err := change.ReadText(hostsFile)
	if err != nil {
		return gatectl.Text{}, err
	}
	back := func() error {
		return errors.Join(change.WriteFile(mynameFile, []byte(oldName), 0644), change.WriteFile(hostsFile, []byte(oldHosts), 0644))
	}
	if err := change.WriteFile(mynameFile, []byte(fqdn+"\n"), 0644); err != nil {
		return gatectl.Text{}, err
	}
	if hosts, ok := hostsWithName(oldHosts, host, domain); ok {
		if err := change.WriteFile(hostsFile, []byte(hosts), 0644); err != nil {
			return gatectl.Text{}, errors.Join(err, back())
		}
	}
	if _, err := command.Run(10*time.Second, "/bin/hostname", fqdn); err != nil {
		return gatectl.Text{}, errors.Join(err, back())
	}
	syslog.Logf("host name %s", fqdn)
	return gatectl.Textf("host name %s. Log entries of running services keep the previous name until a restart; issue the certificate of the web interface again.", fqdn), nil
}

func setTime(zone string, servers []string, trusted, dry bool) (gatectl.Text, error) {
	if err := ValidZone(zone); err != nil {
		return gatectl.Text{}, err
	}
	info, err := os.Stat(zoneinfo + zone)
	if err != nil || !info.Mode().IsRegular() {
		return gatectl.Text{}, gatectl.Errorf("unknown time zone %q", zone)
	}
	if err := validServers(servers, trusted); err != nil {
		return gatectl.Text{}, err
	}
	old, _, err := change.ReadText(ntpdFile)
	if err != nil {
		return gatectl.Text{}, err
	}
	next := withNTPServers(old, servers, trusted)
	tmp, err := os.CreateTemp("/etc", ".ntpd.conf-")
	if err != nil {
		return gatectl.Text{}, err
	}
	defer os.Remove(tmp.Name())
	if _, err = tmp.WriteString(next); err == nil {
		err = tmp.Close()
	}
	if err != nil {
		return gatectl.Text{}, err
	}
	if out, err := command.Run(10*time.Second, "/usr/sbin/ntpd", "-n", "-f", tmp.Name()); err != nil {
		return gatectl.Text{}, gatectl.Errorf("ntpd rejects the configuration: %s", out)
	}
	if dry {
		return gatectl.Text{}, nil
	}
	oldZone, err := os.Readlink(localtime)
	if err != nil {
		return gatectl.Text{}, err
	}
	if err = setLocaltime(zoneinfo + zone); err != nil {
		return gatectl.Text{}, err
	}
	back := func() error {
		return errors.Join(change.WriteFile(ntpdFile, []byte(old), 0644), setLocaltime(oldZone))
	}
	if err = change.WriteFile(ntpdFile, []byte(next), 0644); err != nil {
		return gatectl.Text{}, errors.Join(err, back())
	}
	if err = restart("ntpd", back); err != nil {
		return gatectl.Text{}, gatectl.Errorf("time settings taken back: %w", err)
	}
	if trusted {
		syslog.Logf("time zone %s, time servers %s (trusted)", zone, strings.Join(servers, " "))
		return gatectl.Textf("time zone %s, time servers %s (trusted). Running services keep the previous time zone until they are restarted.", zone, strings.Join(servers, ", ")), nil
	}
	syslog.Logf("time zone %s, time servers %s", zone, strings.Join(servers, " "))
	return gatectl.Textf("time zone %s, time servers %s. Running services keep the previous time zone until they are restarted.", zone, strings.Join(servers, ", ")), nil
}

// setLocaltime points the local time to the file of a zone.
func setLocaltime(zone string) error {
	link := localtime + ".gatectl"
	if err := os.Remove(link); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.Symlink(zone, link); err != nil {
		return err
	}
	return os.Rename(link, localtime)
}

// restart lets the packet filter allow the servers of a changed file and
// restarts the service with it. If one of them fails, back restores the old
// configuration, and its servers and the service come back.
func restart(service string, back func() error) error {
	run := func() error {
		if err := outbound.Sync(); err != nil {
			return err
		}
		if _, err := command.Run(30*time.Second, "/usr/sbin/rcctl", "restart", service); err != nil {
			return gatectl.Errorf("%s does not start: %w", service, err)
		}
		return nil
	}
	err := run()
	if err == nil {
		return nil
	}
	if undone := errors.Join(back(), run()); undone != nil {
		return errors.Join(err, gatectl.Errorf("not completely taken back: %w", undone))
	}
	return err
}

// logLink reports whether syslogd is connected to the log host. The reason
// of a failure is the one syslogd wrote to the system log.
func logLink(host string, port int, proto string) (*gatectl.LogLink, error) {
	if proto == "udp" {
		return &gatectl.LogLink{State: gatectl.LogUnchecked}, nil
	}
	connected := func() ([]logSocket, error) {
		fstat, err := command.Run(10*time.Second, "/usr/bin/fstat", "-n", "-s", "-u", "_syslogd")
		if err != nil {
			return nil, err
		}
		sockets := logSockets(fstat, host, port)
		if len(sockets) == 0 {
			return nil, nil
		}
		netstat, err := command.Output(10*time.Second, "/usr/bin/netstat", "-anv", "-p", "tcp")
		return established(netstat, sockets), err
	}
	now, err := connected()
	if err == nil && len(now) > 0 && proto == "tls" {
		// syslogd closes a connection whose certificate it does not accept.
		first := now[0].local
		time.Sleep(300 * time.Millisecond)
		if now, err = connected(); len(now) > 0 && now[0].local != first {
			now = nil
		}
	}
	if err != nil {
		return nil, err
	}
	silent := len(now) > 0 && proto == "tls" && now[0].transfers < minHandshake
	if len(now) > 0 && !silent {
		return &gatectl.LogLink{State: gatectl.LogConnected}, nil
	}
	messages, err := Tail("/var/log/messages", 256<<10)
	if err != nil {
		return nil, err
	}
	return logState(messages, logTargetName(host, port, proto), silent, time.Now()), nil
}

// Tail returns the last size bytes of a file.
func Tail(path string, size int64) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return "", err
	}
	data, err := io.ReadAll(io.NewSectionReader(f, max(0, info.Size()-size), size))
	return string(data), err
}

func syslogFlags() (string, error) {
	flags, err := command.Run(10*time.Second, "/usr/sbin/rcctl", "get", "syslogd", "flags")
	if err == nil && flags == "NO" {
		err = gatectl.Errorf("syslogd is disabled")
	}
	return flags, err
}

// activeCA returns the CA certificates syslogd checks the log host with, ""
// for those of the system.
func activeCA() (string, error) {
	flags, err := syslogFlags()
	if err != nil {
		return "", err
	}
	path := caFile(flags)
	if path == "" {
		return "", nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	_, certPEM, _, err := cert.Certificates(data)
	if err == nil && (len(certPEM) == 0 || len(certPEM) > maxCA) {
		err = gatectl.Errorf("%s: no or too many certificates", path)
	}
	if err != nil {
		return "", err
	}
	return string(certPEM), nil
}

func setSyslog(host string, port int, proto, ca string, dry bool) (gatectl.Text, error) {
	if err := checkLog(host, port, proto); err != nil {
		return gatectl.Text{}, err
	}
	if host == "" || proto != "tls" {
		ca = ""
	}
	ca, err := logCA(ca, time.Now())
	if err != nil {
		return gatectl.Text{}, err
	}
	flags, err := syslogFlags()
	if err != nil {
		return gatectl.Text{}, err
	}
	if dry {
		return gatectl.Text{}, nil
	}
	path := ""
	if ca != "" {
		path = syslogCA
	}
	oldConf, _, err := change.ReadText(syslogFile)
	if err != nil {
		return gatectl.Text{}, err
	}
	oldCA := read(syslogCA)
	write := func(conf, ca string, flags []string) error {
		var err error
		if ca != "" {
			err = change.WriteFile(syslogCA, []byte(ca), 0644)
		}
		if err == nil {
			_, err = command.Run(10*time.Second, "/usr/sbin/rcctl", append([]string{"set", "syslogd", "flags"}, flags...)...)
		}
		if err == nil {
			err = change.WriteFile(syslogFile, []byte(conf), 0644)
		}
		if err == nil && ca == "" {
			if err = os.Remove(syslogCA); errors.Is(err, os.ErrNotExist) {
				err = nil
			}
		}
		return err
	}
	back := func() error { return write(oldConf, oldCA, strings.Fields(flags)) }
	if err := write(withLogTarget(oldConf, host, port, proto), ca, withCAFile(flags, path)); err != nil {
		return gatectl.Text{}, errors.Join(err, back())
	}
	if err := restart("syslogd", back); err != nil {
		return gatectl.Text{}, gatectl.Errorf("log host taken back: %w", err)
	}
	if host == "" {
		syslog.Logf("log host removed")
		return gatectl.Textf("log host removed"), nil
	}
	syslog.Logf("log host %s://%s:%d", proto, host, port)
	return gatectl.Textf("log host %s://%s:%d", proto, host, port), nil
}

// mayRestart reports whether a service may be restarted from the web
// interface: those of the system and those of the product with the clients.
func mayRestart(name string) bool {
	p, err := profile.Installed()
	return restartable[name] || err == nil && slices.Contains(p.DomainServices(), name)
}

// Restart restarts one enabled service of the allowed list.
func Restart(name string) (gatectl.Text, error) {
	if err := root(); err != nil {
		return gatectl.Text{}, err
	}
	if !mayRestart(name) {
		return gatectl.Text{}, gatectl.Errorf("service %q cannot be restarted here", name)
	}
	on, err := enabled()
	if err != nil {
		return gatectl.Text{}, err
	}
	if !slices.Contains(on, name) {
		return gatectl.Text{}, gatectl.Errorf("service %q is not enabled", name)
	}
	if _, err := command.Run(2*time.Minute, "/usr/sbin/rcctl", "restart", name); err != nil {
		return gatectl.Text{}, err
	}
	syslog.Logf("service %s restarted", name)
	return gatectl.Textf("service %s restarted", name), nil
}

// Power reboots or powers off after a short delay, so that the answer still
// reaches the web interface.
func Power(action string) (gatectl.Text, error) {
	if err := root(); err != nil {
		return gatectl.Text{}, err
	}
	flag := map[string]string{"reboot": "-r", "halt": "-p"}[action]
	if flag == "" {
		return gatectl.Text{}, gatectl.Errorf("unknown action %q", action)
	}
	l, err := maintenance.Lock()
	if err != nil {
		return gatectl.Text{}, err
	}
	defer l.Close()
	cmd := command.Detached("/bin/sh", "-c", "sleep 3; exec /sbin/shutdown "+flag+" now")
	cmd.ExtraFiles = []*os.File{l} // nothing else starts until the system goes down
	if err := cmd.Start(); err != nil {
		return gatectl.Text{}, err
	}
	_ = cmd.Process.Release()
	syslog.Logf("action %s started", action)
	if action == "reboot" {
		return gatectl.Textf("The system restarts in a few seconds."), nil
	}
	return gatectl.Textf("The system is shutting down."), nil
}

// Diagnose runs one network test in a routing domain of this system.
func Diagnose(d gatectl.Diagnose) (string, error) {
	if err := ValidTarget(d.Target); err != nil {
		return "", err
	}
	if d.Rdomain != 0 && d.Rdomain != 1 {
		return "", gatectl.Errorf("give rdomain 0 (management) or 1 (services)")
	}
	rd := strconv.Itoa(d.Rdomain)
	var args []string
	six := "" // ping6(8) and traceroute6(8) for an IPv6 address
	if a, err := netip.ParseAddr(d.Target); err == nil && a.Is6() {
		six = "6"
	}
	switch d.Tool {
	case "ping":
		args = []string{"/sbin/ping" + six, "-n", "-c", "4", "-w", "2", d.Target}
	case "traceroute":
		args = []string{"/usr/sbin/traceroute" + six, "-n", "-q", "1", "-w", "2", "-m", "20", d.Target}
	case "lookup":
		args = []string{"/usr/bin/host", d.Target}
	default:
		return "", gatectl.Errorf("unknown tool %q", d.Tool)
	}
	out, err := command.Run(diagTimeout, "/sbin/route", append([]string{"-T", rd, "exec"}, args...)...)
	if err != nil && out == "" {
		return "", err
	}
	if len(out) > maxOutput {
		out = out[:maxOutput] + "\n…"
	}
	return out, nil
}
