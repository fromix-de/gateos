// Package sysset implements the basic system settings of gatectl: host
// name, time zone and time servers, remote log target, the system state,
// service restarts, reboot and the network tests. Like gatectl net it edits
// single lines of the native files and keeps all others.
package sysset

import (
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/fromix-de/libgate/cert"
	"github.com/fromix-de/libgate/gatectl"
)

var (
	labelPattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	zonePattern  = regexp.MustCompile(`^[A-Za-z_]+(/[A-Za-z0-9_+-]+){0,2}$`)
	// The characters syspatch(8) accepts in /etc/installurl, without user
	// name and query.
	mirrorPattern = regexp.MustCompile(`^https?://[A-Za-z0-9.-]+(:[0-9]{1,5})?(/[A-Za-z0-9._~%/+-]*)?$`)
)

// hostsMark marks the line of /etc/hosts that names this system.
const hostsMark = "# gateos-config"

// syslogMark precedes the remote log line in /etc/syslog.conf.
const syslogMark = "# gatectl: remote log target"

// ValidHost checks a host name: one label.
func ValidHost(name string) error {
	if !labelPattern.MatchString(name) {
		return gatectl.Errorf("invalid host name %q (a-z, 0-9 and -, at most 63 characters)", name)
	}
	return nil
}

// ValidDomain checks a DNS domain of at least two labels.
func ValidDomain(domain string) error {
	labels := strings.Split(domain, ".")
	if len(domain) > 200 || len(labels) < 2 {
		return gatectl.Errorf("invalid DNS domain %q", domain)
	}
	for _, l := range labels {
		if !labelPattern.MatchString(l) {
			return gatectl.Errorf("invalid DNS domain %q", domain)
		}
	}
	return nil
}

// ValidTarget checks a host name or an IP address of a time server, a log
// host or a network test.
func ValidTarget(s string) error {
	if a, err := netip.ParseAddr(s); err == nil {
		if a.Is4In6() || a.Zone() != "" || a.IsUnspecified() || a.IsMulticast() || a.Is6() && a.IsLinkLocalUnicast() {
			return gatectl.Errorf("invalid address %q", s)
		}
		return nil
	}
	labels := strings.Split(strings.TrimSuffix(s, "."), ".")
	if len(s) > 253 || len(labels) < 2 {
		return gatectl.Errorf("invalid name %q, give a fully qualified name or an IP address", s)
	}
	for _, l := range labels {
		if !labelPattern.MatchString(strings.ToLower(l)) {
			return gatectl.Errorf("invalid name %q", s)
		}
	}
	return nil
}

// ValidMirror checks an OpenBSD mirror for /etc/installurl: http or https;
// syspatch and pkg_add check the signatures of the files themselves.
func ValidMirror(url string) error {
	if len(url) > 256 || !mirrorPattern.MatchString(url) {
		return gatectl.Errorf("invalid mirror, expected http(s)://host/path, for example https://cdn.openbsd.org/pub/OpenBSD")
	}
	return nil
}

// ValidZone checks the form of a time zone name below /usr/share/zoneinfo.
func ValidZone(zone string) error {
	if !zonePattern.MatchString(zone) || strings.Contains(zone, "..") {
		return gatectl.Errorf("invalid time zone %q", zone)
	}
	return nil
}

var (
	proxyLine = regexp.MustCompile(`^HTTP_PROXY='([^']*)'$`)
	// The rule of is_proxy in lib.sh, which the installer uses: a value it
	// accepted must stay valid here. Printable ASCII without @ / \ ' and blanks.
	loginPattern = regexp.MustCompile(`^[!-&(-.0-?A-\[\]-~]{1,128}$`)
)

// readProxy reads the HTTP proxy for updates, [user:password@]host[:port],
// from the text of system.conf.
func readProxy(conf string) (p gatectl.UpdateProxy) {
	for _, l := range lines(conf) {
		m := proxyLine.FindStringSubmatch(l)
		if m == nil || m[1] == "" {
			continue
		}
		host := m[1]
		if at := strings.LastIndex(host, "@"); at >= 0 {
			p.User, p.Password, _ = strings.Cut(host[:at], ":")
			host = host[at+1:]
		}
		p.Host, p.Port = host, 80
		if name, port, err := net.SplitHostPort(host); err == nil {
			p.Host = name
			p.Port, _ = strconv.Atoi(port)
		} else {
			p.Host = strings.Trim(host, "[]")
		}
	}
	p.HasPassword = p.Password != ""
	return p
}

// writeProxy puts the proxy into the text of system.conf.
func writeProxy(conf string, p gatectl.UpdateProxy) string {
	value := p.Address()
	if value != "" && p.User != "" {
		value = p.User + ":" + p.Password + "@" + value
	}
	line, found := "HTTP_PROXY='"+value+"'", false
	l := lines(conf)
	for i := range l {
		if strings.HasPrefix(l[i], "HTTP_PROXY=") {
			l[i], found = line, true
		}
	}
	if !found {
		l = append(l, line)
	}
	return join(l)
}

// newProxy checks the proxy of a request; an empty password with
// HasPassword keeps the stored one, but never hands it to another proxy.
func newProxy(p, stored gatectl.UpdateProxy) (gatectl.UpdateProxy, error) {
	none := gatectl.UpdateProxy{}
	if p.Host == "" {
		if p.User != "" {
			return none, gatectl.Errorf("the login of the proxy needs an address")
		}
		return none, nil
	}
	p.Host = strings.ToLower(p.Host)
	// Like the installer: also a name of a single label.
	if ValidHost(p.Host) != nil {
		if err := ValidTarget(p.Host); err != nil {
			return none, err
		}
	}
	if p.Port < 1 || p.Port > 65535 {
		return none, gatectl.Errorf("invalid port of the proxy")
	}
	if p.User == "" {
		p.Password = ""
	} else {
		if p.Password == "" && p.HasPassword && p.User == stored.User && strings.EqualFold(p.Host, stored.Host) {
			p.Password = stored.Password
		}
		if p.Password == "" {
			return none, gatectl.Errorf("the password of the proxy is missing")
		}
		if strings.Contains(p.User, ":") || !loginPattern.MatchString(p.User) || !loginPattern.MatchString(p.Password) {
			return none, gatectl.Errorf("the login of the proxy may only contain ASCII characters without blanks and @ / \\ ', the user name no colon")
		}
	}
	p.HasPassword = p.Password != ""
	return p, nil
}

func lines(text string) []string {
	if text == "" {
		return nil
	}
	return strings.Split(strings.TrimSuffix(text, "\n"), "\n")
}

func join(l []string) string {
	if len(l) == 0 {
		return ""
	}
	return strings.Join(l, "\n") + "\n"
}

// hostsWithName renames the marked line of hosts(5); its address stays.
func hostsWithName(text, host, domain string) (string, bool) {
	l := lines(text)
	for i, line := range l {
		if !strings.HasSuffix(line, hostsMark) {
			continue
		}
		f := strings.Fields(strings.TrimSuffix(line, hostsMark))
		if len(f) == 0 {
			return text, false
		}
		l[i] = fmt.Sprintf("%s\t%s.%s %s\t%s", f[0], host, domain, host, hostsMark)
		return join(l), true
	}
	return text, false
}

// ntpServers returns the servers of ntpd.conf(5) in file order.
func ntpServers(text string) []string {
	var out []string
	for _, line := range lines(text) {
		f := strings.Fields(line)
		if len(f) >= 2 && (f[0] == "servers" || f[0] == "server") {
			out = append(out, f[1])
		}
	}
	return out
}

// ntpTrust reports whether ntpd.conf(5) trusts a time server. ntpd then
// sets a slow clock at boot from its unauthenticated answer.
func ntpTrust(text string) string {
	for _, line := range lines(text) {
		line, _, _ = strings.Cut(line, "#")
		f := strings.Fields(line)
		if len(f) > 2 && (f[0] == "servers" || f[0] == "server") && slices.Contains(f[2:], "trusted") {
			return gatectl.TrustYes
		}
	}
	return gatectl.TrustNo
}

// validServers checks the time servers. Trusted ones must be addresses: ntpd
// starts before the resolvers unbound_0 and unbound_1, and with a name it
// gives up setting the clock when its DNS probe fails.
func validServers(servers []string, trusted bool) error {
	if len(servers) == 0 || len(servers) > 8 {
		return gatectl.Errorf("give one to eight time servers")
	}
	for _, s := range servers {
		// ntpd.conf(5) has no setting for the port.
		if host, port, ok := strings.Cut(s, ":"); ok && ValidTarget(host) == nil && !strings.Contains(port, ":") {
			return gatectl.Errorf("time servers are always asked on port 123, OpenBSD cannot change it: give %s without a port", host)
		}
		if err := ValidTarget(s); err != nil {
			return err
		}
		if _, err := netip.ParseAddr(s); trusted && err != nil {
			return gatectl.Errorf("trusted time servers need IP addresses, %s is a name: names cannot be resolved yet when ntpd starts", s)
		}
	}
	return nil
}

// withNTPServers puts the servers in place of the first server or servers
// line of ntpd.conf and leaves out further such lines, like gateos-config.
// constraint and constraints lines are left out as well: they need HTTPS
// to outside servers, and without them ntpd never sets the clock.
func withNTPServers(text string, servers []string, trusted bool) string {
	var out, own []string
	for _, s := range servers {
		line := "servers " + s
		if trusted {
			line += " trusted"
		}
		own = append(own, line)
	}
	done := false
	for _, line := range lines(text) {
		f := strings.Fields(line)
		if len(f) >= 1 && (f[0] == "constraint" || f[0] == "constraints") {
			continue
		}
		if len(f) >= 2 && (f[0] == "servers" || f[0] == "server") {
			if !done {
				out = append(out, own...)
			}
			done = true
			continue
		}
		out = append(out, line)
	}
	if !done {
		out = append(out, own...)
	}
	return join(out)
}

// logTarget reads the remote log line below the mark of syslog.conf(5).
func logTarget(text string) (host string, port int, proto string) {
	l := lines(text)
	for i := 0; i+1 < len(l); i++ {
		if l[i] != syslogMark {
			continue
		}
		f := strings.Fields(l[i+1])
		if len(f) != 2 || !strings.HasPrefix(f[1], "@") {
			return "", 0, ""
		}
		target := strings.TrimPrefix(f[1], "@")
		proto = "udp"
		for _, p := range []string{"tcp4://", "tls4://", "udp4://", "tcp6://", "tls6://", "udp6://"} {
			if rest, ok := strings.CutPrefix(target, p); ok {
				proto, target = p[:3], rest
			}
		}
		h, ps, err := net.SplitHostPort(target)
		n, err2 := strconv.Atoi(ps)
		if err != nil || err2 != nil {
			return "", 0, ""
		}
		return h, n, proto
	}
	return "", 0, ""
}

// withLogTarget sets ("" removes) the remote log line below the mark.
func withLogTarget(text, host string, port int, proto string) string {
	var out []string
	l := lines(text)
	for i := 0; i < len(l); i++ {
		if l[i] == syslogMark {
			i++ // the line below the mark belongs to it
			continue
		}
		out = append(out, l[i])
	}
	if host != "" {
		out = append(out, syslogMark, "*.*\t\t\t\t\t\t"+logTargetName(host, port, proto))
	}
	return join(out)
}

// checkLog validates a remote log target.
func checkLog(host string, port int, proto string) error {
	if host == "" {
		return nil
	}
	if err := ValidTarget(host); err != nil {
		return err
	}
	if port < 1 || port > 65535 {
		return gatectl.Errorf("port %d is invalid", port)
	}
	if proto != "udp" && proto != "tcp" && proto != "tls" {
		return gatectl.Errorf("give the protocol udp, tcp or tls")
	}
	return nil
}

// maxCA limits the CA certificates of the log host.
const maxCA = 16 << 10

// logCA checks the CA certificates of a log host and returns them as PEM
// without any other text.
func logCA(text string, now time.Time) (string, error) {
	if strings.TrimSpace(text) == "" {
		return "", nil
	}
	if len(text) > maxCA {
		return "", gatectl.Errorf("the CA certificates are too large (at most 16 KB)")
	}
	certs, certPEM, key, err := cert.Certificates([]byte(text))
	switch {
	case err != nil:
		return "", gatectl.Errorf("the CA certificate cannot be read: %w", err)
	case key:
		return "", gatectl.Errorf("the text contains a private key, only the CA certificate is expected")
	case len(certs) == 0:
		return "", gatectl.Errorf("no certificate in PEM format found")
	}
	for _, c := range certs {
		switch {
		case !c.IsCA:
			return "", gatectl.Errorf("%s is not a CA certificate", c.Subject)
		case now.After(c.NotAfter):
			return "", gatectl.Errorf("CA certificate %s expired on %s", c.Subject, c.NotAfter.Format("2006-01-02"))
		case now.Before(c.NotBefore):
			return "", gatectl.Errorf("CA certificate %s is not valid before %s", c.Subject, c.NotBefore.Format("2006-01-02"))
		}
	}
	return string(certPEM), nil
}

// caFile returns the file of the option -C of syslogd(8), "" without it.
func caFile(flags string) string {
	f := strings.Fields(flags)
	for i, v := range f {
		if v == "-C" && i+1 < len(f) {
			return f[i+1]
		}
		if rest, ok := strings.CutPrefix(v, "-C"); ok {
			return rest
		}
	}
	return ""
}

// withCAFile sets ("" removes) the option -C and keeps all other flags.
func withCAFile(flags, path string) []string {
	var out []string
	f := strings.Fields(flags)
	for i := 0; i < len(f); i++ {
		if f[i] == "-C" {
			i++
		} else if !strings.HasPrefix(f[i], "-C") {
			out = append(out, f[i])
		}
	}
	if path != "" {
		out = append(out, "-C", path)
	}
	return out
}

// Services of the system that may be restarted from the web interface.
var restartable = map[string]bool{"sshd": true, "ntpd": true, "syslogd": true, "snmpd": true, "cron": true,
	"unbound_0": true, "unbound_1": true, "unbound": true}
