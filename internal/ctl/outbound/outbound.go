// Package outbound keeps the destinations of the outgoing PF rules equal to
// the native configuration of the services. The rules themselves are fixed
// (/etc/pf.conf); the addresses and ports they refer to are the tables and
// macros of /etc/pf.d/outbound.conf, which only gatectl writes. The native
// files stay the source: gatectl reads the addresses from them.
package outbound

import (
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/fromix-de/libgate/gatectl"
)

// Services of the file. Every service has the table <out_name> and the
// macro out_name_ports; ntpd(8) has no setting for the port, so ntp has no macro.
const (
	dns         = "dns"          // unbound(8)
	ntp         = "ntp"          // ntpd(8)
	logging     = "syslog"       // syslogd(8), TCP and TLS
	mail        = "mail"         // smtpd(8)
	proxy       = "proxy"        // forwarding service of the product (Squid, syslog-ng)
	productDNS  = "product_dns"  // names looked up by the product itself
	productMail = "product_mail" // mail relay of the product

	productDirectory = "product_directory" // LDAP servers for the login to the web interface
)

var order = []string{dns, ntp, logging, mail, proxy, productDNS, productMail, productDirectory}

// ldapsPort is the port of a product without a directory.
const ldapsPort = "636"

// ntpPort is the port in the rule of ntp in /etc/pf.conf.
const ntpPort = "123"

// everywhere are the table entries of a service without known addresses;
// everywhere4 is what versions without IPv6 wrote.
const (
	everywhere4 = "0.0.0.0/0"
	everywhere  = everywhere4 + ", ::/0"
)

// ftpData are the ports of passive FTP data connections, the only range a
// product may ask for.
const ftpData = "1024:65535"

const (
	maxPorts = 128
	maxHosts = 64
)

var portName = map[string]string{"smtp": "25", "smtps": "465", "submission": "587", "syslog": "514", "syslog-tls": "6514"}

// target collects the destinations of one service.
type target struct {
	any   bool
	hosts []string
	ports []string
}

// host adds an address. A name opens the service for every address: PF
// resolves names only when it loads the rules. Loopback is never filtered.
func (t *target) host(s string) {
	ip, err := netip.ParseAddr(strings.Trim(s, "[]"))
	switch {
	case err != nil:
		t.any = true
	case !ip.IsLoopback() && !ip.IsUnspecified() && !slices.Contains(t.hosts, ip.String()):
		t.hosts = append(t.hosts, ip.String())
	}
}

func (t *target) port(s string) {
	if n, ok := portName[s]; ok {
		s = n
	}
	if n, err := strconv.Atoi(s); err != nil || n < 1 || n > 65535 {
		s = "1:65535" // a service name PF would have to know
	}
	if !slices.Contains(t.ports, s) {
		t.ports = append(t.ports, s)
	}
}

func (t target) wire() gatectl.Target {
	slices.SortFunc(t.ports, func(a, b string) int {
		x, _ := strconv.Atoi(a)
		y, _ := strconv.Atoi(b)
		return x - y
	})
	w := gatectl.Target{Any: t.any, Ports: strings.Join(t.ports, ", ")}
	if !t.any {
		w.Hosts = t.hosts
	}
	return w
}

// statements returns the lines without comments and empty lines.
func statements(text string) []string {
	var out []string
	for line := range strings.SplitSeq(strings.ReplaceAll(text, "\\\n", " "), "\n") {
		if i := strings.IndexByte(line, '#'); i == 0 || i > 0 && (line[i-1] == ' ' || line[i-1] == '\t') {
			line = line[:i]
		}
		if line = strings.TrimSpace(line); line != "" {
			out = append(out, line)
		}
	}
	return out
}

// resolvers reads the forwarders of the unbound.conf(5) files. A resolver
// that does not forward everything asks name servers anywhere.
func resolvers(files []string) gatectl.Target {
	var t target
	for _, text := range files {
		zone, forwards := false, false
		for _, line := range statements(text) {
			key, value, _ := strings.Cut(line, ":")
			value = strings.Trim(strings.TrimSpace(value), `"`)
			switch key {
			case "server", "remote-control", "stub-zone", "auth-zone", "view":
				zone = false
			case "forward-zone":
				zone = true
			case "name":
				forwards = forwards || zone && value == "."
			case "forward-addr", "stub-addr":
				value, _, _ = strings.Cut(value, "#")
				addr, port, ok := strings.Cut(value, "@")
				t.host(addr)
				if ok {
					t.port(port)
				}
			case "forward-host", "stub-host", "include", "include-toplevel":
				t.any = true
			case "forward-first", "stub-first":
				t.any = t.any || value != "no"
			}
		}
		t.any = t.any || !forwards
	}
	t.port("53")
	return t.wire()
}

// timeServers reads the servers of ntpd.conf(5).
func timeServers(text string) gatectl.Target {
	var t target
	for _, line := range statements(text) {
		if f := strings.Fields(line); len(f) >= 2 && (f[0] == "server" || f[0] == "servers") {
			t.host(f[1])
		}
	}
	t.port(ntpPort)
	return t.wire()
}

// logServers reads the TCP and TLS targets of syslog.conf(5). syslogd opens
// its UDP socket as root, so the rule of root applies to UDP targets.
func logServers(text string) gatectl.Target {
	var t target
	for _, line := range statements(text) {
		f := strings.Fields(line)
		if len(f) < 2 || !strings.HasPrefix(f[len(f)-1], "@") {
			continue
		}
		proto, rest, ok := strings.Cut(f[len(f)-1][1:], "://")
		if !ok || strings.HasPrefix(proto, "udp") {
			continue
		}
		port := "514"
		if strings.HasPrefix(proto, "tls") {
			port = "6514"
		}
		if i := strings.LastIndexByte(rest, ':'); i > strings.LastIndexByte(rest, ']') {
			rest, port = rest[:i], rest[i+1:]
		}
		t.host(rest)
		t.port(port)
	}
	if len(t.ports) == 0 {
		t.port("514") // a macro needs a value; the table is empty
	}
	return t.wire()
}

var relayHost = regexp.MustCompile(`\brelay\b.*\bhost\s+"?([^\s"]+)`)

// relays reads the relay hosts of smtpd.conf(5). A relay without a fixed
// host delivers to the mail servers of the recipients.
func relays(text string) gatectl.Target {
	var t target
	for _, line := range statements(text) {
		if strings.HasPrefix(line, "include") {
			t.any = true
		}
		if !strings.HasPrefix(line, "action") || !regexp.MustCompile(`\brelay\b`).MatchString(line) {
			continue
		}
		m := relayHost.FindStringSubmatch(line)
		if m == nil {
			t.any = true
			continue
		}
		raw := m[1]
		if !strings.Contains(raw, "://") {
			raw = "smtp://" + raw
		}
		u, err := url.Parse(raw)
		if err != nil || u.Hostname() == "" {
			t.any = true
			continue
		}
		t.host(u.Hostname())
		if u.Port() != "" {
			t.port(u.Port())
		}
	}
	for _, p := range []string{"25", "465", "587"} {
		t.port(p)
	}
	return t.wire()
}

// checkPorts checks a list of ports of a product and returns it sorted and
// without repetitions ("80, 443, 1024:65535").
func checkPorts(list string) (string, error) {
	var t target
	data := false
	for _, item := range strings.FieldsFunc(list, func(r rune) bool { return r == ',' || r == ' ' }) {
		if item == ftpData {
			data = true
			continue
		}
		port, err := strconv.Atoi(item)
		if err != nil || port < 1 || port > 65535 || strconv.Itoa(port) != item {
			return "", gatectl.Errorf("%q is not a port", item)
		}
		t.port(item)
	}
	if len(t.ports) == 0 {
		return "", gatectl.Errorf("give at least one port")
	}
	if len(t.ports) > maxPorts {
		return "", gatectl.Errorf("at most %d ports", maxPorts)
	}
	ports := t.wire().Ports
	if data {
		ports += ", " + ftpData
	}
	return ports, nil
}

// checkTarget checks a destination sent by a product.
func checkTarget(t gatectl.Target) (gatectl.Target, error) {
	ports, err := checkPorts(t.Ports)
	if err != nil {
		return t, err
	}
	t.Ports = ports
	if len(t.Hosts) > maxHosts {
		return t, gatectl.Errorf("at most %d destinations", maxHosts)
	}
	for _, h := range t.Hosts {
		if ip, err := netip.ParseAddr(h); err != nil || ip.Is4In6() || ip.Zone() != "" || ip.IsUnspecified() || ip.IsMulticast() || ip.String() != h {
			return t, gatectl.Errorf("%q is not an IP address", h)
		}
	}
	if t.Any {
		t.Hosts = nil
	}
	return t, nil
}

// Macros with the ports of the product for its clients. PF knows no empty
// list; nothing listens on port 0.
const (
	inTCP  = "in_tcp"
	inUDP  = "in_udp"
	noPort = "0"

	// service6 is the table with the IPv6 address of the service for the
	// clients. A rule cannot take it from the interface, as it does for IPv4:
	// pf(4) would also use, or even prefer, the link-local address.
	service6 = "service6"
)

// checkListen checks the ports a product opens for its clients.
func checkListen(list string) (gatectl.Target, error) {
	if list == "" || list == noPort {
		return gatectl.Target{Ports: noPort}, nil
	}
	ports, err := checkPorts(list)
	if err != nil {
		return gatectl.Target{}, err
	}
	for port := range strings.SplitSeq(ports, ", ") {
		if n, err := strconv.Atoi(port); err != nil || n < 1024 {
			return gatectl.Target{}, gatectl.Errorf("%q is not a port of at least 1024", port)
		}
	}
	return gatectl.Target{Ports: ports}, nil
}

const head = `# Destinations of the outgoing rules in /etc/pf.conf and /etc/pf.d. Written
# by gatectl from unbound.conf, ntpd.conf, syslog.conf, smtpd.conf and the
# settings of the product; changes made here are overwritten. After a change
# of those files: gatectl sync. 0.0.0.0/0 and ::/0 mean that a service
# has no fixed address, for example because its server is configured by name.
`

// render writes the file.
func render(targets map[string]gatectl.Target) string {
	var b strings.Builder
	b.WriteString(head)
	for _, name := range order {
		t := targets[name]
		hosts := strings.Join(t.Hosts, ", ")
		if t.Any {
			hosts = everywhere
		}
		if hosts != "" {
			hosts = " " + hosts
		}
		fmt.Fprintf(&b, "table <out_%s> persist {%s }\n", name, hosts)
		if name != ntp {
			fmt.Fprintf(&b, "out_%s_ports = \"{ %s }\"\n", name, t.Ports)
		}
	}
	b.WriteString("# Ports the product opens for its clients, 0 without any.\n")
	for _, name := range []string{inTCP, inUDP} {
		fmt.Fprintf(&b, "%s_ports = \"{ %s }\"\n", name, targets[name].Ports)
	}
	address := strings.Join(targets[service6].Hosts, ", ")
	if address != "" {
		address = " " + address
	}
	fmt.Fprintf(&b, "# IPv6 address of the service for the clients, empty without one.\ntable <%s> persist {%s }\n", service6, address)
	return b.String()
}

var (
	tableLine = regexp.MustCompile(`^table <(?:out_)?([a-z0-9_]+)> persist \{(?: (.+))? \}$`)
	portsLine = regexp.MustCompile(`^(?:out_)?([a-z_]+)_ports = "\{ (.+) \}"$`)
)

// reload reports whether the rules have to be loaded: for changed ports, and
// for a new table, which the kernel lacks.
func reload(old, next map[string]gatectl.Target) bool {
	for name, t := range next {
		if before, ok := old[name]; !ok || before.Ports != t.Ports {
			return true
		}
	}
	return false
}

// parse reads a file written by render.
func parse(text string) map[string]gatectl.Target {
	out := map[string]gatectl.Target{}
	for line := range strings.SplitSeq(text, "\n") {
		if m := tableLine.FindStringSubmatch(line); m != nil {
			name := m[1]
			t := out[name]
			if m[2] == everywhere || m[2] == everywhere4 {
				t.Any = true
			} else if m[2] != "" {
				t.Hosts = strings.Split(m[2], ", ")
			}
			if name == ntp {
				t.Ports = ntpPort
			}
			out[name] = t
		} else if m := portsLine.FindStringSubmatch(line); m != nil {
			t := out[m[1]]
			t.Ports = m[2]
			out[m[1]] = t
		}
	}
	return out
}

// open are the destinations before gatectl has read the configuration: the
// ports are limited, the addresses are not.
func open() map[string]gatectl.Target {
	return map[string]gatectl.Target{
		dns: {Any: true, Ports: "53"}, ntp: {Any: true, Ports: ntpPort},
		logging: {Any: true, Ports: "1:65535"}, mail: {Any: true, Ports: "25, 465, 587"},
		proxy:      {Any: true, Ports: "21, 80, 443, 1024:65535"},
		productDNS: {Any: true, Ports: "53"}, productMail: {Any: true, Ports: "25"},
		productDirectory: {Ports: ldapsPort}, // most products ask no directory
		inTCP:            {Ports: noPort}, inUDP: {Ports: noPort},
	}
}

// native holds the texts of the configuration files.
type native struct {
	unbound            []string
	service            string // hostname.if of the interface with the address for the clients
	ntpd, syslog, smtp string
}

// serviceAddress reads the IPv6 address from hostname.if(5) as gatectl writes
// it.
func serviceAddress(text string) gatectl.Target {
	var t gatectl.Target
	for _, line := range statements(text) {
		if f := strings.Fields(line); len(f) == 2 && f[0] == "inet6" {
			if p, err := netip.ParsePrefix(f[1]); err == nil && len(t.Hosts) == 0 {
				t.Hosts = []string{p.Addr().String()}
			}
		}
	}
	return t
}

// wanted returns the destinations for the native files. The destinations of
// the product come from product or, without it, from the current file.
func wanted(n native, current string, product *gatectl.Outbound) (map[string]gatectl.Target, error) {
	targets, old := open(), parse(current)
	for _, name := range []string{proxy, productDNS, productMail, productDirectory} {
		if t, err := checkTarget(old[name]); err == nil {
			targets[name] = t
		}
	}
	for _, name := range []string{inTCP, inUDP} {
		if t, err := checkListen(old[name].Ports); err == nil {
			targets[name] = t
		}
	}
	targets[dns], targets[ntp] = resolvers(n.unbound), timeServers(n.ntpd)
	targets[logging], targets[mail] = logServers(n.syslog), relays(n.smtp)
	targets[service6] = serviceAddress(n.service)
	if product != nil {
		directory := product.Directory
		if directory.Ports == "" {
			directory.Ports = ldapsPort // a macro needs a value; the table is empty
		}
		for name, t := range map[string]gatectl.Target{proxy: product.Proxy, productDNS: product.DNS, productMail: product.Mail, productDirectory: directory} {
			checked, err := checkTarget(t)
			if err != nil {
				return nil, gatectl.Errorf("%s: %w", name, err)
			}
			targets[name] = checked
		}
		for name, ports := range map[string]string{inTCP: product.Listen.TCP, inUDP: product.Listen.UDP} {
			checked, err := checkListen(ports)
			if err != nil {
				return nil, gatectl.Errorf("%s: %w", name, err)
			}
			targets[name] = checked
		}
	}
	return targets, nil
}

// list returns the destinations that the rules use, in the order of the file.
func list(targets map[string]gatectl.Target, rules string) []gatectl.OutboundService {
	var out []gatectl.OutboundService
	for _, name := range order {
		if t, ok := targets[name]; ok && strings.Contains(rules, "<out_"+name+">") {
			out = append(out, gatectl.OutboundService{Name: name, Target: t})
		}
	}
	return out
}

const include = `include "/etc/pf.d/outbound.conf"`

// errUnmanaged: the rules do not use the file, so nothing depends on it.
var errUnmanaged = gatectl.Errorf("/etc/pf.conf does not include /etc/pf.d/outbound.conf, the destinations can only be changed in the files")

// managed reports whether the rules use the file.
func managed(pf string) bool {
	return slices.ContainsFunc(strings.Split(pf, "\n"), func(l string) bool { return strings.TrimSpace(l) == include })
}

// describe returns a destination as text.
func describe(t gatectl.Target) string {
	hosts := strings.Join(t.Hosts, ",")
	switch {
	case t.Any:
		hosts = "any"
	case hosts == "":
		return "none"
	}
	if t.Ports != "" {
		hosts += " port " + t.Ports
	}
	return hosts
}
