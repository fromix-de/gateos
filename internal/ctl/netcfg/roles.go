package netcfg

import (
	"maps"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/fromix-de/gateos/internal/ctl/dns"
	"github.com/fromix-de/libgate/gatectl"
)

// The roles of the network cards are their interface groups in hostname.if.
// Every role is on exactly one card. Squid and its resolver live in the
// routing domain of INT and EXT: domain 0 while the management card carries
// all roles, otherwise domain 1. INT and EXT therefore enter and leave the
// management card together. MGMT never moves.
const (
	roleMGMT = "MGMT"
	roleINT  = "INT"
	roleEXT  = "EXT"

	serviceDomain = 1
	loopbackFile  = "/etc/hostname.lo1"
)

// loopback of the service domain, as gateos-config writes it: its 127.0.0.1
// carries the resolver of the domain.
var loopbackLines = []string{"# Written by gatectl.", "rdomain 1", "inet 127.0.0.1/8", "up"}

// services is what the native files of the services depend on: the cards of
// the roles, the routing domain of the services and the address of the proxy.
type services struct {
	mgmt, internal, external string
	rdomain                  int
	address                  string // of the proxy: the shared one, else that of the internal card; empty with DHCP
	address6                 string // the same for IPv6, empty without
	proxy                    string // interface with that address
}

// serviceStep brings the files of the services in line with the cards and
// restarts what depends on them. It works on the current texts instead of
// restoring old ones, so a change made while the confirmation is pending
// (another access list, another DNS server) neither blocks the way back nor
// gets lost. Without roles only the address of the proxy changed.
type serviceStep struct {
	services
	roles   bool     // the cards of the roles changed, not only an address
	servers []string // DNS servers of the services, empty keeps the file

	back     bool     // takes a change back: every part is tried
	rejected []string // DNS servers written by the change that is taken back
	restore  serviceState
	warning  error // the network change stands, but the product does not run
}

// serviceState are values a change of the services loses and its way back
// needs: the cards do not tell them.
type serviceState struct {
	Listen      string `json:"listen,omitempty"`       // http_port before the change
	ListenAfter string `json:"listen_after,omitempty"` // and after it
	NTP         string `json:"ntp,omitempty"`          // ntpd_rtable before the change
}

// stepBetween returns what the services need between two configurations, nil
// for nothing.
func stepBetween(before, after *config) *serviceStep {
	o, n := before.services(), after.services()
	if o == n || !n.complete() {
		return nil
	}
	step := &serviceStep{services: n}
	if o.rdomain != serviceDomain {
		step.servers = after.servers // later the operator may have changed them
	}
	o.address, o.address6 = n.address, n.address6
	step.roles = o != n
	return step
}

// complete reports whether every role is on a card.
func (s services) complete() bool { return s.mgmt != "" && s.internal != "" && s.external != "" }

func (c *config) services() services {
	s := services{mgmt: c.holder(roleMGMT), internal: c.holder(roleINT), external: c.holder(roleEXT)}
	k, _ := c.card(s.internal)
	s.rdomain, s.proxy = k.rdomain, k.name
	if shared, ok := c.sharedOn(k.name); ok {
		k, s.proxy = shared, shared.name
	}
	if k.prefix.IsValid() {
		s.address = k.prefix.Addr().String()
	}
	if k.prefix6.IsValid() {
		s.address6 = k.prefix6.Addr().String()
	}
	return s
}

// addresses are those of the proxy, IPv4 first.
func (s services) addresses() []string {
	return slices.DeleteFunc([]string{s.address, s.address6}, func(a string) bool { return a == "" })
}

func (c *config) holder(role string) string {
	for _, k := range c.cards {
		if hasRole(k, role) {
			return k.name
		}
	}
	return ""
}

// with parses the configuration with the edited files.
func (c *config) with(edit edits) (*config, error) {
	files := map[string]file{}
	maps.Copy(files, c.files)
	for path, l := range edit.lines {
		if l == nil {
			delete(files, path)
		} else {
			files[path] = file{Text: join(l)}
		}
	}
	next, err := parse(files)
	if err == nil {
		next.links = c.links
		next.hardware, next.resolvers, next.localDNS, next.carpStates = c.hardware, c.resolvers, c.localDNS, c.carpStates
	}
	return next, err
}

// takeRoles moves INT, EXT or both to cards that are set up in c. want names
// the card of each role to move.
func (c *config) takeRoles(want map[string]string, edit edits) error {
	now := c.services()
	if !now.complete() {
		return gatectl.Errorf("the roles MGMT, INT and EXT are not completely assigned, check the files")
	}
	next := now
	for role, name := range want {
		if k, err := c.configured(name); err != nil {
			return err
		} else if k.mode == "none" {
			return gatectl.Errorf("%s has no address, give one with the role", name)
		}
		if role == roleINT {
			next.internal = name
		} else {
			next.external = name
		}
	}
	if (next.internal == now.mgmt) != (next.external == now.mgmt) {
		internal, external := want[roleINT], want[roleEXT]
		if internal != "" && external != "" {
			return gatectl.Errorf("INT and EXT can only leave or take over %s together", now.mgmt)
		}
		next.internal, next.external = internal+external, internal+external
	}
	if next == now {
		return gatectl.Errorf("INT is already on %s, EXT on %s", now.internal, now.external)
	}
	for _, name := range []string{now.internal, now.external, next.internal, next.external} {
		k, _ := c.card(name)
		if name != now.mgmt && k.rdomain == mgmtDomain {
			setDomain(k, serviceDomain, edit)
		} else if name != now.mgmt && k.rdomain != serviceDomain {
			return gatectl.Errorf("%s is in rdomain %d, change its file", name, k.rdomain)
		}
		setRoles(edit, k, next)
	}
	return nil
}

// setRoles writes the group line of a card. Groups that are no role stay.
func setRoles(edit edits, k card, next services) {
	groups := []string{}
	for _, r := range []struct{ role, card string }{{roleMGMT, next.mgmt}, {roleINT, next.internal}, {roleEXT, next.external}} {
		if r.card == k.name {
			groups = append(groups, "group "+r.role)
		}
	}
	for _, r := range k.roles {
		if r != roleMGMT && r != roleINT && r != roleEXT {
			groups = append(groups, "group "+r)
		}
	}
	old := edit.get(k.path)
	at := slices.IndexFunc(old, func(line string) bool { return firstField(line) == "group" })
	l := slices.DeleteFunc(slices.Clone(old), func(line string) bool { return firstField(line) == "group" })
	if at < 0 {
		at = afterComments(l)
		if at < len(l) && firstField(l[at]) == "rdomain" {
			at++
		}
	}
	if len(groups) > 0 {
		l = slices.Insert(l, at, strings.Join(groups, " "))
	}
	edit.lines[k.path] = l
}

// loopback keeps the loopback interface of the service domain as long as a
// card is in it: the kernel needs it and the resolver listens there. Only
// create writes a missing one.
func (c *config) loopback(edit edits, create bool) error {
	after, err := c.with(edit)
	if err != nil {
		return err
	}
	f, exists := after.files[loopbackFile]
	used := after.hasDomain(serviceDomain)
	switch {
	case used && exists && create && parseCard("lo1", loopbackFile, f.Text).rdomain != serviceDomain:
		return gatectl.Errorf("%s does not belong to rdomain %d, change its file", loopbackFile, serviceDomain)
	case used && !exists && create:
		edit.lines[loopbackFile] = slices.Clone(loopbackLines)
	case !used && exists && ownLoopback(f.Text):
		edit.lines[loopbackFile] = nil
	}
	return nil
}

// ownLoopback reports whether the file holds only what gateOS writes. Local
// additions keep it.
func ownLoopback(text string) bool {
	return slices.Equal(settings(lines(text)), settings(loopbackLines))
}

// settings are the lines without comments and surplus blanks.
func settings(l []string) []string {
	var out []string
	for _, line := range nonComment(l) {
		out = append(out, strings.Join(strings.Fields(line), " "))
	}
	return out
}

func (c *config) hasDHCP(rdomain int) bool {
	return slices.ContainsFunc(c.cards, func(k card) bool { return k.rdomain == rdomain && k.mode == "dhcp" })
}

func isLoopback(name string) bool { return strings.TrimRight(name, "0123456789") == "lo" }

func firstField(line string) string {
	value, _, _ := strings.Cut(line, "#")
	if f := strings.Fields(value); len(f) > 0 {
		return f[0]
	}
	return ""
}

// afterComments is the index of the first line with a setting.
func afterComments(l []string) int {
	if i := slices.IndexFunc(l, func(line string) bool { return firstField(line) != "" }); i >= 0 {
		return i
	}
	return len(l)
}

// rcSettings returns rc.conf.local for services in the given routing domain:
// the instance unbound_1 and the routing domain of the product services. ntpd leaves domain
// 1 when the services do; ntp is its routing domain to set again on the way
// back, empty for none.
func rcSettings(text string, rdomain int, ntp string, services []string) string {
	drop := []string{"unbound_1_flags", "unbound_1_rtable"}
	for _, name := range services {
		drop = append(drop, name+"_rtable")
	}
	if rdomain != serviceDomain {
		drop = append(drop, "ntpd_rtable")
	}
	var out []string
	for _, line := range lines(text) {
		key, value, ok := strings.Cut(line, "=")
		if ok && slices.Contains(drop, key) {
			continue
		}
		if ok && key == "pkg_scripts" {
			scripts := slices.DeleteFunc(strings.Fields(value), func(s string) bool { return s == "unbound_1" })
			if rdomain == serviceDomain {
				scripts = slices.Insert(scripts, slices.Index(scripts, "unbound_0")+1, "unbound_1")
			}
			line = "pkg_scripts=" + strings.Join(scripts, " ")
		}
		out = append(out, line)
	}
	if rdomain == serviceDomain {
		out = append(out, "unbound_1_flags=-c "+dns.ServiceFile, "unbound_1_rtable=1")
		for _, name := range services {
			out = append(out, name+"_rtable=1")
		}
		if ntp != "" && rcValue(text, "ntpd_rtable") == "" {
			out = append(out, "ntpd_rtable="+ntp)
		}
	}
	return join(out)
}

// rcValue returns the value of a variable in rc.conf.local.
func rcValue(text, key string) string {
	for _, line := range lines(text) {
		if k, v, ok := strings.Cut(line, "="); ok && k == key {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// roleFile returns /etc/gateos/roles with the cards of the roles.
func roleFile(text string, s services) string {
	l := lines(text)
	for i, line := range l {
		switch key, _, _ := strings.Cut(line, "="); key {
		case "INT_IF":
			l[i] = "INT_IF=" + s.proxy
		case "EXT_IF":
			l[i] = "EXT_IF=" + s.external
		}
	}
	return join(l)
}

// proxyListen moves the proxy port in the Squid file of patchGate to the
// addresses, one line for each; without an IPv4 address (DHCP) Squid listens
// on all addresses of its routing domain and the packet filter limits the
// access. The mark tells patchGate to take the addresses over into its
// settings. On the way back restore names the port from before, unless it was
// changed meanwhile.
func proxyListen(text string, addresses []string, restore serviceState) (string, error) {
	l := lines(text)
	first := slices.IndexFunc(l, isListen)
	if first < 0 {
		return text, nil
	}
	f, old := strings.Fields(l[first]), listenOf(text)
	var listen []string
	if restore.Listen != "" && restore.ListenAfter == old {
		listen = strings.Fields(restore.Listen)
	} else if at, err := netip.ParseAddrPort(f[1]); err != nil {
		return text, nil // only a port: valid for every address
	} else if port := strconv.Itoa(int(at.Port())); len(addresses) == 0 || strings.Contains(addresses[0], ":") {
		listen = []string{port}
	} else {
		for _, a := range addresses {
			listen = append(listen, net.JoinHostPort(a, port))
		}
	}
	if !strings.Contains(listen[0], ":") && listen[0] != f[1] && slices.Contains(f, "ssl-bump") {
		return "", gatectl.Errorf("TLS inspection requires a static address on the interface with the role INT")
	}
	if strings.Join(listen, " ") == old {
		return text, nil
	}
	var out []string
	if first == 0 || l[first-1] != gatectl.ListenMark {
		out = append(out, gatectl.ListenMark)
	}
	for _, a := range listen {
		out = append(out, strings.Replace(l[first], f[1], a, 1))
	}
	rest := slices.DeleteFunc(slices.Clone(l[first:]), isListen)
	return join(slices.Concat(l[:first], out, rest)), nil
}

func isListen(line string) bool {
	f := strings.Fields(line)
	return len(f) > 1 && f[0] == "http_port"
}

// listenOf returns the proxy port of the Squid file: a port, or an address
// with its port for each protocol, separated by a blank.
func listenOf(text string) string {
	var out []string
	for _, line := range lines(text) {
		if isListen(line) {
			out = append(out, strings.Fields(line)[1])
		}
	}
	return strings.Join(out, " ")
}
