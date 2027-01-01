// Package netcfg implements gatectl net: addresses of the network cards,
// default gateways and static routes in the native files /etc/hostname.*
// and /etc/mygate. A change replaces single lines and keeps every other
// line, including local additions. Changes of routing domain 0, the
// management network, are only kept after a confirmation.
package netcfg

import (
	"crypto/sha256"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/fromix-de/libgate/gatectl"
	"github.com/fromix-de/libgate/validate"
)

// mygate is the file of the default gateway of routing domain 0.
const mygate = "/etc/mygate"

// mgmtDomain is the routing domain of the management network.
const mgmtDomain = 0

// file is one native file as read.
type file struct {
	Text  string
	Stamp string
}

// route is a route command of a hostname.if file.
type route struct {
	rdomain     int
	destination string // "default" or a prefix
	gateway     netip.Addr
	line        int
}

// family is the protocol of an address: IPv4 or IPv6.
type family int

const (
	inet family = iota
	inet6
)

func familyOf(a netip.Addr) family {
	if a.Is4() {
		return inet
	}
	return inet6
}

// String is the option of route(8) without its dash.
func (f family) String() string { return [...]string{"inet", "inet6"}[f] }

// words names the protocol in a message.
func (f family) words() string { return [...]string{"IPv4", "IPv6"}[f] }

func (r route) family() family { return familyOf(r.gateway) }

// is reports whether the route leads to the destination of a protocol: both
// have a "default".
func (r route) is(rdomain int, f family, destination string) bool {
	return r.rdomain == rdomain && r.family() == f && r.destination == destination
}

// card is the parsed hostname.if file of one interface.
type card struct {
	name     string
	path     string
	rdomain  int
	roles    []string
	mode     string // static, dhcp, shared or manual
	prefix   netip.Prefix
	inetLine int // index of the single inet line, -1 if none
	// The IPv6 address stands beside the IPv4 one, never alone.
	prefix6   netip.Prefix
	inet6Line int
	routes    []route
	note      gatectl.Text
	parent    string   // card below a carp interface or a VLAN or of pfsync
	vnetid    string   // ID of a VLAN
	ports     []string // network cards of a link aggregation
	lladdr    string   // its MAC address
	carp      carp     // with mode shared
}

// config is the parsed network configuration.
type config struct {
	files    map[string]file // by path; a missing mygate is absent
	cards    []card
	gates    [2]gate             // default gateways of mygate, by family
	hardware []hardware          // network cards found by the system
	links    map[string]hardware // state of all interfaces

	foreignCarp bool              // a CARP interface gatectl did not write
	carpStates  map[string]string // by interface, from ifconfig

	resolvers []string // DNS servers of the services from an earlier separation
	localDNS  error    // why /etc/resolv.conf does not lead to the local resolver
	servers   []string // DNS servers of the services to write with the change
}

// gate is the first gateway of a protocol in mygate and the index of its line,
// -1 if there is none.
type gate struct {
	address netip.Addr
	line    int
}

// Addresses are the addresses of a card. V6 stands beside V4 and may be
// missing.
type Addresses struct{ V4, V6 netip.Prefix }

func (a Addresses) String() string {
	if a.V6.IsValid() {
		return a.V4.String() + ", " + a.V6.String()
	}
	return a.V4.String()
}

func (k card) addresses() Addresses { return Addresses{k.prefix, k.prefix6} }

func lines(text string) []string {
	return strings.Split(strings.TrimSuffix(text, "\n"), "\n")
}

func join(list []string) string { return strings.Join(list, "\n") + "\n" }

// revision is the common stamp of all files of the configuration.
func (c *config) revision() string {
	paths := make([]string, 0, len(c.files))
	for p := range c.files {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	h := sha256.New()
	for _, p := range paths {
		fmt.Fprintf(h, "%s\x00%s\x00", p, c.files[p].Stamp)
	}
	return fmt.Sprintf("%x", h.Sum(nil))[:24]
}

// parse builds the configuration from the files. Names of hostname.if
// files are given by their path /etc/hostname.<if>.
func parse(files map[string]file) (*config, error) {
	c := &config{files: files, gates: [2]gate{{line: -1}, {line: -1}}}
	for path, f := range files {
		if resolverOf(path) != "" {
			continue // kept for the revision and changes of the DNS servers
		}
		if path == mygate {
			for i, raw := range lines(f.Text) {
				value, _, _ := strings.Cut(raw, "#")
				a, err := netip.ParseAddr(strings.TrimSpace(value))
				if r, ok := parseRoute(strings.Fields(value), i); ok && r.rdomain == 0 && r.destination == "default" {
					a, err = r.gateway, nil
				}
				if err != nil {
					continue
				}
				if g := &c.gates[familyOf(a)]; g.line < 0 {
					*g = gate{a, i}
				}
			}
			continue
		}
		name, ok := strings.CutPrefix(path, "/etc/hostname.")
		if !ok || !validName(name) {
			return nil, gatectl.Errorf("unexpected file %s", path)
		}
		k := parseCard(name, path, f.Text)
		c.foreignCarp = c.foreignCarp || strings.HasPrefix(name, "carp") && k.mode != modeShared
		c.cards = append(c.cards, k)
	}
	sort.Slice(c.cards, func(i, j int) bool { return c.cards[i].name < c.cards[j].name })
	return c, nil
}

func validName(name string) bool {
	if name == "" || len(name) > 15 {
		return false
	}
	for i, r := range name {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' && i > 0) {
			return false
		}
	}
	return name[len(name)-1] >= '0' && name[len(name)-1] <= '9'
}

// reason says why a card cannot be changed here.
func (k card) reason() gatectl.Text {
	if k.note.IsZero() {
		return gatectl.Textf("unsupported configuration")
	}
	return k.note
}

func parseCard(name, path, text string) card {
	k := card{name: name, path: path, mode: "manual", inetLine: -1, inet6Line: -1}
	count, count6 := 0, 0
	for i, raw := range lines(text) {
		value, _, _ := strings.Cut(raw, "#")
		f := strings.Fields(value)
		if len(f) == 0 {
			continue
		}
		k.parseLink(f)
		switch {
		case f[0] == "rdomain" && len(f) == 2:
			k.rdomain, _ = strconv.Atoi(f[1])
		case f[0] == "group":
			for j := 1; j < len(f); j++ {
				if f[j] != "group" {
					k.roles = append(k.roles, f[j])
				}
			}
		case f[0] == "inet" || f[0] == "dhcp" || f[0] == "autoconf":
			count++
			k.inetLine = i
			if len(f) == 2 && f[1] == "autoconf" {
				k.mode = "dhcp"
			} else if p, err := netip.ParsePrefix(strings.Join(f[1:], " ")); err == nil && len(f) == 2 && p.Addr().Is4() {
				k.mode, k.prefix = "static", p
			} else {
				k.mode = "manual"
			}
		case f[0] == "inet6":
			count6++
			k.inet6Line = i
			if p, err := netip.ParsePrefix(strings.Join(f[1:], " ")); err == nil && len(f) == 2 && p.Addr().Is6() {
				k.prefix6 = p
			} else {
				k.note = gatectl.Textf("the IPv6 line is not of the form inet6 address/prefix")
			}
		case strings.HasPrefix(f[0], "!route"):
			if r, ok := parseRoute(f, i); ok {
				k.routes = append(k.routes, r)
			} else if strings.Contains(value, " add ") {
				k.note = gatectl.Textf("unsupported route command in line %d", i+1)
			}
		case f[0] == "vhid" && strings.HasPrefix(name, "carp") && k.parseCarp(f):
		case f[0] == "syncdev" && name == syncInterface && len(f) == 4:
			k.parent = f[1]
		case f[0] == "carpdev" || f[0] == "vhid" || strings.HasPrefix(f[0], "!"):
			k.note = gatectl.Textf("local commands or CARP in line %d", i+1)
		}
	}
	switch {
	case count6 > 1:
		k.mode, k.note = "manual", gatectl.Textf("more than one IPv6 line")
	case count > 1:
		k.mode, k.note = "manual", gatectl.Textf("more than one IPv4 line")
	case count == 0:
		k.mode = "none"
	case k.mode == "manual":
		k.note = gatectl.Textf("the IPv4 line is not of the form inet address/prefix or inet autoconf")
	case k.mode == "static" && k.carp.vhid != 0 && k.note.IsZero():
		k.mode = modeShared
	}
	return k
}

// parseRoute accepts the form gateOS writes:
// !route [-T n] -qn add -inet DEST GATEWAY, with -inet6 for IPv6.
func parseRoute(f []string, line int) (route, bool) {
	r := route{line: line}
	if len(f) == 0 || f[0] != "!route" {
		return r, false
	}
	args := f[1:]
	if len(args) >= 2 && args[0] == "-T" {
		n, err := strconv.Atoi(args[1])
		if err != nil || n < 0 || n > 255 {
			return r, false
		}
		r.rdomain, args = n, args[2:]
	}
	if len(args) != 5 || args[0] != "-qn" || args[1] != "add" || args[2] != "-inet" && args[2] != "-inet6" {
		return r, false
	}
	gw, err := netip.ParseAddr(args[4])
	if err != nil || args[2] != "-"+familyOf(gw).String() {
		return r, false
	}
	r.gateway = gw
	if args[3] == "default" {
		r.destination = "default"
		return r, true
	}
	p, err := netip.ParsePrefix(args[3])
	if err != nil || familyOf(p.Addr()) != r.family() || p != p.Masked() {
		return r, false
	}
	r.destination = p.String()
	return r, true
}

func routeLine(rdomain int, destination string, gateway netip.Addr) string {
	if rdomain == 0 {
		return fmt.Sprintf("!route -qn add -%s %s %s", familyOf(gateway), destination, gateway)
	}
	return fmt.Sprintf("!route -T %d -qn add -%s %s %s", rdomain, familyOf(gateway), destination, gateway)
}

func (k card) editable() bool {
	return (k.mode == "static" || k.mode == "dhcp" || k.mode == "none" && k.made()) && k.note.IsZero() && !strings.HasPrefix(k.name, "carp") &&
		!strings.HasPrefix(k.name, "lo") && !strings.HasPrefix(k.name, "pfsync")
}

// gateway returns the default gateway of a routing domain and where it is
// written.
func (c *config) gateway(rdomain int, f family) (netip.Addr, string) {
	if rdomain == 0 && c.gates[f].line >= 0 {
		return c.gates[f].address, mygate
	}
	for _, k := range c.cards {
		for _, r := range k.routes {
			if r.is(rdomain, f, "default") {
				return r.gateway, k.path
			}
		}
	}
	return netip.Addr{}, ""
}

// reachable reports whether a gateway lies in a static network of the
// routing domain, or a DHCP interface of the domain may provide it.
func (c *config) reachable(rdomain int, gw netip.Addr) bool {
	for _, k := range c.cards {
		if k.rdomain != rdomain {
			continue
		}
		if k.mode == "dhcp" && gw.Is4() || k.leadsTo(gw) {
			return true
		}
	}
	return false
}

// leadsTo reports whether the gateway is a neighbour in a static network of
// the card. The link-local address of a router names the card itself.
func (k card) leadsTo(gw netip.Addr) bool {
	if gw.Zone() != "" {
		return gw.Zone() == k.name && k.prefix6.IsValid()
	}
	p := k.prefix6
	if gw.Is4() {
		if p = k.prefix; k.mode != "static" {
			return false
		}
	}
	return p.IsValid() && p.Masked().Contains(gw) && p.Addr() != gw
}

// owner returns the static interface of the routing domain whose network
// contains the gateway.
func (c *config) owner(rdomain int, gw netip.Addr) (card, bool) {
	for _, k := range c.cards {
		if k.rdomain == rdomain && k.mode != modeShared && k.leadsTo(gw) {
			return k, true
		}
	}
	return card{}, false
}

// State converts the configuration for the web interface.
func (c *config) state(live func(string) []string) gatectl.State {
	s := gatectl.State{Revision: c.revision()}
	domains := map[int]bool{}
	cards := map[string]hardware{}
	for _, h := range c.hardware {
		cards[h.name] = h
	}
	for _, k := range c.cards {
		if strings.HasPrefix(k.name, "pflog") || isLoopback(k.name) || k.software() {
			continue // log device of the packet filter, loopback of a routing domain, parts of a pair
		}
		i := gatectl.Interface{MAC: cards[k.name].mac, Link: cards[k.name].link, Name: k.name, Rdomain: k.rdomain, Roles: k.roles, Mode: k.mode,
			Live: live(k.name), Editable: k.editable() && !c.foreignCarp, Note: k.note}
		if c.foreignCarp {
			i.Note = gatectl.TextOf(errForeignCarp)
		}
		if k.made() {
			i.Link = c.links[k.name].link
			i.MAC, i.Parent, i.Ports = k.lladdr, k.parent, k.ports
			for _, name := range k.ports {
				if !slices.Contains(c.links[k.name].working, name) {
					i.PortsDown = append(i.PortsDown, name)
				}
			}
		} else if b, ok := c.bundleOf(k.name); ok {
			i.Bundle, i.Note = b.name, gatectl.Textf("belongs to %s", b.name)
		} else if vlans := c.vlansOn(k.name); k.mode == "none" && len(vlans) > 0 {
			i.Note = gatectl.Textf("carries only %s", strings.Join(vlans, ", "))
		}
		if shared, ok := c.sharedOn(k.name); ok {
			i.Shared, i.SharedActive = shared.prefix.String(), c.carpStates[shared.name] == "MASTER"
			if shared.prefix6.IsValid() {
				i.Shared6 = shared.prefix6.String()
			}
		}
		if k.prefix6.IsValid() {
			i.Address6 = k.prefix6.String()
		}
		if k.mode == "static" {
			i.Address = k.prefix.String()
		}
		s.Interfaces = append(s.Interfaces, i)
		if k.mode == "static" || k.mode == "dhcp" {
			domains[k.rdomain] = true
		}
		for _, r := range k.routes {
			if r.destination != "default" {
				s.Routes = append(s.Routes, gatectl.Route{Rdomain: r.rdomain, Destination: r.destination,
					Gateway: r.gateway.String(), Interface: k.name})
			}
		}
	}
	for _, h := range c.hardware {
		if _, ok := c.card(h.name); !ok {
			s.Interfaces = append(s.Interfaces, gatectl.Interface{Name: h.name, Mode: gatectl.ModeUnused, MAC: h.mac, Link: h.link,
				Editable: !c.foreignCarp})
		}
	}
	ids := make([]int, 0, len(domains))
	for d := range domains {
		ids = append(ids, d)
	}
	sort.Ints(ids)
	for _, d := range ids {
		for _, f := range []family{inet, inet6} {
			g := gatectl.Gateway{Rdomain: d, IPv6: f == inet6}
			gw, path := c.gateway(d, f)
			if gw.IsValid() {
				g.Address, g.File = gw.String(), path
			} else if f == inet6 && !c.hasIPv6(d) {
				continue
			}
			s.Gateways = append(s.Gateways, g)
		}
	}
	return s
}

// plan is the result of a change: new texts by path ("" deletes mygate).
type plan struct {
	files   map[string]string
	summary gatectl.Text
	mgmt    bool     // routing domain 0 affected, confirmation needed
	servers []string // DNS servers of the services that get their own routing domain
}

// PairNetwork is the fixed network of a card that only connects the two nodes
// of a pair. It is the only link-local network a card may have.
var PairNetwork = netip.MustParsePrefix("169.254.7.0/30")

// validHost checks the address of a card with its prefix length.
func validHost(p netip.Prefix) error {
	check := validate.HostAddress
	if p.Addr().Is6() {
		check = validate.HostAddress6
	}
	// The network of the pair is link-local, which no other card may have.
	if _, err := check(p.String()); err != nil || p.Addr().IsLinkLocalUnicast() && p.Masked() != PairNetwork {
		return gatectl.Errorf("%s is not the address of a host in its network", p)
	}
	return nil
}

func validGateway(s string) (netip.Addr, error) {
	a, err := validate.Gateway(s)
	if err != nil {
		return a, gatectl.Errorf("invalid gateway %q", s)
	}
	return a, nil
}

// routeChange adds a route, gives it another gateway or removes it. The
// destinations 0.0.0.0/0 and ::/0 are the default gateways of the routing
// domain.
func (c *config) routeChange(ch gatectl.NetChange, edit edits) (gatectl.Text, error) {
	dest, err := netip.ParsePrefix(ch.Destination)
	if err != nil || dest.Addr().Is4In6() {
		return gatectl.Text{}, gatectl.Errorf("give the destination as address/prefix")
	}
	dest = dest.Masked()
	f := familyOf(dest.Addr())
	isDefault := dest.Bits() == 0
	if isDefault && !c.hasDomain(ch.Rdomain) {
		return gatectl.Text{}, gatectl.Errorf("no configured interface in rdomain %d", ch.Rdomain)
	}
	existing, at := c.findRoute(ch.Rdomain, f, dest.String())
	if isDefault {
		existing.gateway, _ = c.gateway(ch.Rdomain, f)
	}
	switch {
	case ch.Kind == gatectl.KindRouteAdd && existing.gateway.IsValid():
		return gatectl.Text{}, gatectl.Errorf("route %s already exists through %s", dest, existing.gateway)
	case ch.Kind != gatectl.KindRouteAdd && !existing.gateway.IsValid():
		return gatectl.Text{}, gatectl.Errorf("route %s not found in rdomain %d", dest, ch.Rdomain)
	}
	if ch.Kind == gatectl.KindRouteDelete {
		if isDefault {
			return c.gatewayChange(ch.Rdomain, f, "", edit)
		}
		edit.drop(at.path, existing.line)
		return gatectl.Textf("route %s through %s deleted (rdomain %d)", dest, existing.gateway, ch.Rdomain), nil
	}
	gw, err := validGateway(ch.Gateway)
	if err != nil {
		return gatectl.Text{}, err
	}
	if familyOf(gw) != f {
		return gatectl.Text{}, gatectl.Errorf("gateway %s and destination %s belong to different protocols", gw, dest)
	}
	if isDefault {
		return c.gatewayChange(ch.Rdomain, f, gw.String(), edit)
	}
	k, ok := c.owner(ch.Rdomain, gw)
	if !ok {
		return gatectl.Text{}, gatectl.Errorf("gateway %s is in no static network of rdomain %d", gw, ch.Rdomain)
	}
	if !k.editable() {
		return gatectl.Text{}, gatectl.Errorf("%s can only be changed in its file: %s", k.path, k.reason())
	}
	if ch.Kind == gatectl.KindRouteSet {
		if existing.gateway == gw {
			return gatectl.Text{}, nil
		}
		edit.drop(at.path, existing.line)
	}
	edit.add(k.path, routeLine(ch.Rdomain, dest.String(), gw))
	return gatectl.Textf("route %s through %s (rdomain %d)", dest, gw, ch.Rdomain), nil
}

// gatewayChange sets ("" removes) the default gateway of a protocol in a
// routing domain.
func (c *config) gatewayChange(rdomain int, f family, value string, edit edits) (gatectl.Text, error) {
	old, path := c.gateway(rdomain, f)
	var gw netip.Addr
	if value != "" {
		var err error
		if gw, err = validGateway(value); err != nil {
			return gatectl.Text{}, err
		}
		if familyOf(gw) != f {
			return gatectl.Text{}, gatectl.Errorf("%s is no %s gateway", gw, f.words())
		}
		if !c.reachable(rdomain, gw) {
			return gatectl.Text{}, gatectl.Errorf("gateway %s is in no network of rdomain %d", gw, rdomain)
		}
	}
	if rdomain == 0 {
		for _, k := range c.cards {
			for _, r := range k.routes {
				if r.is(0, f, "default") {
					return gatectl.Text{}, gatectl.Errorf("there is another default route in %s, clean up the file", k.path)
				}
			}
		}
		l, at := edit.get(mygate), c.gates[f].line
		switch {
		case !gw.IsValid() && at >= 0:
			l = append(l[:at:at], l[at+1:]...)
			if strings.TrimSpace(strings.Join(nonComment(l), "")) == "" {
				l = nil
			}
		case gw.IsValid() && at >= 0:
			l[at] = gw.String()
		case gw.IsValid():
			l = append(l, gw.String())
		}
		edit.lines[mygate] = l
	} else {
		if path != "" {
			k, _ := c.card(strings.TrimPrefix(path, "/etc/hostname."))
			for _, r := range k.routes {
				if r.is(rdomain, f, "default") {
					edit.drop(path, r.line)
					break
				}
			}
		}
		if gw.IsValid() {
			k, ok := c.owner(rdomain, gw)
			if !ok {
				return gatectl.Text{}, gatectl.Errorf("gateway %s is in no static network of rdomain %d", gw, rdomain)
			}
			edit.add(k.path, routeLine(rdomain, "default", gw))
		}
	}
	switch {
	case !gw.IsValid():
		return gatectl.Textf("default gateway %s of rdomain %d deleted", old, rdomain), nil
	case old.IsValid():
		return gatectl.Textf("default gateway of rdomain %d: %s instead of %s", rdomain, gw, old), nil
	}
	return gatectl.Textf("default gateway of rdomain %d: %s", rdomain, gw), nil
}

// gatewayCommand gives mygate the form of a command, "!route …", if an
// interface of another routing domain uses DHCP: netstart(8) then takes the
// default route from DHCP and skips a plain address, although the lease does
// not serve routing domain 0.
func (c *config) gatewayCommand(edit edits) {
	elsewhere := false
	for _, k := range c.cards {
		if k.mode == "dhcp" && k.rdomain == 0 {
			return
		}
		elsewhere = elsewhere || k.mode == "dhcp"
	}
	if g := c.gates[inet]; elsewhere && g.line >= 0 {
		edit.get(mygate)[g.line] = routeLine(0, "default", g.address)
	}
}

func nonComment(l []string) []string {
	var out []string
	for _, s := range l {
		if v, _, _ := strings.Cut(s, "#"); strings.TrimSpace(v) != "" {
			out = append(out, v)
		}
	}
	return out
}

// edits collects the changed lines of the files of one plan. A nil slice
// of mygate removes the file.
type edits struct {
	c     *config
	lines map[string][]string
}

func (e edits) get(path string) []string {
	if l, ok := e.lines[path]; ok {
		return l
	}
	if f, ok := e.c.files[path]; ok {
		e.lines[path] = lines(f.Text)
	} else {
		e.lines[path] = nil
	}
	return e.lines[path]
}

func (e edits) drop(path string, line int) {
	l := e.get(path)
	e.lines[path] = append(l[:line:line], l[line+1:]...)
}

func (e edits) add(path, line string) { e.lines[path] = append(e.get(path), line) }

func (c *config) card(name string) (card, bool) {
	for _, k := range c.cards {
		if k.name == name {
			return k, true
		}
	}
	return card{}, false
}

func (c *config) hasDomain(rdomain int) bool {
	for _, k := range c.cards {
		if k.rdomain == rdomain && (k.mode == "static" || k.mode == "dhcp") && !isLoopback(k.name) {
			return true
		}
	}
	return false
}

// hasIPv6 reports whether a card of the routing domain has an IPv6 address.
func (c *config) hasIPv6(rdomain int) bool {
	return slices.ContainsFunc(c.cards, func(k card) bool { return k.rdomain == rdomain && k.prefix6.IsValid() })
}

func (c *config) findRoute(rdomain int, f family, destination string) (route, card) {
	for _, k := range c.cards {
		for _, r := range k.routes {
			if r.is(rdomain, f, destination) {
				return r, k
			}
		}
	}
	return route{}, card{}
}

func hasRole(k card, role string) bool {
	return slices.Contains(k.roles, role)
}
