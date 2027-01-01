package pair

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/fromix-de/gateos/internal/change"
	"github.com/fromix-de/gateos/internal/ctl/netcfg"
	"github.com/fromix-de/libgate/gatectl"
)

// card is a network card with roles, in the terms of system.conf.
type card struct {
	name    string // mgmt, int, ext, svc or all
	vlan    string
	address netip.Prefix
	gateway string
	// The IPv6 address stands beside the IPv4 one and may be missing.
	address6 netip.Prefix
	gateway6 string
}

func (c card) addresses() netcfg.Addresses { return netcfg.Addresses{V4: c.address, V6: c.address6} }

// offer names the addresses of the card for the partner.
func (c card) offer() []string {
	out := []string{c.name + "=" + c.address.Addr().String()}
	if c.address6.IsValid() {
		out = append(out, c.name+"="+c.address6.Addr().String())
	}
	return out
}

// cardNames maps the roles of a card to its name in system.conf.
var cardNames = map[string]string{"MGMT": "mgmt", "INT": "int", "EXT": "ext", "EXT,INT": "svc", "EXT,INT,MGMT": "all"}

var vlanName = regexp.MustCompile(`^vlan([1-9][0-9]{0,3})$`)

func nameOf(i gatectl.Interface) string {
	return cardNames[strings.Join(slices.Sorted(slices.Values(i.Roles)), ",")]
}

// offered describes the cards of the second node for the first one:
// name=address, or only the name of a card without a fixed address. A second
// entry of the same name is its IPv6 address.
func offered(s gatectl.State) []string {
	var out []string
	for _, i := range s.Interfaces {
		name := nameOf(i)
		if name == "" {
			continue
		}
		if address, _, ok := strings.Cut(i.Address, "/"); ok && i.Mode == "static" {
			out = append(out, name+"="+address)
		} else {
			out = append(out, name)
		}
		if address, _, ok := strings.Cut(i.Address6, "/"); ok {
			out = append(out, name+"="+address)
		}
	}
	slices.Sort(out)
	return out
}

// matchCards checks that the second node has the same cards and that its
// fixed addresses are those this node expects.
func matchCards(want []card, have []string) error {
	var got []string
	for _, h := range have {
		name, address, fixed := strings.Cut(h, "=")
		got = append(got, name)
		for _, c := range want {
			if fixed && c.name == name && !slices.Contains(c.offer(), h) {
				return fmt.Errorf("the address of %s is %.40s on the second node, but %s was given for it", c.name, address, c.addresses())
			}
		}
	}
	slices.Sort(got)
	got = slices.Compact(got)
	if !slices.Equal(got, names(want)) {
		return fmt.Errorf("the roles of the network cards differ: %s on the first node, %.100s on the second", strings.Join(names(want), " "), strings.Join(got, " "))
	}
	return nil
}

// cards returns the cards with roles. Both nodes must use fixed addresses:
// they share an address in the same network later.
func cards(s gatectl.State) ([]card, error) {
	var out []card
	for _, i := range s.Interfaces {
		if len(i.Roles) == 0 {
			continue
		}
		c := card{name: nameOf(i)}
		domain := 1
		if c.name == "mgmt" || c.name == "all" {
			domain = 0
		}
		if c.name == "" || i.Rdomain != domain {
			return nil, fmt.Errorf("%s: a pair does not support the roles %s in routing domain %d", i.Name, strings.Join(i.Roles, ","), i.Rdomain)
		}
		if i.Mode != "static" {
			return nil, fmt.Errorf("%s: a pair needs a fixed address, not %s", i.Name, i.Mode)
		}
		var err error
		if c.address, err = netip.ParsePrefix(i.Address); err != nil {
			return nil, fmt.Errorf("%s: %w", i.Name, err)
		}
		if i.Address6 != "" {
			if c.address6, err = netip.ParsePrefix(i.Address6); err != nil {
				return nil, fmt.Errorf("%s: %w", i.Name, err)
			}
		}
		if m := vlanName.FindStringSubmatch(i.Name); m != nil {
			c.vlan = m[1]
		}
		for _, g := range s.Gateways {
			if g.Rdomain == i.Rdomain && g.Address != "" && c.name != "int" {
				if g.IPv6 {
					c.gateway6 = g.Address
				} else {
					c.gateway = g.Address
				}
			}
		}
		out = append(out, c)
	}
	if len(out) == 0 {
		return nil, errors.New("no network card has a role")
	}
	return out, nil
}

// has reports whether the card has the role mgmt, int or ext.
func (c card) has(role string) bool {
	return c.name == role || c.name == "all" || c.name == "svc" && role != "mgmt"
}

// partnerCards returns the cards of the partner: those of this node with the
// addresses given as role=address, for a card with IPv6 one of each protocol.
func partnerCards(own []card, args []string) ([]card, error) {
	out := slices.Clone(own)
	given, given6 := make([]bool, len(own)), make([]bool, len(own))
	for _, arg := range args {
		role, value, ok := strings.Cut(arg, "=")
		i := slices.IndexFunc(own, func(c card) bool { return c.has(role) })
		if !ok || i < 0 || role != "mgmt" && role != "int" && role != "ext" {
			return nil, fmt.Errorf("%q: give the address as mgmt=, int= or ext=", arg)
		}
		ip, err := parseAddress(value)
		if err != nil {
			return nil, err
		}
		if ip.Is6() {
			network := own[i].address6.Masked()
			switch {
			case !network.IsValid():
				return nil, fmt.Errorf("%s: %s has no IPv6 address on this node", arg, own[i].name)
			case given6[i] && out[i].address6.Addr() != ip:
				return nil, fmt.Errorf("%s: the card has these roles together, give one address", arg)
			case !network.Contains(ip) || network.Bits() < 127 && ip == network.Addr():
				return nil, fmt.Errorf("%s is not an address of the network %s", ip, network)
			case ip == own[i].address6.Addr() || ip.String() == own[i].gateway6:
				return nil, fmt.Errorf("%s is in use by this node or the gateway", ip)
			}
			out[i].address6, given6[i] = netip.PrefixFrom(ip, network.Bits()), true
			continue
		}
		network := own[i].address.Masked()
		last := lastAddress(network)
		switch {
		case given[i] && out[i].address.Addr() != ip:
			return nil, fmt.Errorf("%s: the card has these roles together, give one address", arg)
		case !network.Contains(ip) || network.Bits() < 31 && (ip == network.Addr() || ip == last):
			return nil, fmt.Errorf("%s is not an address of the network %s", ip, network)
		case ip == own[i].address.Addr() || ip.String() == own[i].gateway:
			return nil, fmt.Errorf("%s is in use by this node or the gateway", ip)
		}
		out[i].address, given[i] = netip.PrefixFrom(ip, network.Bits()), true
	}
	if i := slices.Index(given, false); i >= 0 {
		return nil, fmt.Errorf("the address of the partner for %s is missing", own[i].name)
	}
	for i, c := range own {
		if c.address6.IsValid() && !given6[i] {
			return nil, fmt.Errorf("the IPv6 address of the partner for %s is missing, give it as a second %s=", c.name, c.name)
		}
	}
	return out, nil
}

func lastAddress(p netip.Prefix) netip.Addr {
	a := p.Masked().Addr().As4()
	for bit := p.Bits(); bit < 32; bit++ {
		a[bit/8] |= 1 << (7 - bit%8)
	}
	return netip.AddrFrom4(a)
}

func names(list []card) []string {
	var out []string
	for _, c := range list {
		out = append(out, c.name)
	}
	slices.Sort(out)
	return out
}

// managementOf returns the address of the management card.
func managementOf(list []card) string {
	for _, c := range list {
		if c.has("mgmt") {
			return c.address.Addr().String()
		}
	}
	return ""
}

// portOnly matches a listen value without an address in a section of the
// configuration of the product.
var portOnly = regexp.MustCompile(`(?m)^([a-z_]+):[ \t]*\n(?:(?:[ \t].*)?\n)*?[ \t]+listen:[ \t]*["']?(\d+)["']?[ \t]*$`)

// bindTo gives the web interface and the service of a new second node the
// addresses of its cards. Its installer did not know them and set only the
// ports. On a single card the web interface keeps the port alone, because
// the address of that card may be shared later.
func bindTo(config, section string, list []card) string {
	cards := map[string]card{}
	for _, c := range list {
		if c.has("int") && section != "" {
			cards[section] = c
		} else if c.has("mgmt") {
			cards["http"] = c
		}
	}
	config = strings.ReplaceAll(config, "\r\n", "\n")
	for _, m := range slices.Backward(portOnly.FindAllStringSubmatchIndex(config, -1)) {
		if c, ok := cards[config[m[2]:m[3]]]; ok {
			port := config[m[4]:m[5]]
			listen := c.address.Addr().String() + ":" + port
			if c.address6.IsValid() {
				listen += " " + net.JoinHostPort(c.address6.Addr().String(), port)
			}
			line := strings.LastIndex(config[:m[4]], "listen:")
			config = config[:line] + fmt.Sprintf("listen: %q", listen) + config[m[1]:]
		}
	}
	return config
}

var confLine = regexp.MustCompile(`^([A-Z0-9_]+)='([^']*)'$`)

// parseConf reads NAME='value' lines of system.conf(5) and node.conf(5).
func parseConf(text string) map[string]string {
	out := map[string]string{}
	for line := range strings.SplitSeq(text, "\n") {
		if m := confLine.FindStringSubmatch(line); m != nil {
			out[m[1]] = m[2]
		}
	}
	return out
}

// withInterfaces names the cards that carry the roles now in node.conf; they
// may have moved since the installation, and the link aggregations.
func withInterfaces(node string, s gatectl.State) string {
	for key, old := range parseConf(node) {
		if strings.HasPrefix(key, "AGGR_") {
			node = change.WithLine(node, key+"='"+old+"'", false)
		}
	}
	set := func(key, value string) {
		if old, ok := parseConf(node)[key]; ok {
			node = change.WithLine(node, key+"='"+old+"'", false)
		}
		node = change.WithLine(node, key+"='"+value+"'", true)
	}
	for _, i := range s.Interfaces {
		if name := nameOf(i); name != "" && (i.Parent != "" || !vlanName.MatchString(i.Name)) {
			card := i.Name
			if i.Parent != "" {
				card = i.Parent
			}
			set("NET_"+strings.ToUpper(name)+"_IF", card)
		}
		if n, ok := strings.CutPrefix(i.Name, "aggr"); ok && len(i.Ports) > 0 {
			set("AGGR_"+n, strings.Join(i.Ports, " "))
			set("AGGR_"+n+"_LLADDR", i.MAC)
		}
	}
	return node
}

// values are the settings of this node the partner starts with.
type values struct {
	host, domain          string
	dns, serviceDNS       []string
	ntp                   []string
	zone                  string
	proxy                 string // HTTP_PROXY of system.conf
	admin, hash           string
	extensions            string
	management, clientACL []string
	clientsName           string // of clientACL in system.conf
	cards                 []card
}

// systemConf writes the system.conf of the partner. It is configured like a
// single system with its own addresses.
func (v values) systemConf() (string, error) {
	var b strings.Builder
	var wrong error
	set := func(name, value string) {
		if strings.ContainsAny(value, "'\n\r\x00") {
			wrong = errors.Join(wrong, fmt.Errorf("invalid value of %s", name))
		}
		fmt.Fprintf(&b, "%s='%s'\n", name, value)
	}
	set("GATEOS_CONF", "1")
	set("HOSTNAME_1", v.host)
	set("DOMAIN", v.domain)
	set("DNS_SERVERS_RDOMAIN0", strings.Join(v.dns, " "))
	set("DNS_SERVERS_RDOMAIN1", strings.Join(v.serviceDNS, " "))
	set("NTP_SERVERS", strings.Join(v.ntp, " "))
	set("TIMEZONE", v.zone)
	set("HTTP_PROXY", v.proxy)
	set("ADMIN_USER", v.admin)
	set("ADMIN_HASH", v.hash)
	set("EXTENSIONS", v.extensions)
	set("MGMT_ACL", strings.Join(v.management, ", "))
	if v.clientsName != "" {
		set(v.clientsName, strings.Join(v.clientACL, ", "))
	}
	set("CARDS", strings.Join(names(v.cards), " "))
	for _, c := range v.cards {
		prefix := "NET_" + strings.ToUpper(c.name) + "_"
		set(prefix+"VLAN", c.vlan)
		set(prefix+"MODE", "static")
		set(prefix+"IP_1", c.address.Addr().String())
		set(prefix+"PREFIX", strconv.Itoa(c.address.Bits()))
		set(prefix+"GW", c.gateway)
		if c.address6.IsValid() {
			set(prefix+"IP6_1", c.address6.Addr().String())
			set(prefix+"PREFIX6", strconv.Itoa(c.address6.Bits()))
			gw, _, _ := strings.Cut(c.gateway6, "%") // the partner adds its own card
			set(prefix+"GW6", gw)
		}
	}
	return b.String(), wrong
}
