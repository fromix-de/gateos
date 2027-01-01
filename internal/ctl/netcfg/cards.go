package netcfg

import (
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/fromix-de/libgate/gatectl"
)

// hardware is a network card found by the system.
type hardware struct {
	name, mac, link string
	working         []string // network cards that work in a link aggregation
}

// parseHardware reads the network cards from the output of ifconfig(8).
// cloners is the output of ifconfig -C: the interfaces of these drivers are
// made by software, as is enc(4), which always exists.
func parseHardware(list, cloners string) []hardware {
	software := append(strings.Fields(cloners), "enc")
	return slices.DeleteFunc(parseInterfaces(list), func(h hardware) bool { return slices.Contains(software, driver(h.name)) })
}

// parseInterfaces reads all interfaces from the output of ifconfig(8).
func parseInterfaces(list string) []hardware {
	var out []hardware
	current := -1
	up := false
	for line := range strings.SplitSeq(list, "\n") {
		if line != "" && line[0] != '\t' && line[0] != ' ' {
			current = -1
			name, flags, ok := strings.Cut(line, ": flags=")
			if !ok || !validName(name) {
				continue
			}
			_, flags, _ = strings.Cut(flags, "<")
			flags, _, _ = strings.Cut(flags, ">")
			up = false
			for f := range strings.SplitSeq(flags, ",") {
				up = up || f == "UP"
			}
			out = append(out, hardware{name: name})
			current = len(out) - 1
			continue
		}
		if current < 0 {
			continue
		}
		line = strings.TrimSpace(line)
		if v, ok := strings.CutPrefix(line, "lladdr "); ok {
			out[current].mac = v
		} else if v, ok := strings.CutPrefix(line, "status: "); ok && up {
			// A card that is down does not report its cable.
			out[current].link = v
		} else if name, state, ok := strings.Cut(line, " port "); ok && validName(name) && slices.Contains(strings.Split(state, ","), "distributing") {
			out[current].working = append(out[current].working, name)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].name < out[j].name })
	return out
}

// addCard sets up an unused network card. Without a role SSH and the web
// interface stay on the management card and the product on its cards; a card for
// INT or EXT belongs to the routing domain of the services.
func (c *config) addCard(ch gatectl.NetChange, edit edits) (gatectl.Text, error) {
	if b, ok := c.bundleOf(ch.Interface); ok {
		return gatectl.Text{}, gatectl.Errorf("%s belongs to %s", ch.Interface, b.name)
	}
	if _, ok := c.card(ch.Interface); ok {
		return gatectl.Text{}, gatectl.Errorf("interface %s is already configured", ch.Interface)
	}
	found := slices.ContainsFunc(c.hardware, func(h hardware) bool { return h.name == ch.Interface })
	if !found || !validName(ch.Interface) {
		return gatectl.Text{}, gatectl.Errorf("there is no interface %q", ch.Interface)
	}
	if err := c.usableDomain(ch.Rdomain); err != nil {
		return gatectl.Text{}, err
	}
	var l []string
	if ch.Rdomain != 0 {
		l = append(l, fmt.Sprintf("rdomain %d", ch.Rdomain))
	}
	line, what, err := addressLine(ch)
	if err != nil {
		return gatectl.Text{}, err
	}
	edit.lines["/etc/hostname."+ch.Interface] = append(l, line, "up")
	return gatectl.Textf("%s configured: %s (rdomain %d)", ch.Interface, what, ch.Rdomain), nil
}

// usableDomain accepts the routing domains of the management and of the
// services and those a card is in already.
func (c *config) usableDomain(rdomain int) error {
	if rdomain != mgmtDomain && rdomain != serviceDomain && !c.hasDomain(rdomain) {
		return gatectl.Errorf("rdomain %d is not in use", rdomain)
	}
	return nil
}

// addressLine returns the line of hostname.if for the address and its words
// for the summary.
func addressLine(ch gatectl.NetChange) (string, gatectl.Text, error) {
	switch ch.Mode {
	case "dhcp":
		return "inet autoconf", gatectl.Textf("address by DHCP"), nil
	case "static":
		prefix, err := netip.ParsePrefix(ch.Address)
		if err != nil {
			return "", gatectl.Text{}, gatectl.Errorf("give the address as a.b.c.d/prefix")
		}
		if !prefix.Addr().Is4() {
			return "", gatectl.Text{}, gatectl.Errorf("%s: the IPv6 address stands beside an IPv4 address", prefix)
		}
		if err = validHost(prefix); err != nil {
			return "", gatectl.Text{}, err
		}
		return "inet " + prefix.String(), gatectl.Textf("address %s", prefix), nil
	}
	return "", gatectl.Text{}, gatectl.Errorf("give the mode static or dhcp")
}

// configured returns a card that is set up and may be changed here.
func (c *config) configured(name string) (card, error) {
	k, ok := c.card(name)
	if !ok {
		return k, gatectl.Errorf("interface %q is not configured", name)
	}
	if !k.editable() {
		return k, gatectl.Errorf("%s can only be changed in its file: %s", k.path, k.reason())
	}
	return k, nil
}

// changeAddress gives a card another address.
func (c *config) changeAddress(ch gatectl.NetChange, edit edits) (gatectl.Text, error) {
	k, err := c.configured(ch.Interface)
	if err != nil {
		return gatectl.Text{}, err
	}
	if ch.Mode == "none" && k.made() {
		// It may carry only VLANs or wait for its use.
		if k.mode == "none" {
			return gatectl.Text{}, nil
		}
		if len(k.roles) > 0 {
			return gatectl.Text{}, gatectl.Errorf("%s has the role %s and needs an address", k.name, strings.Join(k.roles, ", "))
		}
		if len(k.routes) > 0 {
			return gatectl.Text{}, gatectl.Errorf("remove the routes through %s first", k.name)
		}
		own := slices.Clone(edit.get(k.path))
		edit.lines[k.path] = slices.DeleteFunc(own, func(line string) bool { f := firstField(line); return f == "inet" || f == "inet6" })
		return gatectl.Textf("%s without an address", k.name), nil
	}
	line, what, err := addressLine(ch)
	if err != nil || k.mode == ch.Mode && (k.mode == "dhcp" || line == "inet "+k.prefix.String()) {
		return gatectl.Text{}, err // the address stays
	}
	putLine(edit, k, k.inetLine, line)
	return gatectl.Textf("%s: %s", k.name, what), nil
}

// changeAddress6 gives a card another IPv6 address or takes it away. It is a
// fixed one: a router in the network must not decide on addresses and routes.
func (c *config) changeAddress6(ch gatectl.NetChange, edit edits) (gatectl.Text, error) {
	k, err := c.configured(ch.Interface)
	if err != nil {
		return gatectl.Text{}, err
	}
	if ch.Address == "" {
		if k.inet6Line >= 0 {
			edit.drop(k.path, k.inet6Line)
			return gatectl.Textf("%s without an IPv6 address", k.name), nil
		}
		return gatectl.Text{}, nil
	}
	prefix, err := netip.ParsePrefix(ch.Address)
	if err != nil || prefix.Addr().Is4() {
		return gatectl.Text{}, gatectl.Errorf("give the IPv6 address as address/prefix")
	}
	if err = validHost(prefix); err != nil || prefix == k.prefix6 {
		return gatectl.Text{}, err
	}
	if k.mode == "none" {
		return gatectl.Text{}, gatectl.Errorf("%s: the IPv6 address stands beside an IPv4 address", prefix)
	}
	putLine(edit, k, k.inet6Line, "inet6 "+prefix.String())
	return gatectl.Textf("%s: %s", k.name, gatectl.Textf("address %s", prefix)), nil
}

// putLine writes the line of an address: in place of the one at index at, or
// before the line that starts the card.
func putLine(edit edits, k card, at int, line string) {
	l := edit.get(k.path)
	if at >= 0 {
		l[at] = line
	} else if at := slices.IndexFunc(l, func(line string) bool { return firstField(line) == "up" }); at >= 0 {
		edit.lines[k.path] = slices.Insert(slices.Clone(l), at, line)
	} else {
		edit.lines[k.path] = append(l, line, "up")
	}
}

// changeDomain moves a card without a role to another routing domain.
func (c *config) changeDomain(ch gatectl.NetChange, edit edits) (gatectl.Text, error) {
	k, err := c.configured(ch.Interface)
	if err != nil {
		return gatectl.Text{}, err
	}
	if len(k.roles) > 0 {
		return gatectl.Text{}, gatectl.Errorf("%s has the role %s, which determines the rdomain", k.name, strings.Join(k.roles, ", "))
	}
	if err = c.usableDomain(ch.Rdomain); err != nil || k.rdomain == ch.Rdomain {
		return gatectl.Text{}, err
	}
	setDomain(k, ch.Rdomain, edit)
	return gatectl.Textf("%s: rdomain %d", k.name, ch.Rdomain), nil
}

// setDomain writes the line of the routing domain of a card.
func setDomain(k card, rdomain int, edit edits) {
	l := slices.DeleteFunc(slices.Clone(edit.get(k.path)), func(line string) bool { return firstField(line) == "rdomain" })
	if rdomain != 0 {
		l = slices.Insert(l, afterComments(l), "rdomain "+strconv.Itoa(rdomain))
	}
	edit.lines[k.path] = l
}

// removeCard takes a network card without a role out of use.
func (c *config) removeCard(ch gatectl.NetChange, edit edits) (gatectl.Text, error) {
	k, err := c.configured(ch.Interface)
	switch {
	case err != nil:
		return gatectl.Text{}, err
	case len(k.roles) > 0:
		return gatectl.Text{}, gatectl.Errorf("%s has the role %s and stays configured", k.name, strings.Join(k.roles, ", "))
	case len(k.routes) > 0:
		return gatectl.Text{}, gatectl.Errorf("remove the routes through %s first", k.name)
	case len(c.vlansOn(k.name)) > 0:
		return gatectl.Text{}, gatectl.Errorf("remove %s on %s first", strings.Join(c.vlansOn(k.name), ", "), k.name)
	}
	edit.lines[k.path] = nil
	c.release(k, edit)
	return gatectl.Textf("%s taken out of use", k.name), nil
}
