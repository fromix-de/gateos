package netcfg

import (
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/fromix-de/libgate/gatectl"
)

// Interfaces made by software above network cards: a link aggregation
// aggr(4), which speaks LACP with the switch, and a VLAN vlan(4) on a
// network card or a link aggregation. Both exist as long as their file does.
// The network cards of a link aggregation have a file that brings them up
// and carry nothing else.

const (
	aggrPrefix = "aggr"
	vlanPrefix = "vlan"
)

var (
	aggrName = regexp.MustCompile(`^aggr[0-9]$`)
	vlanName = regexp.MustCompile(`^vlan([1-9][0-9]{0,3})$`)
)

// writtenLine heads the files gatectl creates.
const writtenLine = "# Written by gatectl."

func hostname(name string) string { return "/etc/hostname." + name }

func driver(name string) string { return strings.TrimRight(name, "0123456789") }

// made reports whether the interface is a link aggregation or a VLAN.
func (k card) made() bool { return driver(k.name) == aggrPrefix || driver(k.name) == vlanPrefix }

// parseLink reads the lines of a link aggregation and of a VLAN.
func (k *card) parseLink(f []string) {
	switch driver(k.name) {
	case aggrPrefix:
		if len(f) == 2 && f[0] == "trunkport" {
			k.ports = append(k.ports, f[1])
		} else if len(f) == 2 && f[0] == "lladdr" {
			k.lladdr = f[1]
		}
	case vlanPrefix:
		for i := 0; i+1 < len(f); i++ {
			switch f[i] {
			case "parent":
				k.parent = f[i+1]
			case "vnetid":
				k.vnetid = f[i+1]
			}
		}
	}
}

// bundleOf returns the link aggregation a network card belongs to.
func (c *config) bundleOf(name string) (card, bool) {
	for _, k := range c.cards {
		if slices.Contains(k.ports, name) {
			return k, true
		}
	}
	return card{}, false
}

// vlansOn lists the VLANs on an interface.
func (c *config) vlansOn(name string) []string {
	var out []string
	for _, k := range c.cards {
		if driver(k.name) == vlanPrefix && k.parent == name {
			out = append(out, k.name)
		}
	}
	return out
}

// below returns the network cards an interface uses.
func (c *config) below(k card) []string {
	if driver(k.name) == vlanPrefix {
		parent, ok := c.card(k.parent)
		if !ok {
			return []string{k.parent}
		}
		return c.below(parent)
	}
	if driver(k.name) == aggrPrefix {
		return k.ports
	}
	return []string{k.name}
}

func (c *config) isHardware(name string) bool {
	return slices.ContainsFunc(c.hardware, func(h hardware) bool { return h.name == name })
}

// macOf returns the address of a network card itself: that of the link
// aggregation covers it while it belongs to one.
func (c *config) macOf(name string) string {
	for _, h := range c.hardware {
		if h.name == name {
			return h.mac
		}
	}
	return ""
}

// changeBundle creates a link aggregation or gives it other network cards. A
// new one has no address yet; other changes of the same request set it.
func (c *config) changeBundle(ch gatectl.NetChange, edit edits) (gatectl.Text, error) {
	if !aggrName.MatchString(ch.Interface) {
		return gatectl.Text{}, gatectl.Errorf("a link aggregation is named aggr0 to aggr9, not %q", ch.Interface)
	}
	if len(ch.Ports) == 0 || len(ch.Ports) > 8 {
		return gatectl.Text{}, gatectl.Errorf("give one to eight network cards for %s", ch.Interface)
	}
	old, exists := c.card(ch.Interface)
	if exists && !old.editable() {
		return gatectl.Text{}, gatectl.Errorf("%s can only be changed in its file: %s", old.path, old.reason())
	}
	for i, name := range ch.Ports {
		if !c.isHardware(name) {
			return gatectl.Text{}, gatectl.Errorf("there is no network card %q", name)
		}
		if slices.Contains(ch.Ports[:i], name) {
			return gatectl.Text{}, gatectl.Errorf("%s is given twice", name)
		}
		if slices.Contains(old.ports, name) {
			continue
		}
		if b, ok := c.bundleOf(name); ok {
			return gatectl.Text{}, gatectl.Errorf("%s belongs to %s", name, b.name)
		}
		if _, ok := c.card(name); ok {
			return gatectl.Text{}, gatectl.Errorf("%s is in use, take it out of use first", name)
		}
		edit.lines[hostname(name)] = []string{writtenLine, "up"}
	}
	list := strings.Join(ch.Ports, " ")
	if !exists {
		mac := c.macOf(ch.Ports[0])
		if mac == "" {
			return gatectl.Text{}, gatectl.Errorf("the MAC address of %s is not known", ch.Ports[0])
		}
		l := []string{writtenLine, "lladdr " + mac}
		for _, name := range ch.Ports {
			l = append(l, "trunkport "+name)
		}
		edit.lines[hostname(ch.Interface)] = append(l, "up")
		return gatectl.Textf("link aggregation %s of %s", ch.Interface, list), nil
	}
	if slices.Equal(slices.Sorted(slices.Values(old.ports)), slices.Sorted(slices.Values(ch.Ports))) {
		return gatectl.Text{}, nil
	}
	var kept []string
	for _, name := range old.ports {
		if slices.Contains(ch.Ports, name) {
			kept = append(kept, name)
			continue
		}
		if old.lladdr != "" && c.macOf(name) == old.lladdr {
			// The card would use the address a second time in the network.
			return gatectl.Text{}, gatectl.Errorf("%s gives %s its MAC address and stays in it until %s is deleted", name, old.name, old.name)
		}
		edit.lines[hostname(name)] = nil
	}
	if len(kept) == 0 {
		return gatectl.Text{}, gatectl.Errorf("at least one network card of %s has to stay", old.name)
	}
	l := edit.get(old.path)
	at := slices.IndexFunc(l, func(line string) bool { return firstField(line) == "trunkport" })
	l = slices.DeleteFunc(slices.Clone(l), func(line string) bool { return firstField(line) == "trunkport" })
	var ports []string
	for _, name := range ch.Ports {
		ports = append(ports, "trunkport "+name)
	}
	edit.lines[old.path] = slices.Insert(l, at, ports...)
	return gatectl.Textf("link aggregation %s of %s", old.name, list), nil
}

// addVLAN creates a VLAN interface, named after its ID, without an address
// yet. An unused network card below it is brought up.
func (c *config) addVLAN(ch gatectl.NetChange, edit edits) (gatectl.Text, error) {
	m := vlanName.FindStringSubmatch(ch.Interface)
	if m == nil {
		return gatectl.Text{}, gatectl.Errorf("a VLAN interface is named vlan1 to vlan4094 after its ID, not %q", ch.Interface)
	}
	if id, _ := strconv.Atoi(m[1]); id > 4094 {
		return gatectl.Text{}, gatectl.Errorf("a VLAN interface is named vlan1 to vlan4094 after its ID, not %q", ch.Interface)
	}
	if _, ok := c.card(ch.Interface); ok {
		return gatectl.Text{}, gatectl.Errorf("interface %s is already configured", ch.Interface)
	}
	if b, ok := c.bundleOf(ch.Parent); ok {
		return gatectl.Text{}, gatectl.Errorf("%s belongs to %s", ch.Parent, b.name)
	}
	if _, ok := c.card(ch.Parent); driver(ch.Parent) != aggrPrefix && !c.isHardware(ch.Parent) || driver(ch.Parent) == aggrPrefix && !ok {
		return gatectl.Text{}, gatectl.Errorf("a VLAN needs a network card or a link aggregation, not %q", ch.Parent)
	} else if !ok {
		edit.lines[hostname(ch.Parent)] = []string{writtenLine, "up"}
	}
	edit.lines[hostname(ch.Interface)] = []string{writtenLine, "parent " + ch.Parent + " vnetid " + m[1], "up"}
	return gatectl.Textf("VLAN %s on %s", m[1], ch.Parent), nil
}

// release removes the files of what a removed interface alone needed: the
// network cards of a link aggregation, the network card below the last VLAN.
func (c *config) release(k card, edit edits) {
	for _, name := range k.ports {
		edit.lines[hostname(name)] = nil
	}
	if driver(k.name) != vlanPrefix || len(c.vlansOn(k.parent)) > 1 {
		return
	}
	if parent, ok := c.card(k.parent); ok && !parent.made() && parent.mode == "none" && len(parent.roles) == 0 {
		edit.lines[parent.path] = nil
	}
}

// checkLinks: what an interface lies on has to exist.
func (c *config) checkLinks() error {
	for _, k := range c.cards {
		for _, name := range k.ports {
			if p, ok := c.card(name); !ok || p.mode != "none" || len(p.roles) > 0 || len(c.vlansOn(name)) > 0 {
				return gatectl.Errorf("%s belongs to %s and can carry nothing else", name, k.name)
			}
		}
		if driver(k.name) != vlanPrefix || k.parent == "" {
			continue
		}
		if _, ok := c.card(k.parent); !ok {
			return gatectl.Errorf("%s is on %s, delete it first", k.name, k.parent)
		}
	}
	return nil
}

// linkSteps activates the changes of link aggregations and VLANs: before
// comes ahead of all addresses, ports after the network cards are up.
func linkSteps(before, after *config) (first, ports []step) {
	run := func(args ...string) step { return step{args: append([]string{"/sbin/ifconfig"}, args...)} }
	// A VLAN goes before the link aggregation below it.
	for _, kind := range []string{vlanPrefix, aggrPrefix} {
		for _, k := range before.cards {
			if _, ok := after.card(k.name); !ok && driver(k.name) == kind {
				first = append(first, run(k.name, "destroy"))
			}
		}
	}
	for _, k := range after.cards {
		o, ok := before.card(k.name)
		if !ok {
			continue // netstart(8) creates it with its network cards
		}
		for _, name := range o.ports {
			if !slices.Contains(k.ports, name) {
				first = append(first, run(k.name, "-trunkport", name))
			}
		}
		for _, name := range k.ports {
			if !slices.Contains(o.ports, name) {
				ports = append(ports, run(k.name, "trunkport", name))
			}
		}
	}
	return first, ports
}

// startOrder puts network cards before link aggregations and VLANs last.
func startOrder(a, b card) int { return rank(a) - rank(b) }

const vlanRank = 2

func rank(k card) int {
	switch driver(k.name) {
	case aggrPrefix:
		return 1
	case vlanPrefix:
		return vlanRank
	}
	return 0
}

// bootAddress finds the MAC address of a network card in the messages of the
// kernel at the start: "em0 at pci0 …, address 00:…" or "vmx0: address 00:…".
func bootAddress(messages, name string) string {
	found := regexp.MustCompile(`(?m)^`+regexp.QuoteMeta(name)+`(?: at |: ).*\baddress ([0-9a-f]{2}(?::[0-9a-f]{2}){5})\b`).FindAllStringSubmatch(messages, -1)
	if len(found) == 0 {
		return ""
	}
	return found[len(found)-1][1]
}

// carries reports whether a card without an address has to be up for a link
// aggregation or a VLAN.
func (c *config) carries(k card) bool {
	_, member := c.bundleOf(k.name)
	return member || len(c.vlansOn(k.name)) > 0
}
