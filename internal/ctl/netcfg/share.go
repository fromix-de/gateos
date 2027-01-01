package netcfg

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/fromix-de/libgate/gatectl"
)

// An address both nodes of a pair serve is on a carp(4) interface above the
// network card, which keeps an address of its own. pfsync(4) runs only over
// the card between the nodes. gatectl ha sets both up (package pair).

// modeShared is the mode of a carp interface in the form gatectl writes.
const modeShared = "shared"

const syncInterface = "pfsync0"

// carp are the settings of a carp interface besides its address.
type carp struct {
	vhid, skew int
	pass       string
}

// Share is a shared address on a card.
type Share struct {
	Interface string    // network card
	Address   Addresses // shared by the nodes
	VHID      int
	Skew      int
	Pass      string
	Own       Addresses // of this node on the card
	Roles     []string  // of the card
	State     string    // MASTER, BACKUP or INIT as ifconfig(8) reports it
}

// Active reports whether this node serves the address.
func (s Share) Active() bool { return s.State == "MASTER" }

// Sharing is the complete wanted state of the shared addresses.
type Sharing struct {
	Shares []Share              // Interface, Address, VHID, Skew and Pass
	Own    map[string]Addresses // cards that get other addresses of their own
	Link   string               // card for pfsync, empty for none
	Peer   string               // address of the partner on it
}

// parseCarp reads "vhid N carpdev IF advskew N pass P".
func (k *card) parseCarp(f []string) bool {
	if len(f) != 8 || f[2] != "carpdev" || f[4] != "advskew" || f[6] != "pass" || !validName(f[3]) {
		return false
	}
	vhid, err := strconv.Atoi(f[1])
	skew, err2 := strconv.Atoi(f[5])
	if err != nil || err2 != nil || vhid < 1 || vhid > 255 || skew < 0 || skew > 254 {
		return false
	}
	k.parent, k.carp = f[3], carp{vhid: vhid, skew: skew, pass: f[7]}
	return true
}

// software reports whether gatectl makes the interface itself.
func (k card) software() bool { return k.mode == modeShared || k.name == syncInterface }

// sharedOn returns the carp interface above a card.
func (c *config) sharedOn(name string) (card, bool) {
	for _, k := range c.cards {
		if k.mode == modeShared && k.parent == name {
			return k, true
		}
	}
	return card{}, false
}

// shares lists the shared addresses.
func (c *config) shares() []Share {
	var out []Share
	for _, k := range c.cards {
		if k.mode != modeShared {
			continue
		}
		parent, _ := c.card(k.parent)
		out = append(out, Share{Interface: k.parent, Address: k.addresses(), VHID: k.carp.vhid, Skew: k.carp.skew, Pass: k.carp.pass,
			Own: parent.addresses(), Roles: parent.roles, State: c.carpStates[k.name]})
	}
	return out
}

// parseCarpStates reads the state of the carp interfaces from ifconfig(8).
func parseCarpStates(list string) map[string]string {
	out := map[string]string{}
	name := ""
	for line := range strings.SplitSeq(list, "\n") {
		if line != "" && line[0] != '\t' && line[0] != ' ' {
			name, _, _ = strings.Cut(line, ":")
		} else if v, ok := strings.CutPrefix(strings.TrimSpace(line), "carp: "); ok {
			out[name], _, _ = strings.Cut(v, " ")
		}
	}
	return out
}

// share computes the files for the wanted shared addresses.
func (c *config) share(want Sharing) (plan, error) {
	if c.foreignCarp {
		return plan{}, errForeignCarp
	}
	p := &planner{config: c}
	err := p.step(func(c *config, edit edits) (gatectl.Text, error) {
		var summary []gatectl.Text
		names := map[string]string{} // carp interface by card
		for _, k := range c.cards {
			if k.mode != modeShared {
				continue
			}
			if slices.ContainsFunc(want.Shares, func(s Share) bool { return s.Interface == k.parent }) {
				names[k.parent] = k.name
				continue
			}
			edit.lines[k.path] = nil
			summary = append(summary, gatectl.Textf("%s: address %s no longer shared", k.parent, k.addresses()))
		}
		for _, k := range c.cards {
			own, ok := want.Own[k.name]
			if !ok || own == k.addresses() {
				continue
			}
			if _, err := c.configured(k.name); err != nil {
				return gatectl.Text{}, err
			}
			if err := own.check(); err != nil {
				return gatectl.Text{}, err
			}
			if k.prefix6.IsValid() != own.V6.IsValid() {
				return gatectl.Text{}, gatectl.Errorf("%s: give the address %s as well", k.name, inet6.words())
			}
			putLine(edit, k, k.inetLine, "inet "+own.V4.String())
			if own.V6.IsValid() {
				putLine(edit, k, k.inet6Line, "inet6 "+own.V6.String())
			}
			summary = append(summary, gatectl.Textf("%s: %s", k.name, gatectl.Textf("address %s", own)))
		}
		for _, s := range want.Shares {
			k, err := c.configured(s.Interface)
			if err != nil {
				return gatectl.Text{}, err
			}
			if err = s.Address.check(); err != nil {
				return gatectl.Text{}, err
			}
			if s.VHID < 1 || s.VHID > 255 || s.Skew < 0 || s.Skew > 254 || !validPass(s.Pass) {
				return gatectl.Text{}, gatectl.Errorf("invalid settings of the shared address %s", s.Address)
			}
			name := names[s.Interface]
			if name == "" {
				name = c.freeCarp(names)
				names[s.Interface] = name
			}
			l := []string{"# Written by gatectl."}
			if k.rdomain != 0 {
				l = append(l, fmt.Sprintf("rdomain %d", k.rdomain))
			}
			l = append(l, fmt.Sprintf("vhid %d carpdev %s advskew %d pass %s", s.VHID, s.Interface, s.Skew, s.Pass), "inet "+s.Address.V4.String())
			if s.Address.V6.IsValid() {
				l = append(l, "inet6 "+s.Address.V6.String())
			}
			l = append(l, "up")
			path := "/etc/hostname." + name
			if old, ok := c.files[path]; ok && old.Text == join(l) {
				continue
			}
			edit.lines[path] = l
			summary = append(summary, gatectl.Textf("%s: shared address %s (%s, vhid %d)", s.Interface, s.Address, name, s.VHID))
		}
		path := "/etc/hostname." + syncInterface
		old, had := c.files[path]
		switch {
		case want.Link == "" && had:
			edit.lines[path] = nil
		case want.Link != "":
			peer, err := netip.ParseAddr(want.Peer)
			if err != nil || !peer.Is4() || !validName(want.Link) {
				return gatectl.Text{}, gatectl.Errorf("invalid connection between the nodes")
			}
			l := []string{"# Written by gatectl.", "syncdev " + want.Link + " syncpeer " + peer.String(), "up"}
			if !had || old.Text != join(l) {
				edit.lines[path] = l
				summary = append(summary, gatectl.Textf("states of the packet filter exchanged over %s", want.Link))
			}
		}
		return gatectl.JoinText(", ", summary...), nil
	})
	if err != nil {
		return plan{}, err
	}
	if err = c.check(p.config); err != nil {
		return plan{}, err
	}
	return c.result(p, false)
}

// check accepts an IPv4 address of a host, alone or with an IPv6 one.
func (a Addresses) check() error {
	if !a.V4.IsValid() || !a.V4.Addr().Is4() || a.V6.IsValid() && !a.V6.Addr().Is6() {
		return gatectl.Errorf("give the address as a.b.c.d/prefix")
	}
	if a.V6.IsValid() {
		if err := validHost(a.V6); err != nil {
			return err
		}
	}
	return validHost(a.V4)
}

// validPass accepts what ifconfig(8) takes as one word of a carp password.
func validPass(s string) bool {
	return len(s) >= 8 && len(s) <= 19 && strings.Trim(s, "0123456789abcdef") == ""
}

// parseDuplicates returns the IPv6 addresses ifconfig(8) marks as used by
// another system.
func parseDuplicates(list string) []string {
	var out []string
	for line := range strings.SplitSeq(list, "\n") {
		if f := strings.Fields(line); len(f) > 2 && f[0] == "inet6" && slices.Contains(f, "duplicated") {
			out = append(out, f[1])
		}
	}
	return out
}

func (c *config) freeCarp(taken map[string]string) string {
	for n := 0; ; n++ {
		name := "carp" + strconv.Itoa(n)
		_, exists := c.card(name)
		used := false
		for _, t := range taken {
			used = used || t == name
		}
		if !exists && !used {
			return name
		}
	}
}

// checkShares: a shared address needs its card with a fixed address in the
// same network and with the role it had, pfsync its card.
func (c *config) checkShares() error {
	for _, k := range c.cards {
		if !k.software() {
			continue
		}
		parent, ok := c.card(k.parent)
		if k.name == syncInterface {
			if !ok || parent.mode != "static" {
				return gatectl.Errorf("%s connects the nodes of the pair and cannot be changed", k.parent)
			}
			continue
		}
		switch {
		case !ok || !hasRole(parent, roleINT) && !hasRole(parent, roleEXT) || parent.rdomain != k.rdomain:
			return gatectl.Errorf("%s has the shared address %s, end the sharing first (gatectl ha unshare)", k.parent, k.addresses())
		case parent.mode != "static" || parent.prefix.Masked() != k.prefix.Masked(),
			k.prefix6.IsValid() && (!parent.prefix6.IsValid() || parent.prefix6.Masked() != k.prefix6.Masked()):
			return gatectl.Errorf("%s needs a fixed address in the network of the shared address %s", k.parent, k.addresses())
		case parent.prefix.Addr() == k.prefix.Addr():
			return gatectl.Errorf("%s is the shared address, the card needs another one", k.prefix.Addr())
		case k.prefix6.IsValid() && parent.prefix6.Addr() == k.prefix6.Addr():
			return gatectl.Errorf("%s is the shared address, the card needs another one", k.prefix6.Addr())
		}
	}
	return nil
}
