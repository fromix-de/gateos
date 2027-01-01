package pair

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	gateos "github.com/fromix-de/gateos"
	"github.com/fromix-de/gateos/internal/ctl/netcfg"
	"github.com/fromix-de/libgate/gatectl"
)

// Both nodes serve the addresses the clients use with carp(4): the node that
// is active answers, the other one takes over when it is gone. The node with
// the addresses so far passes them on and gets others of its own.
// net.inet.carp.preempt stays off: a node that returns does not take the
// addresses back by itself. The preferred master asks for them once the
// nodes have been equal for some time.

// Demotion of a node; the nodes prefer the one with the lower value. A
// demoted node still serves the addresses if it is alone.
const (
	demoteHeld   = 50 // after a start until the states were equal
	aloneWait    = 2 * time.Minute
	demoteSwitch = 100 // until the partner has taken over
)

// Minutes the nodes have to be equal without a break before the preferred
// master takes the addresses back; 0 is the next comparison.
const (
	DefaultWait = 5
	MaxWait     = 1440
)

const (
	skewFirst  = 0
	skewSecond = 100
)

// shared is a shared address, named by the card as in system.conf: the
// network cards of the nodes may have different names.
type shared struct {
	Card    string `json:"card"`
	Address string `json:"address"` // with prefix
	// Address6 is the IPv6 address beside it.
	Address6 string `json:"address6,omitempty"`
	VHID     int    `json:"vhid"`
	Pass     string `json:"pass"`
}

func newShared(card string, a netcfg.Addresses, vhid int, pass string) shared {
	s := shared{Card: card, Address: a.V4.String(), VHID: vhid, Pass: pass}
	if a.V6.IsValid() {
		s.Address6 = a.V6.String()
	}
	return s
}

func (s shared) addresses() (a netcfg.Addresses, err error) {
	if a.V4, err = netip.ParsePrefix(s.Address); err == nil && s.Address6 != "" {
		a.V6, err = netip.ParsePrefix(s.Address6)
	}
	return a, err
}

// sharedBy returns the shared addresses of this node with the names of the
// cards.
func sharedBy(s gatectl.State, list []netcfg.Share) []shared {
	out := []shared{}
	for _, x := range list {
		for _, i := range s.Interfaces {
			if i.Name == x.Interface {
				out = append(out, newShared(nameOf(i), x.Address, x.VHID, x.Pass))
			}
		}
	}
	slices.SortFunc(out, func(a, b shared) int { return strings.Compare(a.Card, b.Card) })
	return out
}

// sharing turns the shared addresses into the settings of this node. An
// address that is shared already keeps its rank.
func sharing(want []shared, s gatectl.State, present []netcfg.Share, skew int, link string, first bool) (netcfg.Sharing, error) {
	var out netcfg.Sharing
	for _, w := range want {
		i := slices.IndexFunc(s.Interfaces, func(i gatectl.Interface) bool { return nameOf(i) == w.Card && w.Card != "" })
		if i < 0 {
			return out, fmt.Errorf("this node has no network card %.10s", w.Card)
		}
		address, err := w.addresses()
		if err != nil {
			return out, err
		}
		x := netcfg.Share{Interface: s.Interfaces[i].Name, Address: address, VHID: w.VHID, Skew: skew, Pass: w.Pass}
		for _, p := range present {
			if p.Interface == x.Interface {
				x.Skew = p.Skew
			}
		}
		out.Shares = append(out.Shares, x)
	}
	if link != "" && len(want) > 0 {
		out.Link, out.Peer = link, linkFirst
		if first {
			out.Peer = linkSecond
		}
	}
	return out, nil
}

// otherSkew is the rank of the node that receives the shared addresses.
func otherSkew(skew int) int {
	if skew < skewSecond {
		return skewSecond
	}
	return skewFirst
}

// newShares plans the shared addresses: every service card gives its address
// away and gets the one given as role=address. All cards share, so that the
// clients and the way out always use the same node.
func newShares(own []card, args, partner []string, vhid int, pass func() string) (want []shared, address map[string]netcfg.Addresses, err error) {
	service := slices.DeleteFunc(slices.Clone(own), func(c card) bool { return c.name == "mgmt" })
	if len(service) == 0 {
		return nil, nil, errors.New("no network card has the role INT or EXT")
	}
	next, err := partnerCards(service, args)
	if err != nil {
		return nil, nil, err
	}
	address = map[string]netcfg.Addresses{}
	taken := map[int]bool{}
	for i, c := range service {
		for _, p := range partner {
			if _, a, ok := strings.Cut(p, "="); ok && (slices.Contains(c.offer(), c.name+"="+a) || slices.Contains(next[i].offer(), c.name+"="+a)) {
				return nil, nil, fmt.Errorf("%s is the address of the partner", a)
			}
		}
		id := vhid + i
		if vhid == 0 {
			id = int(c.address.Addr().As4()[3])
			for taken[id] {
				id++
			}
		}
		if id < 1 || id > 255 {
			return nil, nil, errors.New("give the number of the carp group with -v, 1 to 255 and not used by other systems in these networks")
		}
		taken[id] = true
		want = append(want, newShared(c.name, c.addresses(), id, pass()))
		address[c.name] = next[i].addresses()
	}
	slices.SortFunc(want, func(a, b shared) int { return strings.Compare(a.Card, b.Card) })
	return want, address, nil
}

const rulesInclude = `include "/etc/pf.d/pair.conf"`

// rulesFor returns the rules between the nodes: carp(4) on the cards with a
// shared address and pfsync(4) on the card between the nodes. Only the
// direct neighbours may send them, and their states are not exchanged.
func rulesFor(cards []string, link string) string {
	var text strings.Builder
	text.WriteString(gateos.PairTemplate)
	if len(cards) > 0 {
		for _, c := range slices.Sorted(slices.Values(cards)) {
			text.WriteString(fmt.Sprintf("pass quick on %s inet proto carp from (%s:network) to 224.0.0.18 keep state (no-sync)\n", c, c))
			text.WriteString(fmt.Sprintf("pass quick on %s inet6 proto carp from fe80::/10 to ff02::12 keep state (no-sync)\n", c))
		}
		if link != "" {
			text.WriteString(fmt.Sprintf("pass quick on %s inet proto pfsync from (%s:network) keep state (no-sync)\n", link, link))
		}
	}
	return text.String()
}

var listenLine = regexp.MustCompile(`(?m)^http:\s*\n(?:[ \t].*\n)*?[ \t]+listen:[ \t]*["']?([^"'\r\n]+)`)

// listensOn reports whether the web interface in the configuration of the
// product is bound to an address. A shared address leads only to the active
// node, so each node would lose its own web interface.
func listensOn(config string, address netip.Addr) bool {
	m := listenLine.FindStringSubmatch(strings.ReplaceAll(config, "\r\n", "\n"))
	return m != nil && slices.ContainsFunc(strings.Fields(m[1]), func(listen string) bool {
		a, err := netip.ParseAddrPort(listen)
		return err == nil && a.Addr() == address
	})
}

// view is what this node sees of itself.
type view struct {
	shared     []string // addresses
	active     bool     // serves an address
	part       bool     // serves only some of them, with all cards in order
	held, stay bool
	heldSince  time.Time
}

func viewOf(list []netcfg.Share) view {
	var v view
	all, usable := true, true
	for _, s := range list {
		v.shared = append(v.shared, s.Address.V4.Addr().String())
		if s.Address.V6.IsValid() {
			v.shared = append(v.shared, s.Address.V6.Addr().String())
		}
		v.active = v.active || s.Active()
		all = all && s.Active()
		usable = usable && s.State != "INIT"
	}
	v.part = v.active && !all && usable
	return v
}

// takeover reports whether this node has just become the active one.
func (r *record) takeover(v view) bool { return v.active && !r.Active && len(r.Shared) > 0 }

// live puts the role of this moment into a record that is only shown. The
// comparison notes a change within a minute; until then its time is unknown.
func (r *record) live(v view) {
	if v.active != r.Active {
		r.Active, r.Since = v.active, time.Time{}
	}
	r.Shared, r.Held, r.Stay = v.shared, v.held, v.stay
}

// observe notes the role of this node. alone: the partner did not answer.
// It returns what is worth a line in the log.
func (r *record) observe(v view, alone bool, now time.Time) []string {
	var log []string
	switch {
	case len(v.shared) == 0:
		r.Since, r.Stale, r.Both = time.Time{}, time.Time{}, false
	case v.active != r.Active || r.Since.IsZero():
		if r.takeover(v) && alone {
			r.Stale = r.Synced
			if r.Stale.IsZero() {
				r.Stale = now
			}
		}
		if !v.active {
			r.Stale = time.Time{}
		}
		r.Since = now
		log = append(log, map[bool]string{true: "this node is the master", false: "this node is the backup"}[v.active])
	}
	if !r.Stale.IsZero() && r.Synced.After(r.Stale) {
		r.Stale = time.Time{}
	}
	// What the partner said before this node became the master is outdated.
	both := len(v.shared) > 0 && v.active && r.PartnerActive && !alone && !v.part && r.Contact.After(r.Since)
	if both && !r.Both {
		log = append(log, "both nodes are master, check the networks between them")
	}
	r.Both = both
	r.Shared, r.Active, r.Held, r.Stay = v.shared, v.active, v.held, v.stay
	return log
}

// started notes that this node has just started: it serves no address until
// CARP decides, and the states have to be compared again.
func (r *record) started(now time.Time) {
	r.Active, r.Held, r.Both, r.PartnerActive = false, true, false, false
	r.Since, r.Ready, r.Result = now, time.Time{}, ""
}

// release reports whether a node held back after its start may compete
// again: the states are equal, and the active node was released first, so
// that the addresses do not move without a need. A node that is the master
// without its partner for a while is released as well: otherwise the partner
// would rank higher at its return, before it has the current state. since is
// the time of the hold. The delay covers networks that are slow to come up
// after a start.
func (r *record) release(alone bool, since, now time.Time) bool {
	if alone && r.Active && now.Sub(since) >= aloneWait && now.Sub(r.Since) >= aloneWait {
		return r.Held
	}
	return r.Held && r.Result == resultSame && r.Error == "" && (r.Active || !r.PartnerHeld)
}

// returns reports whether this node, the preferred master, shall take the
// addresses back now.
func (r *record) returns(now time.Time) bool {
	if r.Prefer != preferLocal || r.Stay || r.Held || r.Active || len(r.Shared) == 0 ||
		r.Result != resultSame || r.Error != "" || len(r.Open) > 0 || now.Sub(r.Contact) >= 2*time.Minute {
		r.Ready = time.Time{}
		return false
	}
	if r.Ready.IsZero() || r.Ready.After(now) {
		r.Ready = now
	}
	return !now.Before(r.due())
}

// divided reports whether the nodes have parts of the shared addresses, for
// example after a very short failure of one card, and this node shall give
// up its part. Only one of the nodes does: the one that is not preferred,
// without a preferred master the second one.
func (r *record) divided(v view, now time.Time) bool {
	return v.part && r.PartnerActive && !r.PartnerHeld && r.Error == "" && now.Sub(r.Contact) < 2*time.Minute &&
		(r.Prefer == preferPartner || r.Prefer == "" && !r.First)
}

// due is when the preferred master takes the addresses back.
func (r *record) due() time.Time { return r.Ready.Add(time.Duration(r.Wait) * time.Minute) }

// sideOf finds the node with a host name.
func (r *record) sideOf(node, name string) (string, error) {
	switch name = strings.ToLower(name); {
	case strings.EqualFold(node, r.Partner):
		return "", fmt.Errorf("both nodes have the name %s, change one with gatectl set hostname", node)
	case name == strings.ToLower(node):
		return preferLocal, nil
	case name == strings.ToLower(r.Partner):
		return preferPartner, nil
	}
	return "", fmt.Errorf("unknown node %.64q, the nodes are %s and %s", name, node, r.Partner)
}

// otherSide is a side as the partner sees it.
func otherSide(side string) string {
	return map[string]string{preferLocal: preferPartner, preferPartner: preferLocal}[side]
}
