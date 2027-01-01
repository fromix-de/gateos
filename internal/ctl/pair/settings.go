package pair

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/fromix-de/gateos/internal/ctl/syslog"
	"github.com/fromix-de/libgate/gatectl"
)

// Groups of system settings that are equal on both nodes. The native files
// stay the only source: a group is read from them, sent as a whole after a
// guided change and applied on the partner like a change made there. What
// belongs to one node stays there: host name, own addresses, roles of the
// cards. Changes in the files by hand are reported, not sent.
const (
	GroupDNS      = "dns"
	GroupTime     = "time"
	GroupLog      = "syslog"
	GroupSNMP     = "snmp"
	GroupSSH      = "ssh"     // login over SSH only with a key
	GroupBackup   = "backup"  // nightly backup on another system
	GroupSource   = "source"  // mirror and proxy of the updates
	GroupAccess   = "access"  // sources of the management access
	GroupClients  = "clients" // sources of the clients of the product
	GroupAccounts = "accounts"
	GroupRoutes   = "routes"
	GroupShares   = "shares" // shared addresses
)

// setting is a group on its way to the other node.
type setting struct {
	Name  string          `json:"name"`
	Value json.RawMessage `json:"value,omitempty"`
	Force bool            `json:"force,omitempty"` // replace a change of the receiver
	Dry   bool            `json:"dry,omitempty"`   // only check
	Skew  int             `json:"skew,omitempty"`  // of the sender, with the shared addresses
}

// group reads and applies one group on this node.
type group struct {
	read func() (any, error)
	// apply returns the token of a change that waits for its confirmation.
	apply func(setting) (token string, err error)
}

type groups map[string]group

func (g groups) value(name string) (json.RawMessage, error) {
	one, ok := g[name]
	if !ok {
		return nil, fmt.Errorf("unknown group of settings %.20q", name)
	}
	v, err := one.read()
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return json.Marshal(v)
}

// sum identifies a value.
func sum(value []byte) string {
	s := sha256.Sum256(value)
	return hex.EncodeToString(s[:])
}

// digests returns the digest of every group, empty for one that cannot be
// read.
func (g groups) digests(names ...string) map[string]string {
	if len(names) == 0 {
		names = slices.Collect(maps.Keys(g))
	}
	out := map[string]string{}
	for _, name := range names {
		out[name] = ""
		v, err := g.value(name)
		if err != nil {
			// The comparison only names the group.
			syslog.Warnf("settings of the pair not read: %v", err)
			continue
		}
		out[name] = sum(v)
	}
	return out
}

// receive applies a group of the partner. open are the groups changed here
// and not sent yet: both nodes changed such a group.
func (g groups) receive(s setting, open []string) (token string, err error) {
	one, ok := g[s.Name]
	if !ok {
		return "", fmt.Errorf("unknown group of settings %.20q", s.Name)
	}
	mine, err := g.value(s.Name)
	if err == nil && !s.Dry && bytes.Equal(mine, s.Value) {
		return "", nil
	}
	if !s.Force && slices.Contains(open, s.Name) {
		return "", fmt.Errorf("%s was changed on both nodes, decide with gatectl ha resolve", s.Name)
	}
	return one.apply(s)
}

// differences compares the groups of both nodes. A group on its way is not
// a difference.
func differences(mine, theirs status) (different, unreadable []string) {
	for _, name := range slices.Sorted(maps.Keys(mine.Groups)) {
		a, b := mine.Groups[name], theirs.Groups[name]
		switch {
		case a == "" || b == "":
			unreadable = append(unreadable, name)
		case a != b && !slices.Contains(mine.Open, name) && !slices.Contains(theirs.Open, name):
			different = append(different, name)
		}
	}
	return different, unreadable
}

func with(list []string, names ...string) []string {
	out := slices.Clone(list)
	for _, name := range names {
		if !slices.Contains(out, name) {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}

func without(list []string, name string) []string {
	return slices.DeleteFunc(slices.Clone(list), func(s string) bool { return s == name })
}

// push sends the open groups. done is called for a group the partner has,
// with the digest of the sent value. Without a connection the other groups
// are not tried: each attempt takes the time of a timeout.
func (g groups) push(open []string, force bool, skew int, partner remote, done func(name, digest string) error) error {
	var errs []error
	for _, name := range open {
		value, err := g.value(name)
		if err == nil {
			err = partner.send(setting{Name: name, Value: value, Force: force, Skew: skew})
		}
		if err == nil {
			err = done(name, sum(value))
		}
		if err != nil {
			errs = append(errs, err)
		}
		if errors.Is(err, errUnreachable) {
			break
		}
	}
	return errors.Join(errs...)
}

// send lets the partner apply a group and confirms it. The confirmation is
// a new connection, so it proves that the partner can still be reached.
func (r remote) send(s setting) error {
	a, err := r.ask(request{Op: opApply, Setting: &s})
	if err != nil || a.Token == "" {
		return err
	}
	_, err = r.ask(request{Op: opConfirm, Token: a.Token})
	return err
}

// routing are the default gateways and the static routes. The nodes are in
// the same networks, so they use the same gateways.
type routing struct {
	Gateways []gateway `json:"gateways"`
	Routes   []route   `json:"routes"`
}

type gateway struct {
	Rdomain int    `json:"rdomain"`
	Address string `json:"address"`
}

type route struct {
	Rdomain     int    `json:"rdomain"`
	Destination string `json:"destination"`
	Gateway     string `json:"gateway"`
}

func routingOf(s gatectl.State) routing {
	r := routing{Gateways: []gateway{}, Routes: []route{}}
	for _, g := range s.Gateways {
		if g.Address != "" {
			r.Gateways = append(r.Gateways, gateway{g.Rdomain, g.Address})
		}
	}
	for _, x := range s.Routes {
		r.Routes = append(r.Routes, route{x.Rdomain, x.Destination, x.Gateway})
	}
	order := func(ad, bd int, a, b string) int {
		if ad != bd {
			return ad - bd
		}
		return bytes.Compare([]byte(a), []byte(b))
	}
	slices.SortFunc(r.Gateways, func(a, b gateway) int { return order(a.Rdomain, b.Rdomain, a.Address, b.Address) })
	slices.SortFunc(r.Routes, func(a, b route) int { return order(a.Rdomain, b.Rdomain, a.Destination, b.Destination) })
	return r
}

// withZones replaces the interface of link-local IPv6 gateways, "fe80::1%em1",
// by its role or, with toRole false, the role by the interface: the cards of
// the nodes may have different names. An interface without a role keeps its
// name.
func (r routing) withZones(s gatectl.State, toRole bool) routing {
	names := map[string]string{}
	for _, i := range s.Interfaces {
		if role := nameOf(i); role != "" && len(i.Roles) > 0 {
			if toRole {
				names[i.Name] = role
			} else {
				names[role] = i.Name
			}
		}
	}
	replace := func(address string) string {
		if at, zone, ok := strings.Cut(address, "%"); ok && names[zone] != "" {
			return at + "%" + names[zone]
		}
		return address
	}
	out := routing{Gateways: slices.Clone(r.Gateways), Routes: slices.Clone(r.Routes)}
	for i := range out.Gateways {
		out.Gateways[i].Address = replace(out.Gateways[i].Address)
	}
	for i := range out.Routes {
		out.Routes[i].Gateway = replace(out.Routes[i].Gateway)
	}
	return out
}

// ip6 reports the protocol of a gateway.
func (g gateway) ip6() bool { return strings.Contains(g.Address, ":") }

// changes returns what turns r into next.
func (r routing) changes(next routing) []gatectl.NetChange {
	var out []gatectl.NetChange
	for _, g := range r.Gateways {
		if !slices.ContainsFunc(next.Gateways, func(n gateway) bool { return n.Rdomain == g.Rdomain && n.ip6() == g.ip6() }) {
			gone := gatectl.NetChange{Kind: gatectl.KindGateway, Rdomain: g.Rdomain}
			if g.ip6() {
				gone.Destination = gatectl.DefaultRoute6
			}
			out = append(out, gone)
		}
	}
	for _, g := range next.Gateways {
		if !slices.Contains(r.Gateways, g) {
			out = append(out, gatectl.NetChange{Kind: gatectl.KindGateway, Rdomain: g.Rdomain, Gateway: g.Address})
		}
	}
	at := func(list []route, x route) int {
		return slices.IndexFunc(list, func(o route) bool { return o.Rdomain == x.Rdomain && o.Destination == x.Destination })
	}
	for _, x := range r.Routes {
		if at(next.Routes, x) < 0 {
			out = append(out, gatectl.NetChange{Kind: gatectl.KindRouteDelete, Rdomain: x.Rdomain, Destination: x.Destination})
		}
	}
	for _, x := range next.Routes {
		kind := gatectl.KindRouteAdd
		if i := at(r.Routes, x); i >= 0 {
			if r.Routes[i] == x {
				continue
			}
			kind = gatectl.KindRouteSet
		}
		out = append(out, gatectl.NetChange{Kind: kind, Rdomain: x.Rdomain, Destination: x.Destination, Gateway: x.Gateway})
	}
	return out
}
