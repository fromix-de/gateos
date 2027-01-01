package netcfg

import (
	"net/netip"
	"slices"
	"sort"
	"strconv"

	"github.com/fromix-de/gateos/internal/ctl/dns"
)

// step is one program run to activate a configuration. An optional
// step may fail, for example the removal of a route that is gone.
type step struct {
	args     []string
	optional bool
	services *serviceStep // set instead of args: adjust the services
	resolver string       // set instead of args: restart this resolver with its new servers
	settle   bool         // set instead of args: wait until new IPv6 addresses are usable
}

type routeKey struct {
	rdomain     int
	family      family
	destination string
}

// routesOf returns the routes of a configuration including the default
// routes; the default routes of routing domain 0 come from mygate.
func routesOf(c *config) map[routeKey]route {
	m := map[routeKey]route{}
	for _, k := range c.cards {
		for _, r := range k.routes {
			m[routeKey{r.rdomain, r.family(), r.destination}] = r
		}
	}
	for f, g := range c.gates {
		if g.line >= 0 {
			m[routeKey{0, family(f), "default"}] = route{rdomain: 0, destination: "default", gateway: g.address}
		}
	}
	return m
}

func routeArgs(verb string, k routeKey, gw netip.Addr) []string {
	args := []string{"/sbin/route"}
	if k.rdomain != 0 {
		args = append(args, "-T", strconv.Itoa(k.rdomain))
	}
	args = append(args, "-qn", verb, "-"+k.family.String(), k.destination)
	if gw.IsValid() {
		args = append(args, gw.String())
	}
	return args
}

// commands activates the configuration after the change of the files from
// before to after: changed routes are removed first, then changed
// interfaces are configured again by netstart(8), which also runs their
// route commands, then the remaining routes are added.
func commands(before, after *config) []step {
	var out []step
	restarted := map[string]bool{}
	domains := map[int]bool{}
	for _, k := range after.cards {
		o, ok := before.card(k.name)
		if ok && o.mode == k.mode && o.addresses() == k.addresses() && o.rdomain == k.rdomain && o.parent == k.parent && o.carp == k.carp ||
			!ok && k.mode != "static" && k.mode != "dhcp" && !k.software() && !k.made() && !after.carries(k) {
			continue
		}
		restarted[k.name] = true
		// Only an address that goes away takes routes of its domain with it.
		if ok && !k.software() {
			domains[k.rdomain], domains[o.rdomain] = true, true
		}
	}
	old, next := routesOf(before), routesOf(after)
	keys := make([]routeKey, 0, len(old)+len(next))
	for k := range old {
		keys = append(keys, k)
	}
	for k := range next {
		if _, ok := old[k]; !ok {
			keys = append(keys, k)
		}
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].rdomain != keys[j].rdomain {
			return keys[i].rdomain < keys[j].rdomain
		}
		if keys[i].family != keys[j].family {
			return keys[i].family < keys[j].family
		}
		return keys[i].destination < keys[j].destination
	})
	ownerOf := func(c *config, k routeKey) string {
		for _, card := range c.cards {
			for _, r := range card.routes {
				if r.is(k.rdomain, k.family, k.destination) {
					return card.name
				}
			}
		}
		return ""
	}
	unlink, ports := linkSteps(before, after)
	var adds []step
	for _, k := range keys {
		o, had := old[k]
		n, has := next[k]
		changed := !had || !has || o.gateway != n.gateway
		mygateRoute := k.rdomain == 0 && k.destination == "default" && after.gates[k.family].line >= 0
		if had && (changed || domains[k.rdomain]) {
			out = append(out, step{args: routeArgs("delete", k, netip.Addr{}), optional: true})
		}
		if !has {
			continue
		}
		// netstart runs the route commands of a restarted interface.
		if restarted[ownerOf(after, k)] && !mygateRoute {
			continue
		}
		if changed || domains[k.rdomain] {
			// "netstart IF" has already added the default route of mygate.
			if mygateRoute && len(restarted) > 0 {
				adds = append(adds, step{args: routeArgs("delete", k, netip.Addr{}), optional: true})
			}
			adds = append(adds, step{args: routeArgs("add", k, n.gateway)})
		}
	}
	// A shared address goes before its card changes and comes after it.
	for _, k := range before.cards {
		if _, ok := after.card(k.name); k.software() && (!ok || restarted[k.name]) {
			out = append(out, step{args: []string{"/sbin/ifconfig", k.name, "destroy"}})
		}
	}
	out = append(out, unlink...)
	// A card without a file any more goes back to the state after the start.
	for _, k := range before.cards {
		if _, ok := after.card(k.name); ok || isLoopback(k.name) || k.software() || k.made() {
			continue
		}
		for _, g := range k.roles {
			out = append(out, groupCommand(k.name, "-group", g))
		}
		if k.mode == "dhcp" {
			out = append(out, step{args: []string{"/sbin/ifconfig", k.name, "inet", "-autoconf"}})
		}
		out = append(append(out, clearCard(k)...), step{args: []string{"/sbin/ifconfig", k.name, "down"}})
		if k.rdomain != 0 {
			out = append(out, step{args: []string{"/sbin/ifconfig", k.name, "rdomain", "0"}})
		}
	}
	// All old addresses go before the first new one comes: two cards can
	// exchange their networks.
	var starts, last []step
	for _, k := range slices.SortedStableFunc(slices.Values(after.cards), startOrder) {
		start := step{args: []string{"/bin/sh", "/etc/netstart", k.name}}
		if k.software() {
			// pfsync first: it holds the shared addresses back until it
			// knows the states of the partner.
			if restarted[k.name] && k.name == syncInterface {
				last = slices.Insert(last, 0, start)
			} else if restarted[k.name] {
				last = append(last, start)
			}
			continue
		}
		o, had := before.card(k.name)
		for _, g := range o.roles {
			if !hasRole(k, g) {
				out = append(out, groupCommand(k.name, "-group", g))
			}
		}
		if !restarted[k.name] {
			for _, g := range k.roles {
				if had && !hasRole(o, g) {
					out = append(out, groupCommand(k.name, "group", g))
				}
			}
			continue
		}
		if o.mode == "dhcp" {
			out = append(out, step{args: []string{"/sbin/ifconfig", k.name, "inet", "-autoconf"}})
		}
		if had || !isLoopback(k.name) && !k.made() { // does not exist yet
			o.name = k.name
			out = append(out, clearCard(o)...)
		}
		if o.rdomain != 0 && k.rdomain == 0 {
			out = append(out, step{args: []string{"/sbin/ifconfig", k.name, "rdomain", "0"}})
		}
		starts = append(starts, start)
	}
	out = slices.Concat(out, starts, ports, last, adds)
	if slices.ContainsFunc(after.cards, func(k card) bool { return restarted[k.name] && k.prefix6.IsValid() }) {
		out = append(out, step{settle: true})
	}
	// The services follow their cards; their loopback goes last.
	if services := stepBetween(before, after); services != nil {
		out = append(out, step{services: services})
	}
	for _, path := range []string{dns.LocalFile, dns.ServiceFile} {
		o, had := before.files[path]
		if n, has := after.files[path]; had && has && o.Text != n.Text {
			out = append(out, step{resolver: resolverOf(path)})
		}
	}
	for _, k := range before.cards {
		if _, ok := after.card(k.name); !ok && isLoopback(k.name) {
			out = append(out, step{args: []string{"/sbin/ifconfig", k.name, "destroy"}, optional: true})
		}
	}
	return out
}

// clearCard takes the addresses from the card k.
// "-inet6" switches IPv6 off on it.
func clearCard(k card) []step {
	out := []step{{args: []string{"/sbin/ifconfig", k.name, "-inet"}}}
	if k.prefix6.IsValid() {
		out = append(out, step{args: []string{"/sbin/ifconfig", k.name, "-inet6"}})
	}
	return out
}

func groupCommand(name, verb, group string) step {
	return step{args: []string{"/sbin/ifconfig", name, verb, group}}
}

// again changes commands so that they can follow a try that was interrupted:
// a group may be set already and a route may exist already.
func again(cmds []step) []step {
	var out []step
	for _, c := range cmds {
		if len(c.args) == 3 && c.args[2] == "destroy" {
			c.optional = true
		}
		if len(c.args) == 4 && slices.Contains([]string{"group", "-group", "trunkport", "-trunkport"}, c.args[2]) {
			c.optional = true
		}
		if n := slices.Index(c.args, "add"); n > 0 && c.args[0] == "/sbin/route" {
			remove := slices.Clone(c.args[:len(c.args)-1]) // without the gateway
			remove[n] = "delete"
			out = append(out, step{args: remove, optional: true})
		}
		out = append(out, c)
	}
	return out
}
