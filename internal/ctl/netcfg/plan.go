package netcfg

import (
	"maps"
	"net/netip"
	"slices"
	"strings"

	"github.com/fromix-de/gateos/internal/ctl/dns"
	"github.com/fromix-de/libgate/gatectl"
)

// phases is the order in which changes that belong together are worked into
// the files: routes that go make room first, new routes need the new
// addresses, and a card goes when nothing needs it any more. Only the
// result has to be consistent (check), not the steps on the way.
var phases = [][]string{
	{gatectl.KindRouteDelete},
	{gatectl.KindBundle},
	{gatectl.KindVLAN},
	{gatectl.KindAddress, gatectl.KindDomain, gatectl.KindAdd},
	{gatectl.KindAddress6},
	{gatectl.KindRoles},
	{gatectl.KindGateway, gatectl.KindRouteSet, gatectl.KindRouteAdd},
	{gatectl.KindRemove},
	{gatectl.KindDNS},
}

// planner works changes into a configuration, one after the other.
type planner struct {
	config  *config
	summary []gatectl.Text
}

func (p *planner) step(change func(*config, edits) (gatectl.Text, error)) error {
	edit := edits{c: p.config, lines: map[string][]string{}}
	summary, err := change(p.config, edit)
	if err != nil {
		return err
	}
	if !summary.IsZero() {
		p.summary = append(p.summary, summary)
	}
	p.config, err = p.config.with(edit)
	return err
}

// apply computes the files after all changes together.
func (c *config) apply(changes ...gatectl.NetChange) (plan, error) {
	// VLANs go before what they lie on.
	changes = slices.Clone(changes)
	order := func(ch gatectl.NetChange) int {
		if ch.Kind != gatectl.KindRemove {
			return -vlanRank - 1
		}
		return -rank(card{name: ch.Interface})
	}
	slices.SortStableFunc(changes, func(a, b gatectl.NetChange) int { return order(a) - order(b) })
	want, servers, err := c.wanted(changes)
	if err != nil {
		return plan{}, err
	}
	// From the management card INT and EXT can only go to a domain of their own.
	separate := len(want) > 0 && c.services().rdomain != serviceDomain
	p := &planner{config: c}
	for _, kinds := range phases {
		if slices.Contains(kinds, gatectl.KindRoles) && len(want) > 0 {
			if err := p.step(func(c *config, e edits) (gatectl.Text, error) { return gatectl.Text{}, c.takeRoles(want, e) }); err != nil {
				return plan{}, err
			}
		}
		for _, ch := range changes {
			if ch.Kind == gatectl.KindDNS && ch.Rdomain == serviceDomain && separate {
				continue // serviceStep sets up the resolver with these servers
			}
			if slices.Contains(kinds, ch.Kind) {
				if err := p.step(func(c *config, e edits) (gatectl.Text, error) { return c.change(ch, want, e) }); err != nil {
					return plan{}, err
				}
			}
			// So are DNS servers given with a role; without a move serviceStep
			// does not run.
			if slices.Contains(kinds, gatectl.KindDNS) && len(ch.Roles) > 0 && len(ch.Servers) > 0 && !separate {
				servers := gatectl.NetChange{Kind: gatectl.KindDNS, Rdomain: serviceDomain, Servers: ch.Servers}
				if err := p.step(func(c *config, e edits) (gatectl.Text, error) { return c.changeDNS(servers, e) }); err != nil {
					return plan{}, err
				}
			}
			// A gateway given with a card is that of its routing domain.
			if slices.Contains(kinds, gatectl.KindGateway) && ch.Interface != "" && ch.Gateway != "" {
				if err := p.step(func(c *config, e edits) (gatectl.Text, error) {
					k, _ := c.card(ch.Interface)
					return c.gatewayChange(k.rdomain, gatewayFamily(ch.Gateway), ch.Gateway, e)
				}); err != nil {
					return plan{}, err
				}
			}
		}
	}
	if err := p.step(func(after *config, e edits) (gatectl.Text, error) {
		after.gatewayCommand(e)
		return gatectl.Text{}, after.loopback(e, len(want) > 0 || !c.hasDomain(serviceDomain))
	}); err != nil {
		return plan{}, err
	}
	after := p.config
	if err := c.check(after); err != nil {
		return plan{}, err
	}
	if len(want) > 0 {
		summary, err := c.rolesSummary(after, servers)
		if err != nil {
			return plan{}, err
		}
		p.summary = append(p.summary, summary)
	}
	result, err := c.result(p, len(want) > 0)
	if separate {
		result.servers = servers
	}
	return result, err
}

// result collects the changed files of a planner.
func (c *config) result(p *planner, confirm bool) (plan, error) {
	after := p.config
	result := plan{files: map[string]string{}, mgmt: confirm || c.touchesManagement(after), summary: gatectl.JoinText(", ", p.summary...)}
	for path, f := range after.files {
		if old, ok := c.files[path]; !ok || old.Text != f.Text {
			result.files[path] = f.Text
		}
	}
	for path := range c.files {
		if _, ok := after.files[path]; !ok {
			result.files[path] = ""
		}
	}
	if len(result.files) == 0 {
		return result, errNoChange
	}
	return result, nil
}

var (
	errNoChange    = gatectl.Errorf("nothing to change")
	errForeignCarp = gatectl.Errorf("a CARP interface has settings gatectl does not know, change the network in the files")
)

// wanted reads the cards INT and EXT move to and the DNS servers of the
// services, and refuses changes that are incomplete.
func (c *config) wanted(changes []gatectl.NetChange) (map[string]string, []string, error) {
	want, servers := map[string]string{}, []string(nil)
	if len(changes) == 0 {
		return nil, nil, gatectl.Errorf("the change is missing")
	}
	for _, ch := range changes {
		if c.foreignCarp && ch.Kind != gatectl.KindDNS {
			return nil, nil, errForeignCarp
		}
		if !slices.ContainsFunc(phases, func(kinds []string) bool { return slices.Contains(kinds, ch.Kind) }) {
			return nil, nil, gatectl.Errorf("unknown change %q", ch.Kind)
		}
		if ch.Kind == gatectl.KindRoles && len(ch.Roles) == 0 {
			return nil, nil, gatectl.Errorf("give the role INT, EXT or both")
		}
		if len(ch.Roles) > 0 && ch.Kind != gatectl.KindRoles && ch.Kind != gatectl.KindAdd && ch.Kind != gatectl.KindAddress {
			return nil, nil, gatectl.Errorf("roles require an interface")
		}
		for _, role := range ch.Roles {
			if role != roleINT && role != roleEXT {
				return nil, nil, gatectl.Errorf("role %q cannot be assigned, only INT and EXT", role)
			}
			if want[role] != "" && want[role] != ch.Interface {
				return nil, nil, gatectl.Errorf("role %s is assigned twice: %s and %s", role, want[role], ch.Interface)
			}
			want[role] = ch.Interface
		}
		if len(ch.Servers) > 0 && (len(ch.Roles) > 0 || ch.Kind == gatectl.KindDNS && ch.Rdomain == serviceDomain) {
			if _, err := dns.ServiceProfile(ch.Servers); err != nil {
				return nil, nil, err
			}
			servers = ch.Servers
		}
	}
	return want, servers, nil
}

// change works one change into the files; the roles come from takeRoles.
func (c *config) change(ch gatectl.NetChange, want map[string]string, edit edits) (gatectl.Text, error) {
	switch ch.Kind {
	case gatectl.KindAddress:
		return c.changeAddress(ch, edit)
	case gatectl.KindAddress6:
		return c.changeAddress6(ch, edit)
	case gatectl.KindDomain:
		return c.changeDomain(ch, edit)
	case gatectl.KindAdd:
		if want[roleINT] == ch.Interface || want[roleEXT] == ch.Interface {
			ch.Rdomain = serviceDomain
		}
		return c.addCard(ch, edit)
	case gatectl.KindRemove:
		return c.removeCard(ch, edit)
	case gatectl.KindBundle:
		return c.changeBundle(ch, edit)
	case gatectl.KindVLAN:
		return c.addVLAN(ch, edit)
	case gatectl.KindGateway:
		if !c.hasDomain(ch.Rdomain) {
			return gatectl.Text{}, gatectl.Errorf("no configured interface in rdomain %d", ch.Rdomain)
		}
		f := gatewayFamily(ch.Gateway)
		if ch.Destination == gatectl.DefaultRoute6 {
			f = inet6
		}
		return c.gatewayChange(ch.Rdomain, f, ch.Gateway, edit)
	case gatectl.KindRouteAdd, gatectl.KindRouteSet, gatectl.KindRouteDelete:
		return c.routeChange(ch, edit)
	case gatectl.KindDNS:
		return c.changeDNS(ch, edit)
	}
	return gatectl.Text{}, nil
}

// gatewayFamily is the protocol of a gateway in a change; one that is none is
// refused as an IPv4 gateway.
func gatewayFamily(gateway string) family {
	if a, err := netip.ParseAddr(gateway); err == nil {
		return familyOf(a)
	}
	return inet
}

// resolverOf names the service that reads a file with DNS servers.
func resolverOf(path string) string {
	switch path {
	case dns.LocalFile:
		return "unbound_0"
	case dns.ServiceFile:
		return "unbound_1"
	}
	return ""
}

// changeDNS replaces the DNS servers of the system or of the services.
func (c *config) changeDNS(ch gatectl.NetChange, edit edits) (gatectl.Text, error) {
	list := strings.Join(ch.Servers, " ")
	path, summary := dns.LocalFile, gatectl.Textf("DNS servers of the system %s", list)
	switch {
	case ch.Rdomain == serviceDomain && c.services().rdomain != serviceDomain:
		return gatectl.Text{}, gatectl.Errorf("the services use the DNS servers of the system while INT and EXT are on the management interface")
	case ch.Rdomain == serviceDomain:
		path, summary = dns.ServiceFile, gatectl.Textf("DNS servers of the services %s", list)
	case ch.Rdomain != mgmtDomain:
		return gatectl.Text{}, gatectl.Errorf("there are no DNS servers for rdomain %d", ch.Rdomain)
	}
	f, ok := c.files[path]
	if !ok {
		return gatectl.Text{}, gatectl.Errorf("the DNS servers cannot be changed: %s is missing", path)
	}
	next, err := dns.WithServers(f.Text, ch.Servers, ch.Rdomain)
	if err != nil {
		return gatectl.Text{}, err
	}
	if next == f.Text {
		return gatectl.Text{}, nil
	}
	edit.lines[path] = lines(next)
	return summary, nil
}

// check compares the configuration after the changes with the one before
// and refuses what the changes would break. What was wrong before stays the
// matter of the operator.
func (c *config) check(after *config) error {
	for _, k := range after.cards {
		if isLoopback(k.name) {
			continue
		}
		o, had := c.card(k.name)
		moved := !had || o.rdomain != k.rdomain
		if moved || o.mode != k.mode || o.addresses() != k.addresses() {
			if err := after.checkCard(k, moved, o.mode); err != nil {
				return err
			}
		}
		for _, r := range k.routes {
			if r.destination != "default" && !after.reachable(r.rdomain, r.gateway) && c.reachable(r.rdomain, r.gateway) {
				return gatectl.Errorf("gateway %s of route %s would become unreachable, change or delete the route", r.gateway, r.destination)
			}
		}
	}
	if err := after.checkShares(); err != nil {
		return err
	}
	if err := after.checkLinks(); err != nil {
		return err
	}
	for rdomain := range 256 {
		for _, f := range []family{inet, inet6} {
			gw, _ := after.gateway(rdomain, f)
			if gw.IsValid() && !after.reachable(rdomain, gw) && c.reachable(rdomain, gw) {
				return gatectl.Errorf("default gateway %s of rdomain %d would become unreachable, change or delete the default route", gw, rdomain)
			}
		}
	}
	return nil
}

// checkCard checks a card with a new address or routing domain.
func (c *config) checkCard(k card, moved bool, mode string) error {
	for _, o := range c.cards {
		if k.mode == "static" && o.name != k.name && o.rdomain == k.rdomain && o.mode == "static" && o.prefix.Overlaps(k.prefix) {
			return gatectl.Errorf("network %s on %s overlaps with %s (%s)", k.prefix, k.name, o.name, o.prefix)
		}
		if o.name != k.name && o.rdomain == k.rdomain && !k.software() && !o.software() && o.prefix6.Overlaps(k.prefix6) {
			return gatectl.Errorf("network %s on %s overlaps with %s (%s)", k.prefix6, k.name, o.name, o.prefix6)
		}
	}
	for _, r := range k.routes {
		if r.rdomain != k.rdomain || r.family() == inet && k.mode == "dhcp" && mode != "dhcp" {
			return gatectl.Errorf("route %s through %s no longer fits %s, change or delete the route", r.destination, r.gateway, k.name)
		}
	}
	// The server would hand out a second default route.
	if gw, _ := c.gateway(k.rdomain, inet); moved && k.mode == "dhcp" && gw.IsValid() {
		return gatectl.Errorf("DHCP is not possible on %s: rdomain %d already has the default gateway %s, give a static address", k.name, k.rdomain, gw)
	}
	return nil
}

// touchesManagement reports whether the management network changes: only
// such a change can cut off the administrator and needs a confirmation. The
// card between the nodes of a pair leads to the other node only.
func (c *config) touchesManagement(after *config) bool {
	view := func(c *config) (map[string]card, map[routeKey]string) {
		cards, routes := map[string]card{}, map[routeKey]string{}
		for _, k := range c.cards {
			if len(k.roles) == 0 && k.prefix.Masked() == PairNetwork {
				continue
			}
			if !isLoopback(k.name) && (k.mode == "static" || k.mode == "dhcp") && (k.rdomain == mgmtDomain || hasRole(k, roleMGMT)) {
				cards[k.name] = card{mode: k.mode, prefix: k.prefix, prefix6: k.prefix6, rdomain: k.rdomain, ports: c.below(k)}
			}
		}
		for key, r := range routesOf(c) {
			if key.rdomain == mgmtDomain {
				routes[key] = r.gateway.String()
			}
		}
		return cards, routes
	}
	cards, routes := view(c)
	nextCards, nextRoutes := view(after)
	return !maps.Equal(routes, nextRoutes) || !maps.EqualFunc(cards, nextCards, func(a, b card) bool {
		return a.mode == b.mode && a.addresses() == b.addresses() && a.rdomain == b.rdomain && slices.Equal(a.ports, b.ports)
	})
}

// rolesSummary describes the new cards of the roles and what follows, and
// checks what the services need in a routing domain of their own.
func (c *config) rolesSummary(after *config, servers []string) (gatectl.Text, error) {
	now, next := c.services(), after.services()
	summary := []gatectl.Text{gatectl.Textf("INT on %s, EXT on %s", next.internal, next.external)}
	if gw, _ := after.gateway(next.rdomain, inet); !gw.IsValid() && !after.hasDHCP(next.rdomain) {
		summary = append(summary, gatectl.Textf("still without a default gateway in rdomain %d", next.rdomain))
	}
	if next.rdomain == serviceDomain && now.rdomain != serviceDomain {
		if c.localDNS != nil {
			return gatectl.Text{}, gatectl.Errorf("separate services need the local resolver of the system, set the DNS servers of the system first: %w", c.localDNS)
		}
		reused := false
		if len(servers) == 0 {
			servers, reused = c.resolvers, true
		}
		if len(servers) == 0 {
			return gatectl.Text{}, gatectl.Errorf("give the DNS servers of the services (rdomain %d)", serviceDomain)
		}
		list := strings.Join(servers, " ")
		if reused {
			summary = append(summary, gatectl.Textf("previous DNS servers of the services %s", list))
		} else {
			summary = append(summary, gatectl.Textf("DNS servers of the services %s", list))
		}
	}
	if next.address != "" && next.internal != now.internal {
		summary = append(summary, gatectl.Textf("proxy address %s", strings.Join(next.addresses(), ", ")))
	}
	return gatectl.JoinText(", ", summary...), nil
}
