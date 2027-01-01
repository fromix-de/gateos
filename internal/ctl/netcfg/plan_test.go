package netcfg

import (
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/fromix-de/gateos/internal/ctl/dns"
	"github.com/fromix-de/libgate/gatectl"
)

type changes = []gatectl.NetChange

// separation moves the services to two cards of their own in one step, in
// the order in which the entries of a draft may come.
var separation = changes{
	{Kind: gatectl.KindRouteAdd, Rdomain: 1, Destination: "172.16.0.0/16", Gateway: "172.20.50.254"},
	{Kind: gatectl.KindRouteAdd, Rdomain: 1, Destination: gatectl.DefaultRoute, Gateway: "198.51.100.1"},
	{Kind: gatectl.KindDNS, Rdomain: 1, Servers: []string{"198.51.100.53"}},
	{Kind: gatectl.KindRoles, Interface: "em2", Roles: []string{"EXT"}},
	{Kind: gatectl.KindRoles, Interface: "em1", Roles: []string{"INT"}},
	{Kind: gatectl.KindAdd, Interface: "em2", Mode: "static", Address: "198.51.100.10/24"},
	{Kind: gatectl.KindAdd, Interface: "em1", Mode: "static", Address: "172.20.50.1/24"},
}

func together(t *testing.T, c *config, ch ...gatectl.NetChange) (*config, plan) {
	t.Helper()
	p, err := c.apply(ch...)
	if err != nil {
		t.Fatal(err)
	}
	next := after(t, c, p)
	next.hardware = c.hardware
	return next, p
}

func TestSeparationInOneStep(t *testing.T) {
	c := single(t)
	next, p := together(t, c, separation...)
	if s := next.services(); s != (services{"em0", "em1", "em2", 1, "172.20.50.1", "", "em1"}) || !p.mgmt || !slices.Equal(p.servers, []string{"198.51.100.53"}) {
		t.Fatalf("services %+v, plan %+v", s, p)
	}
	for path, want := range map[string]string{
		"/etc/hostname.em1": "rdomain 1\ngroup INT\ninet 172.20.50.1/24\nup\n!route -T 1 -qn add -inet 172.16.0.0/16 172.20.50.254\n",
		"/etc/hostname.em2": "rdomain 1\ngroup EXT\ninet 198.51.100.10/24\nup\n!route -T 1 -qn add -inet default 198.51.100.1\n",
		loopbackFile:        join(loopbackLines),
	} {
		if next.files[path].Text != want {
			t.Errorf("%s:\n%s", path, next.files[path].Text)
		}
	}
	for _, want := range []string{"INT on em1, EXT on em2", "DNS servers of the services 198.51.100.53", "proxy address 172.20.50.1", "route 172.16.0.0/16"} {
		if !strings.Contains(p.summary.String(), want) {
			t.Errorf("summary %q without %q", p.summary, want)
		}
	}
	if strings.Contains(p.summary.String(), "without a default gateway") {
		t.Errorf("summary %q misses the new default route", p.summary)
	}

	// And home again: the cards go together with their routes and roles.
	home, _ := together(t, next,
		gatectl.NetChange{Kind: gatectl.KindRemove, Interface: "em1"},
		gatectl.NetChange{Kind: gatectl.KindRemove, Interface: "em2"},
		gatectl.NetChange{Kind: gatectl.KindRouteDelete, Rdomain: 1, Destination: gatectl.DefaultRoute},
		gatectl.NetChange{Kind: gatectl.KindRouteDelete, Rdomain: 1, Destination: "172.16.0.0/16"},
		gatectl.NetChange{Kind: gatectl.KindRoles, Interface: "em0", Roles: []string{"INT", "EXT"}})
	if home.revision() == "" || len(home.files) != len(c.files) || home.files["/etc/hostname.em0"].Text != c.files["/etc/hostname.em0"].Text {
		t.Errorf("not as before: %+v", home.files)
	}
}

// TestNewNetworkInOneStep: addresses, gateway and routes of a card change
// together, though every one of them alone would be refused.
func TestNewNetworkInOneStep(t *testing.T) {
	c := sample(t)
	address := gatectl.NetChange{Kind: gatectl.KindAddress, Interface: "em1", Mode: "static", Address: "192.168.60.1/24"}
	route := gatectl.NetChange{Kind: gatectl.KindRouteSet, Rdomain: 1, Destination: "172.16.0.0/16", Gateway: "192.168.60.254"}
	for _, ch := range []gatectl.NetChange{address, route} {
		if _, err := c.apply(ch); err == nil {
			t.Errorf("%s accepted alone", ch.Kind)
		}
	}
	next, p := together(t, c, route, address)
	if r, k := next.findRoute(1, inet, "172.16.0.0/16"); r.gateway.String() != "192.168.60.254" || k.name != "em1" || p.mgmt {
		t.Errorf("route %+v on %s, plan %+v", r, k.name, p)
	}
	// Two cards swap their networks.
	swapped, _ := together(t, c,
		gatectl.NetChange{Kind: gatectl.KindAddress, Interface: "em1", Mode: "static", Address: "198.51.100.10/24"},
		gatectl.NetChange{Kind: gatectl.KindAddress, Interface: "em2", Mode: "static", Address: "172.20.50.1/24"},
		gatectl.NetChange{Kind: gatectl.KindRouteSet, Rdomain: 1, Destination: "172.16.0.0/16", Gateway: "172.20.50.253"},
		gatectl.NetChange{Kind: gatectl.KindRouteSet, Rdomain: 1, Destination: gatectl.DefaultRoute, Gateway: "198.51.100.2"})
	if _, path := swapped.gateway(1, inet); path != "/etc/hostname.em1" {
		t.Errorf("default route in %s", path)
	}
	if _, k := swapped.findRoute(1, inet, "172.16.0.0/16"); k.name != "em2" {
		t.Errorf("route on %s", k.name)
	}
}

// TestDomainOfCard: a card without a role changes its routing domain.
func TestDomainOfCard(t *testing.T) {
	c := single(t)
	c, _ = together(t, c, gatectl.NetChange{Kind: gatectl.KindAdd, Interface: "em1", Mode: "static", Address: "172.20.50.1/24", Rdomain: 1})
	if c.files[loopbackFile].Text != join(loopbackLines) {
		t.Error("no loopback for the first card of the routing domain")
	}
	move := gatectl.NetChange{Kind: gatectl.KindDomain, Interface: "em1"}
	home, p := together(t, c, move)
	if home.files["/etc/hostname.em1"].Text != "inet 172.20.50.1/24\nup\n" || !p.mgmt {
		t.Errorf("em1:\n%s", home.files["/etc/hostname.em1"].Text)
	}
	if _, ok := home.files[loopbackFile]; ok {
		t.Error("loopback of an unused routing domain kept")
	}
	routed, _ := together(t, c, gatectl.NetChange{Kind: gatectl.KindRouteAdd, Rdomain: 1, Destination: gatectl.DefaultRoute, Gateway: "172.20.50.254"})
	if _, err := routed.apply(move); err == nil {
		t.Error("moved away from its routes")
	}
	together(t, routed, move, gatectl.NetChange{Kind: gatectl.KindRouteDelete, Rdomain: 1, Destination: gatectl.DefaultRoute})
}

func TestRefusedTogether(t *testing.T) {
	three, _ := together(t, single(t), separation...)
	roles := func(card string, roles ...string) gatectl.NetChange {
		return gatectl.NetChange{Kind: gatectl.KindRoles, Interface: card, Roles: roles}
	}
	for name, ch := range map[string]changes{
		"nothing":              {},
		"half way home":        {roles("em0", "INT"), roles("em1", "EXT")},
		"role given twice":     {roles("em1", "EXT"), roles("em0", "EXT")},
		"domain of a role":     {{Kind: gatectl.KindDomain, Interface: "em1"}},
		"address twice":        {{Kind: gatectl.KindAddress, Interface: "em1", Mode: "static", Address: "172.20.50.2/24"}, {Kind: gatectl.KindAddress, Interface: "em2", Mode: "static", Address: "172.20.50.2/24"}},
		"no change":            {{Kind: gatectl.KindAddress, Interface: "em1", Mode: "static", Address: "172.20.50.1/24"}},
		"resolver without one": {{Kind: gatectl.KindDNS, Servers: []string{"192.0.2.53"}}},
		"removed with a route": {roles("em2", "INT"), {Kind: gatectl.KindRemove, Interface: "em1"}},
		"DHCP and gateway":     {{Kind: gatectl.KindAddress, Interface: "em2", Mode: "dhcp"}},
	} {
		if p, err := three.apply(ch...); err == nil {
			t.Errorf("%s accepted: %q", name, p.summary)
		}
	}
	if _, err := single(t).apply(gatectl.NetChange{Kind: gatectl.KindDNS, Rdomain: 1, Servers: []string{"192.0.2.53"}}); err == nil {
		t.Error("DNS servers of the services accepted without a routing domain of their own")
	}
}

// TestServersOfResolvers: DNS servers change with the network, restart only
// their resolver and alone need no confirmation.
func TestServersOfResolvers(t *testing.T) {
	profile, err := dns.ServiceProfile([]string{"198.51.100.53"})
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]file{dns.ServiceFile: {Text: profile}}
	maps.Copy(files, sample(t).files)
	c, err := parse(files)
	if err != nil {
		t.Fatal(err)
	}
	ch := gatectl.NetChange{Kind: gatectl.KindDNS, Rdomain: 1, Servers: []string{"198.51.100.54", "198.51.100.55"}}
	next, p := together(t, c, ch)
	if text := next.files[dns.ServiceFile].Text; p.mgmt || len(p.files) != 1 || strings.Contains(text, "198.51.100.53") || !strings.Contains(text, "198.51.100.55") {
		t.Errorf("plan %+v", p)
	}
	if cmds := commands(c, next); len(cmds) != 1 || cmds[0].resolver != "unbound_1" {
		t.Errorf("commands %+v", cmds)
	}
	if _, p = together(t, c, ch, gatectl.NetChange{Kind: gatectl.KindAddress, Interface: "em0", Mode: "static", Address: "10.0.0.6/24"}); !p.mgmt || len(p.files) != 2 {
		t.Errorf("not one plan: %+v", p)
	}
}
