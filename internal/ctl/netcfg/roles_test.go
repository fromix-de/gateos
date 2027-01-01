package netcfg

import (
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/fromix-de/libgate/gatectl"
)

// single is a system with one card for all roles and two unused cards.
func single(t *testing.T) *config {
	t.Helper()
	c, err := parse(map[string]file{
		"/etc/hostname.em0": {Text: "# Written by gateos-config at the installation; changes are kept.\ngroup MGMT group INT group EXT\ninet 10.0.0.5/24\nup\n"},
		"/etc/mygate":       {Text: "10.0.0.1\n"},
	})
	if err != nil {
		t.Fatal(err)
	}
	c.hardware = []hardware{{name: "em0"}, {name: "em1"}, {name: "em2"}}
	return c
}

func change1(t *testing.T, c *config, ch gatectl.NetChange) (*config, plan) {
	t.Helper()
	p, err := c.apply(ch)
	if err != nil {
		t.Fatalf("%+v: %v", ch, err)
	}
	next := after(t, c, p)
	next.hardware = c.hardware
	return next, p
}

func text(cmds []step) string {
	var out []string
	for _, c := range cmds {
		if c.services != nil {
			out = append(out, "services")
			continue
		}
		out = append(out, strings.Join(c.args, " "))
	}
	return strings.Join(out, "\n")
}

// TestSeparate moves the services from the management card to two cards of
// their own and back, as the web interface does with two drafts.
func TestSeparate(t *testing.T) {
	c := single(t)
	add := gatectl.NetChange{Kind: gatectl.KindAdd, Interface: "em1", Mode: "static", Address: "172.20.50.1/24", Roles: []string{"INT"}}
	if _, err := c.apply(add); err == nil || !strings.Contains(err.Error(), "DNS servers") {
		t.Fatalf("separated without DNS servers: %v", err)
	}
	add.Servers = []string{"172.20.50.53"}
	one, p := change1(t, c, add)
	if s := one.services(); s != (services{"em0", "em1", "em1", 1, "172.20.50.1", "", "em1"}) || !p.mgmt {
		t.Fatalf("services %+v", s)
	}
	for path, want := range map[string]string{
		"/etc/hostname.em0": "# Written by gateos-config at the installation; changes are kept.\ngroup MGMT\ninet 10.0.0.5/24\nup\n",
		"/etc/hostname.em1": "rdomain 1\ngroup INT group EXT\ninet 172.20.50.1/24\nup\n",
		loopbackFile:        "# Written by gatectl.\nrdomain 1\ninet 127.0.0.1/8\nup\n",
	} {
		if one.files[path].Text != want {
			t.Errorf("%s:\n%s", path, one.files[path].Text)
		}
	}
	for _, want := range []string{"still without a default gateway", "proxy address 172.20.50.1"} {
		if !strings.Contains(p.summary.String(), want) {
			t.Errorf("summary %q without %q", p.summary, want)
		}
	}
	cmds := text(commands(c, one))
	for _, want := range []string{"ifconfig em0 -group INT", "ifconfig em0 -group EXT", "netstart em1", "netstart lo1", "\nservices"} {
		if !strings.Contains(cmds, want) {
			t.Errorf("commands without %q:\n%s", want, cmds)
		}
	}
	if strings.Contains(cmds, "netstart em0") || !strings.HasSuffix(cmds, "services") {
		t.Errorf("management card restarted or services not last:\n%s", cmds)
	}
	// The way back restores the start state and removes the loopback last.
	if back := text(commands(one, c)); !strings.HasSuffix(back, "services\n/sbin/ifconfig lo1 destroy") ||
		!strings.Contains(back, "ifconfig em1 rdomain 0") || !strings.Contains(back, "ifconfig em0 group INT") {
		t.Errorf("way back:\n%s", back)
	}

	one.resolvers = []string{"192.0.2.53"}
	two, _ := change1(t, one, gatectl.NetChange{Kind: gatectl.KindAdd, Interface: "em2", Mode: "static", Address: "198.51.100.10/24",
		Gateway: "198.51.100.1", Roles: []string{"EXT"}})
	if s := two.services(); s.internal != "em1" || s.external != "em2" || s.rdomain != 1 {
		t.Fatalf("services %+v", s)
	}
	if gw, path := two.gateway(1, inet); gw.String() != "198.51.100.1" || path != "/etc/hostname.em2" {
		t.Errorf("gateway %s in %s", gw, path)
	}

	// Taking one role back to the management card takes both.
	home, _ := change1(t, two, gatectl.NetChange{Kind: gatectl.KindRoles, Interface: "em0", Roles: []string{"INT"}})
	if s := home.services(); s != (services{"em0", "em0", "em0", 0, "10.0.0.5", "", "em0"}) {
		t.Fatalf("services %+v", s)
	}
	if home.files["/etc/hostname.em0"].Text != c.files["/etc/hostname.em0"].Text {
		t.Errorf("em0:\n%s", home.files["/etc/hostname.em0"].Text)
	}
	// The cards without roles stay set up, and with them the loopback.
	if _, ok := home.files[loopbackFile]; !ok {
		t.Error("loopback of a used routing domain removed")
	}
	home, _ = change1(t, home, gatectl.NetChange{Kind: gatectl.KindRemove, Interface: "em1"})
	home, _ = change1(t, home, gatectl.NetChange{Kind: gatectl.KindGateway, Rdomain: 1})
	home, _ = change1(t, home, gatectl.NetChange{Kind: gatectl.KindRemove, Interface: "em2"})
	if _, ok := home.files[loopbackFile]; ok {
		t.Error("loopback of an unused routing domain kept")
	}
}

// TestRolesOfSetUpCard gives the roles to a card that is in use already,
// together with another address.
func TestRolesOfSetUpCard(t *testing.T) {
	c, _ := change1(t, single(t), gatectl.NetChange{Kind: gatectl.KindAdd, Interface: "em1", Mode: "static", Address: "172.20.50.1/24"})
	c.resolvers = []string{"192.0.2.53"}
	next, p := change1(t, c, gatectl.NetChange{Kind: gatectl.KindAddress, Interface: "em1", Mode: "static", Address: "192.168.60.1/24",
		Gateway: "192.168.60.254", Roles: []string{"INT", "EXT"}})
	if got := next.files["/etc/hostname.em1"].Text; got != "rdomain 1\ngroup INT group EXT\ninet 192.168.60.1/24\nup\n!route -T 1 -qn add -inet default 192.168.60.254\n" {
		t.Errorf("em1:\n%s", got)
	}
	if gw, _ := next.gateway(0, inet); gw.String() != "10.0.0.1" || !strings.Contains(p.summary.String(), "192.168.60.1/24") {
		t.Errorf("gateway of the management %s, summary %q", gw, p.summary)
	}
	back := text(commands(next, c))
	if i, j := strings.Index(back, "em1 rdomain 0"), strings.Index(back, "netstart em1"); i < 0 || i > j {
		t.Errorf("the card does not leave the routing domain first:\n%s", back)
	}
	// Only the address of the internal card: the services stay in place.
	moved, _ := change1(t, next, gatectl.NetChange{Kind: gatectl.KindAddress, Interface: "em1", Mode: "static", Address: "192.168.60.2/24"})
	cmds := commands(next, moved)
	if step := cmds[len(cmds)-1].services; step == nil || step.roles || step.address != "192.168.60.2" {
		t.Errorf("proxy does not follow the address: %+v", step)
	}
}

func TestRefusedRoles(t *testing.T) {
	c := sample(t)
	c.hardware = []hardware{{name: "em0"}, {name: "em1"}, {name: "em2"}, {name: "em3"}}
	for name, ch := range map[string]gatectl.NetChange{
		"management role": {Kind: gatectl.KindRoles, Interface: "em1", Roles: []string{"MGMT"}},
		"already there":   {Kind: gatectl.KindRoles, Interface: "em1", Roles: []string{"INT"}},
		"no role":         {Kind: gatectl.KindRoles, Interface: "em1"},
		"unknown card":    {Kind: gatectl.KindRoles, Interface: "em9", Roles: []string{"INT"}},
		"with a route":    {Kind: gatectl.KindGateway, Rdomain: 1, Gateway: "198.51.100.2", Roles: []string{"INT"}},
		"overlap":         {Kind: gatectl.KindAdd, Interface: "em3", Mode: "static", Address: "172.20.50.7/24", Roles: []string{"INT"}},
		"bad resolver":    {Kind: gatectl.KindRoles, Interface: "em1", Roles: []string{"EXT"}, Servers: []string{"127.0.0.1"}},
	} {
		if _, err := c.apply(ch); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	c.foreignCarp = true
	if _, err := c.apply(gatectl.NetChange{Kind: gatectl.KindRoles, Interface: "em1", Roles: []string{"EXT"}}); err == nil {
		t.Error("accepted in a cluster")
	}
}

func TestServiceTexts(t *testing.T) {
	const rc = "pkg_scripts=unbound_0 squid patchgate\nresolvd_flags=NO\nunbound_0_flags=-c /var/unbound/etc/unbound.0.conf\n"
	separate := rcSettings(rc, 1, "", []string{"squid"})
	for _, want := range []string{"pkg_scripts=unbound_0 unbound_1 squid patchgate\n", "\nsquid_rtable=1\n", "\nunbound_1_rtable=1\n", "\nunbound_1_flags=-c /var/unbound/etc/unbound.1.conf\n"} {
		if !strings.Contains(separate, want) {
			t.Errorf("without %q:\n%s", want, separate)
		}
	}
	if rcSettings(separate, 1, "", []string{"squid"}) != separate || rcSettings(separate+"ntpd_rtable=1\n", 0, "", []string{"squid"}) != rc {
		t.Error("not idempotent or not restored")
	}
	if got := roleFile("MGMT_IF=em0\nINT_IF=em0\nEXT_IF=em0\nADMIN_USER='a'\n", services{mgmt: "em0", internal: "em1", external: "em2", proxy: "carp0"}); got != "MGMT_IF=em0\nINT_IF=carp0\nEXT_IF=em2\nADMIN_USER='a'\n" {
		t.Errorf("roles:\n%s", got)
	}
}

func TestProxyListen(t *testing.T) {
	const plain = "# Proxy port\nhttp_port 10.0.0.5:3128\nshutdown_lifetime 3 seconds\n"
	moved, err := proxyListen(plain, []string{"172.20.50.1"}, serviceState{})
	if err != nil || moved != "# Proxy port\n"+gatectl.ListenMark+"\nhttp_port 172.20.50.1:3128\nshutdown_lifetime 3 seconds\n" {
		t.Fatalf("%v:\n%s", err, moved)
	}
	again, _ := proxyListen(moved, []string{"10.0.0.5"}, serviceState{})
	if strings.Count(again, gatectl.ListenMark) != 1 || !strings.Contains(again, "http_port 10.0.0.5:3128\n") {
		t.Errorf("way back:\n%s", again)
	}
	for _, same := range []string{moved, "http_port 3128\n", "acl a src 10.0.0.0/8\n"} {
		if got, err := proxyListen(same, []string{"172.20.50.1"}, serviceState{}); err != nil || got != same {
			t.Errorf("changed (%v):\n%s", err, got)
		}
	}
	if got, err := proxyListen(plain, nil, serviceState{}); err != nil || !strings.Contains(got, "http_port 3128\n") {
		t.Errorf("DHCP (%v):\n%s", err, got)
	}
	if _, err := proxyListen("http_port 10.0.0.5:3128 ssl-bump name=x\n", nil, serviceState{}); err == nil {
		t.Error("TLS inspection without an address")
	}
}

// TestWayBackOfServices: values the cards do not tell are restored.
func TestWayBackOfServices(t *testing.T) {
	const rc = "pkg_scripts=unbound_0 unbound_1 squid\nntpd_rtable=1\nsquid_rtable=1\n"
	home := rcSettings(rc, 0, "", []string{"squid"})
	if back := rcSettings(home, 1, rcValue(rc, "ntpd_rtable"), []string{"squid"}); rcValue(home, "ntpd_rtable") != "" || rcValue(back, "ntpd_rtable") != "1" {
		t.Errorf("ntpd_rtable not restored:\n%s", back)
	}
	const plain = "http_port 10.0.0.5:3128\n"
	dhcp, err := proxyListen(plain, nil, serviceState{})
	if err != nil {
		t.Fatal(err)
	}
	state := serviceState{Listen: listenOf(plain), ListenAfter: listenOf(dhcp)}
	if back, err := proxyListen(dhcp, []string{"10.0.0.5"}, state); err != nil || listenOf(back) != "10.0.0.5:3128" {
		t.Errorf("way back from DHCP (%v):\n%s", err, back)
	}
	// A port changed by the operator meanwhile stays.
	if back, _ := proxyListen("http_port 8080\n", []string{"10.0.0.5"}, state); listenOf(back) != "8080" {
		t.Errorf("changed port overwritten:\n%s", back)
	}
	// The restored bare port must not meet TLS inspection either.
	state = serviceState{Listen: "3128", ListenAfter: "10.0.0.5:3128"}
	if _, err := proxyListen("http_port 10.0.0.5:3128 ssl-bump name=x\n", []string{"10.0.0.5"}, state); err == nil {
		t.Error("TLS inspection without an address")
	}
}

// TestForeignLoopback: a loopback of the operator survives the removal of a
// card, and one in another routing domain stops the separation.
func TestForeignLoopback(t *testing.T) {
	c := single(t)
	c.files[loopbackFile] = file{Text: "inet 192.0.2.99/32\nup\n"}
	c, _ = change1(t, c, gatectl.NetChange{Kind: gatectl.KindAdd, Interface: "em1", Mode: "static", Address: "172.16.0.1/24"})
	c, _ = change1(t, c, gatectl.NetChange{Kind: gatectl.KindRemove, Interface: "em1"})
	if c.files[loopbackFile].Text != "inet 192.0.2.99/32\nup\n" {
		t.Error("loopback of the operator removed")
	}
	if _, err := c.apply(gatectl.NetChange{Kind: gatectl.KindAdd, Interface: "em1", Mode: "static", Address: "172.20.50.1/24",
		Roles: []string{"INT"}, Servers: []string{"192.0.2.53"}}); err == nil {
		t.Error("separation with a foreign loopback accepted")
	}
}

// TestSeparationNeedsResolvers: the services leave the management network
// only with the local resolver, and reused DNS servers are named.
func TestSeparationNeedsResolvers(t *testing.T) {
	add := gatectl.NetChange{Kind: gatectl.KindAdd, Interface: "em1", Mode: "static", Address: "172.20.50.1/24", Roles: []string{"INT"}}
	c := single(t)
	if _, err := c.apply(add); err == nil {
		t.Error("separation without DNS servers accepted")
	}
	c.resolvers = []string{"192.0.2.53"}
	if p, err := c.apply(add); err != nil || !strings.Contains(p.summary.String(), "192.0.2.53") {
		t.Errorf("reused servers not named: %q %v", p.summary, err)
	}
	c.localDNS = errors.New("DHCP")
	add.Servers = []string{"192.0.2.53"}
	if _, err := c.apply(add); err == nil {
		t.Error("separation without the local resolver accepted")
	}
}

// TestAddressGatewayAndRole: a new gateway counts together with the address.
func TestAddressGatewayAndRole(t *testing.T) {
	c := single(t)
	c, _ = change1(t, c, gatectl.NetChange{Kind: gatectl.KindAdd, Interface: "em1", Mode: "static", Address: "172.20.50.1/24",
		Roles: []string{"INT"}, Servers: []string{"192.0.2.53"}})
	next, _ := change1(t, c, gatectl.NetChange{Kind: gatectl.KindAddress, Interface: "em0", Mode: "static", Address: "10.9.0.5/24",
		Gateway: "10.9.0.1", Roles: []string{"INT"}})
	if gw, _ := next.gateway(0, inet); gw.String() != "10.9.0.1" || next.services().internal != "em0" {
		t.Errorf("gateway %s, services %+v", gw, next.services())
	}
	if _, err := c.apply(gatectl.NetChange{Kind: gatectl.KindAddress, Interface: "em0", Mode: "static", Address: "10.9.0.5/24",
		Roles: []string{"INT"}}); err == nil {
		t.Error("address without a reachable gateway accepted")
	}
}

func TestAgain(t *testing.T) {
	cmds := again([]step{groupCommand("em0", "group", "INT"),
		{args: routeArgs("add", routeKey{1, inet, "default"}, netip.MustParseAddr("192.0.2.1"))}})
	if len(cmds) != 3 || !cmds[0].optional || !cmds[1].optional || cmds[2].optional ||
		strings.Join(cmds[1].args, " ") != "/sbin/route -T 1 -qn delete -inet default" {
		t.Errorf("%+v", cmds)
	}
}
