package netcfg

import (
	"slices"
	"strings"
	"testing"

	"github.com/fromix-de/libgate/gatectl"
)

func address6(card, address string) gatectl.NetChange {
	return gatectl.NetChange{Kind: gatectl.KindAddress6, Interface: card, Address: address}
}

// dual is the sample with IPv6 on every card and both default gateways.
func dual(t *testing.T) *config {
	t.Helper()
	c := sample(t)
	p, err := c.apply(address6("em0", "fd00:a::5/64"), address6("em1", "fd00:b::1/64"), address6("em2", "2001:db8:c::10/64"),
		gatectl.NetChange{Kind: gatectl.KindRouteAdd, Destination: gatectl.DefaultRoute6, Gateway: "fd00:a::1"},
		gatectl.NetChange{Kind: gatectl.KindRouteAdd, Rdomain: 1, Destination: gatectl.DefaultRoute6, Gateway: "fe80::1%em2"},
		gatectl.NetChange{Kind: gatectl.KindRouteAdd, Rdomain: 1, Destination: "fd00:b:1::/48", Gateway: "fd00:b::fe"})
	if err != nil {
		t.Fatal(err)
	}
	if !p.mgmt {
		t.Error("the management address changes without a confirmation")
	}
	return after(t, c, p)
}

func TestIPv6BesideIPv4(t *testing.T) {
	c := dual(t)
	for path, want := range map[string]string{
		"/etc/hostname.em0": "# Written by gateos-config at the installation; changes are kept.\ngroup MGMT\ninet 10.0.0.5/24\ninet6 fd00:a::5/64\nup\n# local note\n",
		"/etc/hostname.em1": "rdomain 1\ngroup INT\ninet 172.20.50.1/24\ninet6 fd00:b::1/64\nup\n!route -T 1 -qn add -inet 172.16.0.0/16 172.20.50.254\n!route -T 1 -qn add -inet6 fd00:b:1::/48 fd00:b::fe\n",
		"/etc/hostname.em2": "rdomain 1\ngroup EXT\ninet 198.51.100.10/24\ninet6 2001:db8:c::10/64\nup\n!route -T 1 -qn add -inet default 198.51.100.1\n!route -T 1 -qn add -inet6 default fe80::1%em2\n",
		"/etc/mygate":       "# gateway\n10.0.0.1\nfd00:a::1\n",
	} {
		if got := c.files[path].Text; got != want {
			t.Errorf("%s:\n%s", path, got)
		}
	}
	s := c.state(func(string) []string { return nil })
	if s.Interfaces[0].Address6 != "fd00:a::5/64" || s.Interfaces[0].Address != "10.0.0.5/24" || !s.Interfaces[0].Editable || len(s.Gateways) != 4 ||
		!s.Gateways[3].IPv6 || s.Gateways[3].Address != "fe80::1%em2" || len(s.Routes) != 2 {
		t.Errorf("state %+v", s)
	}
	if got := c.services().addresses(); !slices.Equal(got, []string{"172.20.50.1", "fd00:b::1"}) {
		t.Errorf("services %v", got)
	}
}

// TestIPv6WayBack: without the addresses the files are as before.
func TestIPv6WayBack(t *testing.T) {
	c := dual(t)
	p, err := c.apply(address6("em0", ""), address6("em1", ""), address6("em2", ""),
		gatectl.NetChange{Kind: gatectl.KindGateway, Destination: gatectl.DefaultRoute6},
		gatectl.NetChange{Kind: gatectl.KindRouteDelete, Rdomain: 1, Destination: gatectl.DefaultRoute6},
		gatectl.NetChange{Kind: gatectl.KindRouteDelete, Rdomain: 1, Destination: "fd00:b:1::/48"})
	if err != nil {
		t.Fatal(err)
	}
	old := sample(t)
	for path, f := range after(t, c, p).files {
		if f.Text != old.files[path].Text {
			t.Errorf("%s:\n%s", path, f.Text)
		}
	}
}

func TestIPv6Refused(t *testing.T) {
	c := dual(t)
	route := func(kind string, rdomain int, destination, gateway string) gatectl.NetChange {
		return gatectl.NetChange{Kind: kind, Rdomain: rdomain, Destination: destination, Gateway: gateway}
	}
	for name, ch := range map[string]gatectl.NetChange{
		"IPv4":                  address6("em0", "10.0.0.9/24"),
		"link-local":            address6("em0", "fe80::5/64"),
		"multicast":             address6("em0", "ff02::5/64"),
		"loopback":              address6("em0", "::1/64"),
		"mapped":                address6("em0", "::ffff:10.0.0.9/120"),
		"no prefix":             address6("em0", "fd00:a::9"),
		"network":               address6("em0", "fd00:a::/64"),
		"short prefix":          address6("em0", "fd00:a::9/48"),
		"other card's network":  address6("em1", "2001:db8:c::11/64"),
		"gateway unreachable":   address6("em0", "fd00:d::5/64"),
		"gateway without card":  address6("em2", ""),
		"in the IPv4 field":     {Kind: gatectl.KindAddress, Interface: "em0", Mode: "static", Address: "fd00:a::9/64"},
		"second default":        route(gatectl.KindRouteAdd, 1, gatectl.DefaultRoute6, "2001:db8:c::1"),
		"gateway of IPv4":       route(gatectl.KindRouteAdd, 1, "fd00:e::/64", "172.20.50.2"),
		"gateway of IPv6":       route(gatectl.KindRouteAdd, 1, "192.0.2.0/24", "fd00:b::2"),
		"foreign zone":          route(gatectl.KindRouteAdd, 1, "fd00:e::/64", "fe80::2%em0"),
		"link-local, no zone":   route(gatectl.KindRouteAdd, 1, "fd00:e::/64", "fe80::2"),
		"zone with other words": route(gatectl.KindRouteAdd, 1, "fd00:e::/64", "fe80::2%em1 up"),
		"far gateway":           route(gatectl.KindRouteAdd, 1, "fd00:e::/64", "fd00:f::1"),
	} {
		if _, err := c.apply(ch); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

// TestIPv6Commands: the old addresses go, the card starts once, routes of
// both protocols come back and the services wait for the new address.
func TestIPv6Commands(t *testing.T) {
	c := dual(t)
	p, err := c.apply(address6("em0", "fd00:a::6/64"))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	settled := false
	for _, s := range commands(c, after(t, c, p)) {
		got, settled = append(got, strings.Join(s.args, " ")), settled || s.settle
	}
	all := strings.Join(got, "\n")
	for _, want := range []string{"/sbin/ifconfig em0 -inet\n/sbin/ifconfig em0 -inet6\n", "/bin/sh /etc/netstart em0",
		"/sbin/route -qn add -inet default 10.0.0.1", "/sbin/route -qn add -inet6 default fd00:a::1"} {
		if !strings.Contains(all, want) {
			t.Errorf("%q is missing:\n%s", want, all)
		}
	}
	if !settled || strings.Contains(all, "em1") {
		t.Errorf("settled %v:\n%s", settled, all)
	}
	// Without IPv6 nothing touches it.
	old := sample(t)
	if p, err = old.apply(gatectl.NetChange{Kind: gatectl.KindAddress, Interface: "em0", Mode: "static", Address: "10.0.0.6/24"}); err != nil {
		t.Fatal(err)
	}
	for _, s := range commands(old, after(t, old, p)) {
		if s.settle || strings.Contains(strings.Join(s.args, " "), "inet6") {
			t.Errorf("step %+v", s)
		}
	}
}

func TestIPv6BesideDHCP(t *testing.T) {
	c := sample(t)
	p, err := c.apply(gatectl.NetChange{Kind: gatectl.KindGateway}, gatectl.NetChange{Kind: gatectl.KindAddress, Interface: "em0", Mode: "dhcp"},
		address6("em0", "fd00:a::5/64"), gatectl.NetChange{Kind: gatectl.KindGateway, Gateway: "fd00:a::1"})
	if err != nil {
		t.Fatal(err)
	}
	if got := p.files["/etc/hostname.em0"]; !strings.Contains(got, "inet autoconf\ninet6 fd00:a::5/64\nup\n") || p.files[mygate] != "fd00:a::1\n" {
		t.Errorf("files %q", p.files)
	}
}

func TestShareIPv6(t *testing.T) {
	both := func(four, six string) Addresses {
		a := v4(four)
		a.V6 = v4(six).V4
		return a
	}
	c := divided(t)
	p, err := c.apply(address6("em1", "fd00:b::1/64"))
	if err != nil {
		t.Fatal(err)
	}
	c = after(t, c, p)
	want := shareServices()
	if _, err := c.share(want); err == nil {
		t.Error("the card loses its IPv6 address silently")
	}
	want.Own["em1"] = both("172.20.50.2/24", "fd00:b::2/64")
	next, p := shareWith(t, c, want)
	if got := next.services().addresses(); !slices.Equal(got, []string{"172.20.50.1"}) {
		t.Errorf("services on a card's own address: %v", got)
	}
	want.Shares[0].Address = both("172.20.50.1/24", "fd00:b::1/64")
	next, p = shareWith(t, c, want)
	if got := p.files["/etc/hostname.carp0"]; !strings.HasSuffix(got, "\ninet 172.20.50.1/24\ninet6 fd00:b::1/64\nup\n") {
		t.Errorf("carp0:\n%s", got)
	}
	if s := next.shares(); len(s) != 1 || s[0].Address != want.Shares[0].Address || s[0].Own != want.Own["em1"] {
		t.Errorf("shares %+v", s)
	}
	if got := next.services().addresses(); !slices.Equal(got, []string{"172.20.50.1", "fd00:b::1"}) {
		t.Errorf("services %v", got)
	}
	for _, a := range []string{"", "fd00:b::1/64", "fd00:c::2/64"} {
		if _, err := next.apply(address6("em1", a)); err == nil {
			t.Errorf("address %q accepted beside the shared one", a)
		}
	}
}

func TestProxyListenIPv6(t *testing.T) {
	const plain = "http_port 10.0.0.5:3128 ssl-bump name=x\nshutdown_lifetime 3 seconds\n"
	both, err := proxyListen(plain, []string{"10.0.0.5", "fd00:a::5"}, serviceState{})
	if err != nil || both != gatectl.ListenMark+"\nhttp_port 10.0.0.5:3128 ssl-bump name=x\nhttp_port [fd00:a::5]:3128 ssl-bump name=x\nshutdown_lifetime 3 seconds\n" {
		t.Fatalf("%v:\n%s", err, both)
	}
	if again, err := proxyListen(both, []string{"10.0.0.5", "fd00:a::5"}, serviceState{}); err != nil || again != both {
		t.Errorf("%v:\n%s", err, again)
	}
	state := serviceState{Listen: listenOf(plain), ListenAfter: listenOf(both)}
	if back, err := proxyListen(both, []string{"10.0.0.5"}, state); err != nil || back != gatectl.ListenMark+"\n"+plain {
		t.Errorf("way back (%v):\n%s", err, back)
	}
}

func TestParseDuplicates(t *testing.T) {
	const list = "em0: flags=8843<UP> mtu 1500\n\tinet6 fe80::1%em0 prefixlen 64 scopeid 0x1\n\tinet6 fd00:a::5 prefixlen 64 duplicated\n"
	if got := parseDuplicates(list); !slices.Equal(got, []string{"fd00:a::5"}) {
		t.Errorf("duplicates %v", got)
	}
}
