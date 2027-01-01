package netcfg

import (
	"maps"
	"strings"
	"testing"

	"github.com/fromix-de/libgate/gatectl"
)

// sample is a gateOS system as written by gateos-config: management in
// routing domain 0, internal and external network in routing domain 1.
func sample(t *testing.T) *config {
	t.Helper()
	c, err := parse(map[string]file{
		"/etc/hostname.em0": {Text: "# Written by gateos-config at the installation; changes are kept.\ngroup MGMT\ninet 10.0.0.5/24\nup\n# local note\n"},
		"/etc/hostname.em1": {Text: "rdomain 1\ngroup INT\ninet 172.20.50.1/24\nup\n!route -T 1 -qn add -inet 172.16.0.0/16 172.20.50.254\n"},
		"/etc/hostname.em2": {Text: "rdomain 1\ngroup EXT\ninet 198.51.100.10/24\nup\n!route -T 1 -qn add -inet default 198.51.100.1\n"},
		"/etc/mygate":       {Text: "# gateway\n10.0.0.1\n"},
	})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestParseState(t *testing.T) {
	c := sample(t)
	s := c.state(func(string) []string { return nil })
	if len(s.Interfaces) != 3 || !s.Interfaces[0].Editable || s.Interfaces[0].Address != "10.0.0.5/24" {
		t.Fatalf("interfaces %+v", s.Interfaces)
	}
	if len(s.Gateways) != 2 || s.Gateways[0].Address != "10.0.0.1" || s.Gateways[1].Address != "198.51.100.1" {
		t.Fatalf("gateways %+v", s.Gateways)
	}
	if len(s.Routes) != 1 || s.Routes[0].Destination != "172.16.0.0/16" || s.Routes[0].Interface != "em1" {
		t.Fatalf("routes %+v", s.Routes)
	}
	if s.Revision == "" {
		t.Fatal("no revision")
	}
}

func TestAddressKeepsOtherLines(t *testing.T) {
	c := sample(t)
	p, err := c.apply(gatectl.NetChange{Kind: gatectl.KindAddress, Interface: "em0", Mode: "static", Address: "10.0.0.6/24"})
	if err != nil {
		t.Fatal(err)
	}
	want := "# Written by gateos-config at the installation; changes are kept.\ngroup MGMT\ninet 10.0.0.6/24\nup\n# local note\n"
	if len(p.files) != 1 || p.files["/etc/hostname.em0"] != want || !p.mgmt {
		t.Fatalf("plan %+v", p)
	}
}

func TestAddressNeedsReachableGateway(t *testing.T) {
	c := sample(t)
	ch := gatectl.NetChange{Kind: gatectl.KindAddress, Interface: "em0", Mode: "static", Address: "10.9.0.5/24"}
	if _, err := c.apply(ch); err == nil {
		t.Fatal("gateway 10.0.0.1 would be unreachable")
	}
	ch.Gateway = "10.9.0.1"
	p, err := c.apply(ch)
	if err != nil {
		t.Fatal(err)
	}
	if p.files["/etc/mygate"] != "# gateway\n10.9.0.1\n" || !strings.Contains(p.files["/etc/hostname.em0"], "inet 10.9.0.5/24") {
		t.Fatalf("plan %+v", p.files)
	}
}

func TestAddressRefusesRouteOutsideNetwork(t *testing.T) {
	c := sample(t)
	_, err := c.apply(gatectl.NetChange{Kind: gatectl.KindAddress, Interface: "em1", Mode: "static", Address: "192.168.60.1/24"})
	if err == nil {
		t.Fatal("route over 172.20.50.254 must block the change")
	}
}

func TestAddressRejectsInvalid(t *testing.T) {
	c := sample(t)
	for _, a := range []string{"10.0.0.0/24", "10.0.0.255/24", "224.0.0.1/24", "fe80::1/64", "10.0.0.5", "198.51.100.20/24"} {
		if _, err := c.apply(gatectl.NetChange{Kind: gatectl.KindAddress, Interface: "em1", Mode: "static", Address: a}); err == nil {
			t.Errorf("%s accepted", a)
		}
	}
}

func TestGatewayServiceDomain(t *testing.T) {
	c := sample(t)
	p, err := c.apply(gatectl.NetChange{Kind: gatectl.KindGateway, Rdomain: 1, Gateway: "198.51.100.2"})
	if err != nil {
		t.Fatal(err)
	}
	if p.mgmt || !strings.HasSuffix(p.files["/etc/hostname.em2"], "up\n!route -T 1 -qn add -inet default 198.51.100.2\n") {
		t.Fatalf("plan %+v", p)
	}
	if _, err = c.apply(gatectl.NetChange{Kind: gatectl.KindGateway, Rdomain: 1, Gateway: "10.0.0.1"}); err == nil {
		t.Fatal("gateway outside the routing domain accepted")
	}
}

func TestGatewayRemoveDeletesEmptyMygate(t *testing.T) {
	c, err := parse(map[string]file{
		"/etc/hostname.em0": {Text: "inet 10.0.0.5/24\nup\n"},
		"/etc/mygate":       {Text: "10.0.0.1\n"},
	})
	if err != nil {
		t.Fatal(err)
	}
	p, err := c.apply(gatectl.NetChange{Kind: gatectl.KindGateway, Rdomain: 0})
	if err != nil {
		t.Fatal(err)
	}
	if text, ok := p.files["/etc/mygate"]; !ok || text != "" || !p.mgmt {
		t.Fatalf("plan %+v", p)
	}
}

// TestGatewayWithDHCPElsewhere: netstart(8) skips an address in mygate as
// soon as any interface uses DHCP, so the gateway becomes a command.
func TestGatewayWithDHCPElsewhere(t *testing.T) {
	c := sample(t)
	p, err := c.apply(gatectl.NetChange{Kind: gatectl.KindGateway, Rdomain: 1},
		gatectl.NetChange{Kind: gatectl.KindAddress, Interface: "em2", Mode: "dhcp"})
	if err != nil {
		t.Fatal(err)
	}
	command := "# gateway\n!route -qn add -inet default 10.0.0.1\n"
	if p.files[mygate] != command {
		t.Fatalf("mygate %q", p.files[mygate])
	}
	files := maps.Clone(c.files)
	files[mygate] = file{Text: command}
	files["/etc/hostname.em2"] = file{Text: p.files["/etc/hostname.em2"]}
	if c, err = parse(files); err != nil || c.gates[inet].address.String() != "10.0.0.1" {
		t.Fatalf("gateway %v, %v", c.gates[inet].address, err)
	}
	p, err = c.apply(gatectl.NetChange{Kind: gatectl.KindGateway, Rdomain: 0, Gateway: "10.0.0.2"})
	if err != nil || p.files[mygate] != "# gateway\n!route -qn add -inet default 10.0.0.2\n" {
		t.Fatalf("mygate %q, %v", p.files[mygate], err)
	}
}

func TestRoutes(t *testing.T) {
	c := sample(t)
	p, err := c.apply(gatectl.NetChange{Kind: gatectl.KindRouteAdd, Rdomain: 1, Destination: "10.20.0.7/16", Gateway: "172.20.50.253"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(p.files["/etc/hostname.em1"], "!route -T 1 -qn add -inet 10.20.0.0/16 172.20.50.253\n") {
		t.Fatalf("plan %+v", p.files)
	}
	p, err = c.apply(gatectl.NetChange{Kind: gatectl.KindRouteDelete, Rdomain: 1, Destination: "172.16.0.0/16"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(p.files["/etc/hostname.em1"], "172.16.0.0") || !strings.Contains(p.files["/etc/hostname.em1"], "inet 172.20.50.1/24") {
		t.Fatalf("plan %+v", p.files)
	}
	if _, err = c.apply(gatectl.NetChange{Kind: gatectl.KindRouteAdd, Rdomain: 1, Destination: "172.16.0.0/16", Gateway: "172.20.50.2"}); err == nil {
		t.Fatal("duplicate route accepted")
	}
}

// TestDefaultRoute: 0.0.0.0/0 is the default gateway in the changes of the
// routes, in mygate and in hostname.if.
func TestDefaultRoute(t *testing.T) {
	c := sample(t)
	for rdomain := range 2 {
		old, _ := c.gateway(rdomain, inet)
		if !old.IsValid() {
			t.Fatalf("sample without default gateway in rdomain %d", rdomain)
		}
		change := gatectl.NetChange{Rdomain: rdomain, Destination: gatectl.DefaultRoute, Gateway: old.Prev().String()}
		change.Kind = gatectl.KindRouteAdd
		if _, err := c.apply(change); err == nil {
			t.Errorf("rdomain %d: second default route accepted", rdomain)
		}
		for _, kind := range []string{gatectl.KindRouteSet, gatectl.KindRouteDelete} {
			change.Kind = kind
			p, err := c.apply(change)
			if err != nil {
				t.Fatalf("rdomain %d, %s: %v", rdomain, kind, err)
			}
			native := gatectl.NetChange{Kind: gatectl.KindGateway, Rdomain: rdomain}
			if kind == gatectl.KindRouteSet {
				native.Gateway = change.Gateway
			}
			want, err := c.apply(native)
			if err != nil || !maps.Equal(p.files, want.files) || p.mgmt != (rdomain == 0) {
				t.Errorf("rdomain %d, %s: %+v, want %+v (%v)", rdomain, kind, p, want, err)
			}
		}
	}
}

func TestRouteSet(t *testing.T) {
	c := sample(t)
	change := gatectl.NetChange{Kind: gatectl.KindRouteSet, Rdomain: 1, Destination: "172.16.0.0/16", Gateway: "172.20.50.77"}
	p, err := c.apply(change)
	if err != nil {
		t.Fatal(err)
	}
	if text := p.files["/etc/hostname.em1"]; strings.Count(text, "172.16.0.0/16") != 1 || !strings.Contains(text, "172.16.0.0/16 172.20.50.77\n") {
		t.Fatalf("plan %+v", p.files)
	}
	change.Destination = "172.17.0.0/16"
	if _, err = c.apply(change); err == nil {
		t.Error("gateway of a missing route changed")
	}
}

func TestManualAndClusterNotEditable(t *testing.T) {
	c, err := parse(map[string]file{
		"/etc/hostname.em0": {Text: "inet 10.0.0.5 255.255.255.0\nup\n"},
		"/etc/hostname.em1": {Text: "inet 10.1.0.5/24\n!ifconfig em1 mtu 9000\n"},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"em0", "em1"} {
		if _, err := c.apply(gatectl.NetChange{Kind: gatectl.KindAddress, Interface: name, Mode: "dhcp"}); err == nil {
			t.Errorf("%s editable", name)
		}
	}
	c, err = parse(map[string]file{
		"/etc/hostname.em0":   {Text: "inet 10.0.0.5/24\n"},
		"/etc/hostname.carp0": {Text: "carpdev em0\n"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = c.apply(gatectl.NetChange{Kind: gatectl.KindAddress, Interface: "em0", Mode: "dhcp"}); err == nil {
		t.Fatal("cluster editable")
	}
}

func TestCommandsRestartAndRoutes(t *testing.T) {
	before := sample(t)
	p, err := before.apply(gatectl.NetChange{Kind: gatectl.KindAddress, Interface: "em0", Mode: "static", Address: "10.9.0.5/24", Gateway: "10.9.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]file{}
	maps.Copy(files, before.files)
	for k, v := range p.files {
		files[k] = file{Text: v}
	}
	after, err := parse(files)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, c := range commands(before, after) {
		got = append(got, strings.Join(c.args, " "))
	}
	want := []string{
		"/sbin/route -qn delete -inet default",
		"/sbin/ifconfig em0 -inet",
		"/bin/sh /etc/netstart em0",
		"/sbin/route -qn delete -inet default",
		"/sbin/route -qn add -inet default 10.9.0.1",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("commands\n%s", strings.Join(got, "\n"))
	}
}
