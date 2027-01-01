package netcfg

import (
	"maps"
	"strings"
	"testing"

	"github.com/fromix-de/gateos/internal/ctl/dns"
	"github.com/fromix-de/libgate/gatectl"
)

const ifconfigSample = `lo0: flags=2008049<UP,LOOPBACK,RUNNING,MULTICAST,LRO> mtu 32768
	index 6 priority 0 llprio 3
	inet 127.0.0.1 netmask 0xff000000
em0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> mtu 1500
	lladdr 00:00:5e:00:53:01
	status: active
em3: flags=8802<BROADCAST,SIMPLEX,MULTICAST> mtu 1500
	lladdr 00:00:5e:00:53:04
	status: no carrier
enc0: flags=0<>
	status: active
pflog0: flags=141<UP,RUNNING,PROMISC> mtu 33136
`

func withHardware(t *testing.T) *config {
	c := sample(t)
	c.hardware = parseHardware(ifconfigSample, "carp lo pflog vlan\n")
	return c
}

func after(t *testing.T, c *config, p plan) *config {
	t.Helper()
	files := map[string]file{}
	maps.Copy(files, c.files)
	for path, text := range p.files {
		if text == "" {
			delete(files, path)
		} else {
			files[path] = file{Text: text}
		}
	}
	n, err := parse(files)
	if err != nil {
		t.Fatal(err)
	}
	n.hardware = c.hardware
	return n
}

func programs(before, after *config) string {
	var out []string
	for _, c := range commands(before, after) {
		out = append(out, strings.Join(c.args, " "))
	}
	return strings.Join(out, "\n")
}

func TestHardware(t *testing.T) {
	c := withHardware(t)
	if len(c.hardware) != 2 || c.hardware[0].link != "active" || c.hardware[1].link != "" || c.hardware[1].mac != "00:00:5e:00:53:04" {
		t.Fatalf("%+v", c.hardware)
	}
	s := c.state(func(string) []string { return nil })
	last := s.Interfaces[len(s.Interfaces)-1]
	if len(s.Interfaces) != 4 || last.Name != "em3" || last.Mode != gatectl.ModeUnused || !last.Editable {
		t.Fatalf("%+v", s.Interfaces)
	}
}

// A new card leaves the default route of its domain alone: deleting it would
// cut connections, and netstart(8) adds it itself.
func TestAddCardKeepsDefaultRoute(t *testing.T) {
	c := withHardware(t)
	p, err := c.apply(gatectl.NetChange{Kind: gatectl.KindAdd, Interface: "em3", Mode: "static", Address: "192.168.70.1/24"})
	if err != nil {
		t.Fatal(err)
	}
	if got := programs(c, after(t, c, p)); strings.Contains(got, "/sbin/route") || !strings.Contains(got, "/etc/netstart em3") {
		t.Fatal(got)
	}
}

func TestAddAndRemoveCard(t *testing.T) {
	c := withHardware(t)
	add := gatectl.NetChange{Kind: gatectl.KindAdd, Interface: "em3", Rdomain: 1, Mode: "static", Address: "192.168.70.1/24"}
	p, err := c.apply(add)
	if err != nil {
		t.Fatal(err)
	}
	if got := p.files["/etc/hostname.em3"]; got != "rdomain 1\ninet 192.168.70.1/24\nup\n" || p.mgmt || len(p.files) != 1 {
		t.Fatalf("%q %+v", got, p)
	}
	n := after(t, c, p)
	if got := programs(c, n); !strings.Contains(got, "/bin/sh /etc/netstart em3") {
		t.Fatalf("activation\n%s", got)
	}
	// The way back, also used by a rollback, leaves no address behind.
	remove, err := n.apply(gatectl.NetChange{Kind: gatectl.KindRemove, Interface: "em3"})
	if err != nil {
		t.Fatal(err)
	}
	if text, ok := remove.files["/etc/hostname.em3"]; !ok || text != "" {
		t.Fatalf("file not removed: %+v", remove.files)
	}
	if got := programs(n, after(t, n, remove)); got != "/sbin/ifconfig em3 -inet\n/sbin/ifconfig em3 down\n/sbin/ifconfig em3 rdomain 0" {
		t.Fatalf("removal\n%s", got)
	}
	add.Rdomain, add.Address = 0, "10.1.0.5/24"
	if p, err = c.apply(add); err != nil || !p.mgmt {
		t.Fatalf("routing domain 0 needs a confirmation: %+v %v", p, err)
	}
}

// The card between the nodes of a pair has a fixed link-local network.
func TestAddPairLink(t *testing.T) {
	for _, address := range []string{"169.254.7.1/30", "169.254.7.2/30"} {
		c := withHardware(t)
		if p, err := c.apply(gatectl.NetChange{Kind: gatectl.KindAdd, Interface: "em3", Mode: "static", Address: address}); err != nil || p.mgmt {
			t.Errorf("%s: confirmation %v, %v", address, p.mgmt, err)
		}
	}
}

func TestAddAndRemoveCardRefused(t *testing.T) {
	c := withHardware(t)
	add := func(name string, rdomain int, mode, address string) gatectl.NetChange {
		return gatectl.NetChange{Kind: gatectl.KindAdd, Interface: name, Rdomain: rdomain, Mode: mode, Address: address}
	}
	for name, ch := range map[string]gatectl.NetChange{
		"in use":         add("em0", 0, "static", "10.1.0.5/24"),
		"missing card":   add("em9", 1, "static", "192.168.70.1/24"),
		"software":       add("enc0", 1, "static", "192.168.70.1/24"),
		"path":           add("../em3", 1, "static", "192.168.70.1/24"),
		"unused domain":  add("em3", 2, "static", "192.168.70.1/24"),
		"overlap":        add("em3", 1, "static", "172.20.50.9/25"),
		"second gateway": add("em3", 1, "dhcp", ""),
		"injection":      add("em3", 1, "static", "192.168.70.1/24\n!sh"),
		"no address":     add("em3", 1, "static", ""),
		"link-local":     add("em3", 0, "static", "169.254.8.1/30"),
		"wider link":     add("em3", 0, "static", "169.254.7.1/24"),
		"role":           {Kind: gatectl.KindRemove, Interface: "em1"},
		"not set up":     {Kind: gatectl.KindRemove, Interface: "em3"},
	} {
		if p, err := c.apply(ch); err == nil {
			t.Errorf("%s accepted: %+v", name, p)
		}
	}
	c.foreignCarp = true
	if _, err := c.apply(add("em3", 1, "static", "192.168.70.1/24")); err == nil {
		t.Error("cluster accepted")
	}
}

// TestExchangeNetworks: both old addresses are gone before a card gets the
// one of the other.
func TestExchangeNetworks(t *testing.T) {
	c := withHardware(t)
	a, _ := c.card("em1")
	b, _ := c.card("em2")
	p, err := c.apply(gatectl.NetChange{Kind: gatectl.KindAddress, Interface: "em1", Mode: "static", Address: b.prefix.String()},
		gatectl.NetChange{Kind: gatectl.KindAddress, Interface: "em2", Mode: "static", Address: a.prefix.String()})
	if err != nil {
		t.Fatal(err)
	}
	got := programs(c, after(t, c, p))
	last := max(strings.Index(got, "em1 -inet"), strings.Index(got, "em2 -inet"))
	if first := strings.Index(got, "netstart"); last < 0 || first < last {
		t.Error(got)
	}
}

// TestServersWithRole: DNS servers given with a role are set also when the
// services have their routing domain already.
func TestServersWithRole(t *testing.T) {
	profile, err := dns.ServiceProfile([]string{"198.51.100.53"})
	if err != nil {
		t.Fatal(err)
	}
	sample := withHardware(t)
	files := maps.Clone(sample.files)
	files[dns.ServiceFile] = file{Text: profile}
	c, err := parse(files)
	if err != nil {
		t.Fatal(err)
	}
	c.hardware = sample.hardware
	p, err := c.apply(gatectl.NetChange{Kind: gatectl.KindAdd, Interface: "em3", Mode: "static", Address: "192.168.70.1/24",
		Roles: []string{roleEXT}, Servers: []string{"192.0.2.77"}})
	if err != nil || !strings.Contains(p.files[dns.ServiceFile], "192.0.2.77") {
		t.Fatalf("%v %v", err, p.files)
	}
}
