package netcfg

import (
	"slices"
	"strings"
	"testing"

	"github.com/fromix-de/libgate/gatectl"
)

const aggrSample = `em3: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> mtu 1500
	lladdr 00:00:5e:00:53:04
	trunk: trunkdev aggr0
	status: active
aggr0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> mtu 1500
	lladdr 00:00:5e:00:53:04
	trunk: trunkproto lacp
		em3 lacp actor system pri 0x8000 mac 00:00:5e:00:53:04, key 0xb, port pri 0x8000 number 0x4
		em3 port active,collecting,distributing
		em4 lacp actor system pri 0x8000 mac 00:00:5e:00:53:04, key 0xb, port pri 0x8000 number 0x5
		em4 port active
	groups: aggr
	status: active
`

// spare is the sample with three unused network cards.
func spare(t *testing.T) *config {
	c := sample(t)
	for i, name := range []string{"em0", "em1", "em2", "em3", "em4", "em5"} {
		c.hardware = append(c.hardware, hardware{name: name, mac: "00:00:5e:00:53:0" + string(rune('1'+i)), link: "active"})
	}
	c.links = map[string]hardware{}
	for _, h := range parseInterfaces(aggrSample) {
		c.links[h.name] = h
	}
	return c
}

func bundle(ports ...string) gatectl.NetChange {
	return gatectl.NetChange{Kind: gatectl.KindBundle, Interface: "aggr0", Ports: ports}
}

func vlan(name, parent string) gatectl.NetChange {
	return gatectl.NetChange{Kind: gatectl.KindVLAN, Interface: name, Parent: parent}
}

func index(t *testing.T, text string, parts ...string) {
	t.Helper()
	last := -1
	for _, p := range parts {
		at := strings.Index(text, p)
		if at <= last {
			t.Fatalf("%q missing or too early in\n%s", p, text)
		}
		last = at
	}
}

// TestBundleWithVLAN creates a link aggregation with a VLAN on it that takes
// over INT, all in one step and in any order.
func TestBundleWithVLAN(t *testing.T) {
	c := spare(t)
	next, p := together(t, c,
		gatectl.NetChange{Kind: gatectl.KindAddress, Interface: "vlan30", Mode: "static", Address: "192.168.30.1/24", Roles: []string{"INT"}},
		vlan("vlan30", "aggr0"), bundle("em3", "em4"))
	for path, want := range map[string]string{
		"/etc/hostname.em3":    "# Written by gatectl.\nup\n",
		"/etc/hostname.em4":    "# Written by gatectl.\nup\n",
		"/etc/hostname.aggr0":  "# Written by gatectl.\nlladdr 00:00:5e:00:53:04\ntrunkport em3\ntrunkport em4\nup\n",
		"/etc/hostname.vlan30": "# Written by gatectl.\nrdomain 1\ngroup INT\nparent aggr0 vnetid 30\ninet 192.168.30.1/24\nup\n",
	} {
		if next.files[path].Text != want {
			t.Errorf("%s:\n%s", path, next.files[path].Text)
		}
	}
	if next.services().internal != "vlan30" || p.mgmt != true {
		t.Errorf("%+v", next.services())
	}
	got := programs(c, next)
	index(t, got, "netstart em3", "netstart em4", "netstart aggr0", "netstart vlan30")
	if strings.Contains(got, "ifconfig aggr0 -inet") || strings.Contains(got, "ifconfig vlan30 -inet") {
		t.Errorf("interfaces that do not exist yet:\n%s", got)
	}
	// The way back removes them from the top down.
	back := programs(next, c)
	index(t, back, "ifconfig vlan30 destroy", "ifconfig aggr0 destroy", "ifconfig em3 down")
	if strings.Contains(back, "netstart aggr0") || strings.Contains(back, "trunkport") {
		t.Error(back)
	}

	next.links = c.links
	s := next.state(func(string) []string { return nil })
	by := map[string]gatectl.Interface{}
	for _, i := range s.Interfaces {
		by[i.Name] = i
	}
	if a := by["aggr0"]; !slices.Equal(a.Ports, []string{"em3", "em4"}) || !slices.Equal(a.PortsDown, []string{"em4"}) || a.Link != "active" || !a.Editable {
		t.Errorf("%+v", a)
	}
	if m := by["em3"]; m.Bundle != "aggr0" || m.Editable || by["vlan30"].Parent != "aggr0" {
		t.Errorf("%+v", m)
	}
}

func TestBundlePorts(t *testing.T) {
	first, _ := together(t, spare(t), bundle("em3", "em4"))
	next, p := together(t, first, bundle("em3", "em5"))
	if got := programs(first, next); !strings.Contains(got, "aggr0 -trunkport em4") || strings.Contains(got, "netstart aggr0") {
		t.Error(got)
	} else {
		index(t, got, "aggr0 -trunkport em4", "em4 down", "netstart em5", "aggr0 trunkport em5")
	}
	if _, ok := p.files["/etc/hostname.em4"]; !ok || next.files["/etc/hostname.aggr0"].Text != "# Written by gatectl.\nlladdr 00:00:5e:00:53:04\ntrunkport em3\ntrunkport em5\nup\n" {
		t.Errorf("%+v", p.files)
	}
	// Deleted, its network cards are free again.
	gone, _ := together(t, next, gatectl.NetChange{Kind: gatectl.KindRemove, Interface: "aggr0"})
	if len(gone.files) != len(spare(t).files) {
		t.Errorf("%v", gone.files)
	}
}

func TestVLANReleasesCard(t *testing.T) {
	c := spare(t)
	next, _ := together(t, c, vlan("vlan5", "em3"), vlan("vlan6", "em3"))
	if next.files["/etc/hostname.em3"].Text != "# Written by gatectl.\nup\n" {
		t.Fatal(next.files)
	}
	one, _ := together(t, next, gatectl.NetChange{Kind: gatectl.KindRemove, Interface: "vlan5"})
	if _, ok := one.card("em3"); !ok {
		t.Error("the card below the other VLAN is gone")
	}
	none, _ := together(t, next, gatectl.NetChange{Kind: gatectl.KindRemove, Interface: "vlan5"}, gatectl.NetChange{Kind: gatectl.KindRemove, Interface: "vlan6"})
	if _, ok := none.card("em3"); ok {
		t.Error("the unused card kept its file")
	}
}

func TestLinksRefused(t *testing.T) {
	c, _ := together(t, spare(t), bundle("em3", "em4"), vlan("vlan30", "aggr0"))
	remove := func(name string) gatectl.NetChange {
		return gatectl.NetChange{Kind: gatectl.KindRemove, Interface: name}
	}
	for name, ch := range map[string]changes{
		"card in use":         {{Kind: gatectl.KindBundle, Interface: "aggr1", Ports: []string{"em1"}}},
		"card in another":     {{Kind: gatectl.KindBundle, Interface: "aggr1", Ports: []string{"em3"}}},
		"no card":             {{Kind: gatectl.KindBundle, Interface: "aggr1", Ports: []string{"em9"}}},
		"card twice":          {{Kind: gatectl.KindBundle, Interface: "aggr1", Ports: []string{"em5", "em5"}}},
		"no cards":            {{Kind: gatectl.KindBundle, Interface: "aggr1"}},
		"name":                {{Kind: gatectl.KindBundle, Interface: "trunk0", Ports: []string{"em5"}}},
		"injection":           {{Kind: gatectl.KindBundle, Interface: "aggr1", Ports: []string{"em5\n!sh"}}},
		"card with the MAC":   {bundle("em4", "em5")},
		"address on a member": {{Kind: gatectl.KindAdd, Interface: "em3", Mode: "static", Address: "192.168.70.1/24"}},
		"VLAN on a member":    {vlan("vlan5", "em3")},
		"VLAN on a VLAN":      {vlan("vlan5", "vlan30")},
		"VLAN ID":             {vlan("vlan4095", "em5")},
		"VLAN twice":          {vlan("vlan30", "em5")},
		"VLAN without parent": {vlan("vlan5", "aggr7")},
		"below a VLAN":        {remove("aggr0")},
		"role, no address":    {{Kind: gatectl.KindRoles, Interface: "vlan30", Roles: []string{"INT"}}},
	} {
		if p, err := c.apply(ch...); err == nil {
			t.Errorf("%s accepted: %+v", name, p.files)
		}
	}
	// Together they go in either order.
	if next, _ := together(t, c, remove("aggr0"), remove("vlan30")); len(next.files) != len(spare(t).files) {
		t.Errorf("%v", next.files)
	}
}

// TestManagementBundle: another network card below the management network
// needs a confirmation like another address.
func TestManagementBundle(t *testing.T) {
	c := spare(t)
	files := map[string]file{
		"/etc/hostname.em3":   {Text: "up\n"},
		"/etc/hostname.aggr0": {Text: "group MGMT\nlladdr 00:00:5e:00:53:04\ntrunkport em3\ninet 10.0.0.5/24\nup\n"},
	}
	m, err := parse(files)
	if err != nil {
		t.Fatal(err)
	}
	m.hardware = c.hardware
	if p, err := m.apply(bundle("em3", "em4")); err != nil || !p.mgmt {
		t.Errorf("%+v %v", p, err)
	}
}

func TestBootAddress(t *testing.T) {
	const text = `em0 at pci0 dev 3 function 0 "Intel 82540EM" rev 0x02: apic 2 int 19, address 00:00:5e:00:53:01
vmx0 at pci3 dev 0 function 0 "VMware VMXNET3" rev 0x01: msix, 4 queues
vmx0: address 00:00:5e:00:53:11
em10 at pci1 dev 0: msi, address 00:00:5e:00:53:10
em0 at pci0 dev 3 function 0 "Intel 82540EM" rev 0x02: apic 2 int 19, address 00:00:5e:00:53:02
`
	for name, want := range map[string]string{"em0": "00:00:5e:00:53:02", "vmx0": "00:00:5e:00:53:11", "em10": "00:00:5e:00:53:10", "em1": ""} {
		if got := bootAddress(text, name); got != want {
			t.Errorf("%s: %q", name, got)
		}
	}
}
