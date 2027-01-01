package netcfg

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/fromix-de/libgate/gatectl"
)

const sharePass = "0123456789abcdef012"

// divided is a system with a card for the management, one for the services
// and one between the nodes of a pair.
func divided(t *testing.T) *config {
	t.Helper()
	c, err := parse(map[string]file{
		"/etc/hostname.em0": {Text: "group MGMT\ninet 10.0.0.5/24\nup\n"},
		"/etc/hostname.em1": {Text: "rdomain 1\ngroup INT group EXT\ninet 172.20.50.1/24\nup\n!route -T 1 -qn add -inet default 172.20.50.254\n"},
		"/etc/hostname.em2": {Text: "inet 169.254.7.1/30\nup\n"},
		"/etc/hostname.lo1": {Text: strings.Join(loopbackLines, "\n") + "\n"},
	})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func v4(prefix string) Addresses { return Addresses{V4: netip.MustParsePrefix(prefix)} }

func shareServices() Sharing {
	return Sharing{
		Shares: []Share{{Interface: "em1", Address: v4("172.20.50.1/24"), VHID: 1, Pass: sharePass}},
		Own:    map[string]Addresses{"em1": v4("172.20.50.2/24")},
		Link:   "em2", Peer: "169.254.7.2",
	}
}

func shareWith(t *testing.T, c *config, want Sharing) (*config, plan) {
	t.Helper()
	p, err := c.share(want)
	if err != nil {
		t.Fatal(err)
	}
	return after(t, c, p), p
}

func TestShare(t *testing.T) {
	c := divided(t)
	next, p := shareWith(t, c, shareServices())
	want := "# Written by gatectl.\nrdomain 1\nvhid 1 carpdev em1 advskew 0 pass " + sharePass + "\ninet 172.20.50.1/24\nup\n"
	if got := p.files["/etc/hostname.carp0"]; got != want {
		t.Errorf("carp0:\n%s", got)
	}
	if got := p.files["/etc/hostname.pfsync0"]; got != "# Written by gatectl.\nsyncdev em2 syncpeer 169.254.7.2\nup\n" {
		t.Errorf("pfsync0:\n%s", got)
	}
	if p.mgmt || !strings.Contains(p.files["/etc/hostname.em1"], "inet 172.20.50.2/24\n") {
		t.Errorf("plan %+v", p)
	}
	if strings.Contains(p.summary.String(), sharePass) {
		t.Error("the password is in the summary")
	}
	// The proxy keeps its address, now on the carp interface.
	if s := next.services(); s.address != "172.20.50.1" || s.proxy != "carp0" || s.internal != "em1" {
		t.Errorf("services %+v", s)
	}
	step := stepBetween(c, next)
	if step == nil || !step.roles {
		t.Fatalf("services do not follow: %+v", step)
	}
	list := text(commands(c, next))
	order := []string{"ifconfig em1 -inet", "netstart em1", "netstart pfsync0", "netstart carp0", "route -T 1 -qn add -inet default", "services"}
	at := -1
	for _, part := range order {
		i := strings.Index(list, part)
		if part == order[4] && i < 0 {
			continue // netstart of the card adds its routes
		}
		if i <= at {
			t.Fatalf("%q out of order in:\n%s", part, list)
		}
		at = i
	}
	// Nothing to do the second time.
	if _, err := next.share(shareServices()); err == nil {
		t.Error("the same sharing changes something")
	}
	next.carpStates = map[string]string{"carp0": "MASTER"}
	shares := next.shares()
	if len(shares) != 1 || !shares[0].Active() || shares[0].Own.String() != "172.20.50.2/24" || shares[0].Pass != sharePass {
		t.Errorf("shares %+v", shares)
	}
	s := next.state(func(string) []string { return nil })
	for _, i := range s.Interfaces {
		if strings.HasPrefix(i.Name, "carp") || i.Name == syncInterface {
			t.Errorf("%s is listed as a card", i.Name)
		}
		if i.Name == "em1" && (i.Shared != "172.20.50.1/24" || !i.SharedActive || !i.Editable) {
			t.Errorf("card %+v", i)
		}
	}

	back, _ := shareWith(t, next, Sharing{Own: map[string]Addresses{"em1": v4("172.20.50.1/24")}})
	if len(back.shares()) != 0 || back.services() != c.services() {
		t.Errorf("not taken back: %+v", back.services())
	}
	if list = text(commands(next, back)); !strings.Contains(list, "ifconfig carp0 destroy\n/sbin/ifconfig pfsync0 destroy\n/sbin/ifconfig em1 -inet") {
		t.Errorf("the shared address goes too late:\n%s", list)
	}
}

// TestShareProtected refuses changes of a card that carries a shared address
// or connects the nodes.
func TestShareProtected(t *testing.T) {
	c, _ := shareWith(t, divided(t), shareServices())
	for name, ch := range map[string]gatectl.NetChange{
		"other network":   {Kind: gatectl.KindAddress, Interface: "em1", Mode: "static", Address: "192.168.60.2/24"},
		"shared address":  {Kind: gatectl.KindAddress, Interface: "em1", Mode: "static", Address: "172.20.50.1/24"},
		"dhcp":            {Kind: gatectl.KindAddress, Interface: "em1", Mode: "dhcp"},
		"roles":           {Kind: gatectl.KindRoles, Interface: "em0", Roles: []string{"INT", "EXT"}},
		"connection away": {Kind: gatectl.KindRemove, Interface: "em2"},
	} {
		if _, err := c.apply(ch); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := c.apply(gatectl.NetChange{Kind: gatectl.KindAddress, Interface: "em1", Mode: "static", Address: "172.20.50.3/24"}); err != nil {
		t.Errorf("another address of its own: %v", err)
	}
}

func TestShareRefused(t *testing.T) {
	for name, change := range map[string]func(*Sharing){
		"own address missing": func(s *Sharing) { s.Own = nil },
		"other network":       func(s *Sharing) { s.Shares[0].Address = v4("192.168.60.1/24") },
		"password":            func(s *Sharing) { s.Shares[0].Pass = "secret up\n!sh" },
		"card":                func(s *Sharing) { s.Shares[0].Interface = "em7" },
		"no role": func(s *Sharing) {
			s.Shares[0].Interface, s.Shares[0].Address = "em2", v4("169.254.7.2/30")
		},
		"peer": func(s *Sharing) { s.Peer = "x" },
	} {
		want := shareServices()
		change(&want)
		if _, err := divided(t).share(want); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestShareManagementCard(t *testing.T) {
	_, p := shareWith(t, single(t), Sharing{
		Shares: []Share{{Interface: "em0", Address: v4("10.0.0.5/24"), VHID: 5, Pass: sharePass}},
		Own:    map[string]Addresses{"em0": v4("10.0.0.6/24")},
	})
	if !p.mgmt {
		t.Error("another management address needs a confirmation")
	}
}

func TestCarpStates(t *testing.T) {
	got := parseCarpStates("em1: flags=8843<UP> mtu 1500\n\tlladdr 00:00:00:00:00:01\ncarp0: flags=8843<UP> mtu 1500\n\tcarp: BACKUP carpdev em1 vhid 1 advbase 1 advskew 100\n")
	if len(got) != 1 || got["carp0"] != "BACKUP" {
		t.Errorf("states %v", got)
	}
}
