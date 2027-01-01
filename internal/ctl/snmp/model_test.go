package snmp

import (
	"reflect"
	"strings"
	"testing"

	"github.com/fromix-de/gateos"
	"github.com/fromix-de/libgate/gatectl"
)

func full() gatectl.SNMP {
	return gatectl.SNMP{Enabled: true, Sources: []string{"192.0.2.10", "198.51.100.0/24"}, Port: 161, User: "monitor", Hash: "sha256",
		AuthPassword: "login-secret-1", EncPassword: "crypt#secret$2", V2c: true, Community: "community-0815", Contact: "IT, tel. 100", Location: "Room 1"}
}

// What is written is read again with the same values.
func TestRoundTrip(t *testing.T) {
	only3, only2, off, arp := full(), full(), full(), full()
	only3.V2c, only3.Community = false, ""
	only2.User, only2.AuthPassword, only2.EncPassword = "", "", ""
	off.Enabled = false
	arp.ARP, arp.Hash, arp.Port = true, "sha512", 1161
	empty, err := complete(gatectl.SNMP{}, gatectl.SNMP{})
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]gatectl.SNMP{"both": full(), "v3": only3, "v2c": only2, "off": off, "arp": arp, "empty": empty} {
		got := parse(render(want, []string{"192.0.2.1"}), rulesOf(want))
		got.Enabled = want.Enabled // of rc.conf.local
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %+v, want %+v", name, got, want)
		}
	}
	if got := parse("", gateos.SNMPTemplate); !reflect.DeepEqual(got, empty) {
		t.Errorf("no files: %+v", got)
	}
}

func TestRender(t *testing.T) {
	s := full()
	conf := render(s, []string{"192.0.2.1"})
	for _, want := range []string{"listen on udp 192.0.2.1 port 161 read snmpv2c snmpv3\n", "seclevel enc\n", "auth hmac-sha256 enckey",
		"blocklist 1.3.6.1.2.1.25.4.2.1.5\n", "blocklist 1.3.6.1.4.1.30155.1.9.129\n", "blocklist 1.3.6.1.2.1.4.22\n"} {
		if !strings.Contains(conf, want) {
			t.Errorf("missing %q in\n%s", want, conf)
		}
	}
	s.V2c, s.ARP = false, true
	conf = render(s, []string{"192.0.2.1"})
	if strings.Contains(conf, "snmpv2c") || strings.Contains(conf, "community") || strings.Contains(conf, "1.3.6.1.2.1.4.22") || strings.Contains(conf, "write") {
		t.Errorf("more than asked for:\n%s", conf)
	}
	if !strings.Contains(conf, "25.4.2.1.5") {
		t.Error("the command lines of the processes can be read")
	}
	if foreign(conf) || foreign("") || !foreign("listen on any\n") {
		t.Error("own and foreign files are not told apart")
	}
}

func TestRules(t *testing.T) {
	s := full()
	on := rulesOf(s)
	if !strings.Contains(on, "table <snmp_hosts> const { 192.0.2.10, 198.51.100.0/24 }\n") || !strings.Contains(on, "from <snmp_hosts> to ($mgmt_if) port 161 ") {
		t.Errorf("rules:\n%s", on)
	}
	s.Enabled = false
	if off := rulesOf(s); strings.Contains(off, "pass") || !strings.Contains(off, "192.0.2.10") {
		t.Errorf("rules while off:\n%s", off)
	}
	if !strings.Contains(gateos.PFTemplate, "\ninclude \"/etc/pf.d/snmp.conf\"\n") {
		t.Error("pf.conf does not include the rules")
	}
}

func TestComplete(t *testing.T) {
	stored := full()
	next := full()
	next.AuthPassword, next.EncPassword, next.Community = "", "", ""
	got, err := complete(next, stored)
	if err != nil || !reflect.DeepEqual(got, stored) {
		t.Errorf("the stored secrets are not kept: %+v, %v", got, err)
	}
	next.User, next.V2c, next.Enabled = "", false, false
	if got, err = complete(next, stored); err != nil || got.AuthPassword+got.EncPassword+got.Community != "" {
		t.Errorf("secrets left without a user: %+v, %v", got, err)
	}
	for name, change := range map[string]func(*gatectl.SNMP){
		"no source":       func(s *gatectl.SNMP) { s.Sources = nil },
		"every source":    func(s *gatectl.SNMP) { s.Sources = []string{"0.0.0.0/0"} },
		"no way in":       func(s *gatectl.SNMP) { s.User, s.V2c = "", false },
		"new user":        func(s *gatectl.SNMP) { s.EncPassword = "" },
		"no community":    func(s *gatectl.SNMP) { s.Community = "" },
		"short community": func(s *gatectl.SNMP) { s.Community = "public" },
		"quote":           func(s *gatectl.SNMP) { s.AuthPassword = `login"secret-1` },
		"backslash":       func(s *gatectl.SNMP) { s.EncPassword = `login\secret-1` },
		"space":           func(s *gatectl.SNMP) { s.EncPassword = `login secret-1` },
		"line":            func(s *gatectl.SNMP) { s.Contact = "a\"\nlisten on any" },
		"umlaut":          func(s *gatectl.SNMP) { s.Location = "Büro" },
		"user name":       func(s *gatectl.SNMP) { s.User = "a b" },
		"method":          func(s *gatectl.SNMP) { s.Hash = "md5" },
		"port":            func(s *gatectl.SNMP) { s.Port = 65536 },
	} {
		s := full()
		change(&s)
		if _, err := complete(s, gatectl.SNMP{}); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestNoSecretsShown(t *testing.T) {
	s := full()
	shown := Describe(s)
	p := public(s)
	for _, secret := range []string{s.AuthPassword, s.EncPassword, s.Community} {
		if strings.Contains(shown, secret) || p.AuthPassword+p.EncPassword+p.Community != "" {
			t.Errorf("a secret is shown: %s", shown)
		}
	}
	if s.Community == "" {
		t.Error("the settings themselves were changed")
	}
}

// A new user does not take over the passwords the former one knows.
func TestOtherUser(t *testing.T) {
	next := full()
	next.User, next.AuthPassword, next.EncPassword = "other", "", ""
	if got, err := complete(next, full()); err == nil {
		t.Errorf("the passwords moved to another user: %+v", got)
	}
}

func TestRevision(t *testing.T) {
	seen := full()
	shown := public(seen)
	shown.Revision = revision(seen)
	if revision(*shown) != shown.Revision {
		t.Error("the state shown has another revision")
	}
	off := seen
	off.Enabled = false
	secret := seen
	secret.AuthPassword = "another-secret"
	if revision(off) == shown.Revision || revision(secret) != shown.Revision {
		t.Error("the revision misses the switch or gives away secrets")
	}
}

func TestPureOff(t *testing.T) {
	stored := full()
	stored.AuthPassword = "short" // edited by hand
	next := *public(stored)
	if pureOff(next, stored) {
		t.Error("still on")
	}
	next.Enabled = false
	if !pureOff(next, stored) {
		t.Error("the switch alone is not recognised")
	}
	next.Port = 1161
	if pureOff(next, stored) {
		t.Error("another port is not only the switch")
	}
}

func TestDescribe(t *testing.T) {
	if got := details(gatectl.SNMP{Port: 161}); got != "port 161, no user, for nobody" {
		t.Error(got)
	}
	if got := Describe(gatectl.SNMP{Enabled: true, Foreign: true}); !strings.Contains(got, "not managed by gatectl") || strings.Contains(got, "port") {
		t.Error(got)
	}
	s := full()
	conf, rules := render(s, []string{"192.0.2.1"}), rulesOf(s)
	for want, got := range map[string]string{
		"":                       Restored("", rules, "snmpd_flags=\n"),
		"on, " + details(s):      Restored(conf, rules, "ntpd_flags=\nsnmpd_flags=\n"),
		"off, " + details(s):     Restored(conf, rules, "snmpd_flags=NO\n"),
		"on, /etc/snmpd.conf is": Restored("listen on any\n", rules, "snmpd_flags=\n"),
	} {
		if !strings.HasPrefix(got, want) || want == "" && got != "" {
			t.Errorf("%q, want %q", got, want)
		}
	}
}
