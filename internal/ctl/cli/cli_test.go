package cli

import (
	"errors"
	"io"
	"reflect"
	"strings"
	"testing"

	"github.com/fromix-de/gateos/internal/ctl/console"
	"github.com/fromix-de/gateos/internal/ctl/pair"
	"github.com/fromix-de/libgate/gatectl"
)

func TestFlags(t *testing.T) {
	for _, args := range []string{"", "-x show", "show -j", "nothing", "-n show", "-j dns 192.0.2.1", "-n confirm", "confirm now", "net show", "mgmt show", "version 1",
		"ha", "ha add gate2", "ha join", "ha join -l em3 192.0.2.1", "ha leave now", "ha leave -l em3", "ha resolve", "ha resolve both", "-n ha leave", "ha master", "ha prefer", "-n ha master gate2", "ha standby on", "ha master -w3 gate2", "ha prefer -f gate1", "ha prefer -w x gate1", "ha prefer -w 1441 gate1", "ha prefer -w1 none", "_pair x"} {
		var b strings.Builder
		if code := run(strings.Fields(args), &b); code != exitUsage || !strings.HasPrefix(b.String(), "usage: gatectl ") {
			t.Errorf("%q: %d %s", args, code, b.String())
		}
	}
	o, name, rest, err := parse([]string{"-n", "route", "add", "default", "192.0.2.1"})
	if err != nil || !o.dry || o.json || name != "route" || len(rest) != 3 {
		t.Errorf("%+v %s %q %v", o, name, rest, err)
	}
	if o, _, _, err = parse([]string{"-jn", "update", "system"}); err != nil || !o.dry || !o.json {
		t.Errorf("%+v %v", o, err)
	}
}

func TestParseChanges(t *testing.T) {
	s := gatectl.State{Interfaces: []gatectl.Interface{{Name: "vio0", Mode: "static"}, {Name: "vio1", Mode: gatectl.ModeUnused}}}
	type changes = []gatectl.NetChange
	parsers := map[string]func([]string, gatectl.State) ([]gatectl.NetChange, error){"interface": parseInterface, "route": parseRoute, "dns": parseDNS}
	for line, want := range map[string]changes{
		"interface vio0 address 10.0.0.2/24":                   {{Kind: gatectl.KindAddress, Interface: "vio0", Mode: "static", Address: "10.0.0.2/24"}},
		"interface vio0 dhcp rdomain 1":                        {{Kind: gatectl.KindDomain, Interface: "vio0", Rdomain: 1}, {Kind: gatectl.KindAddress, Interface: "vio0", Mode: "dhcp"}},
		"interface vio0 role int,ext":                          {{Kind: gatectl.KindRoles, Interface: "vio0", Roles: []string{"INT", "EXT"}}},
		"interface vio1 rdomain 1 address 10.0.0.2/24":         {{Kind: gatectl.KindAdd, Interface: "vio1", Rdomain: 1, Mode: "static", Address: "10.0.0.2/24"}},
		"interface vio0 delete":                                {{Kind: gatectl.KindRemove, Interface: "vio0"}},
		"interface vio1 dhcp role ext dns 192.0.2.1,192.0.2.2": {{Kind: gatectl.KindAdd, Interface: "vio1", Mode: "dhcp", Roles: []string{"EXT"}, Servers: []string{"192.0.2.1", "192.0.2.2"}}},
		"route add default 10.0.0.1":                           {{Kind: gatectl.KindRouteAdd, Destination: "0.0.0.0/0", Gateway: "10.0.0.1"}},
		"route change -T 1 10.9.0.0/16 10.0.0.1":               {{Kind: gatectl.KindRouteSet, Rdomain: 1, Destination: "10.9.0.0/16", Gateway: "10.0.0.1"}},
		"route delete -T1 10.9.0.0/16":                         {{Kind: gatectl.KindRouteDelete, Rdomain: 1, Destination: "10.9.0.0/16"}},
		"dns -T0 192.0.2.1":                                    {{Kind: gatectl.KindDNS, Servers: []string{"192.0.2.1"}}},
		"route delete 10.9.0.0/16":                             {{Kind: gatectl.KindRouteDelete, Destination: "10.9.0.0/16"}},
		"interface vio0 address6 fd00::2/64":                   {{Kind: gatectl.KindAddress6, Interface: "vio0", Address: "fd00::2/64"}},
		"interface vio0 noaddress6":                            {{Kind: gatectl.KindAddress6, Interface: "vio0"}},
		"route add default fd00::1":                            {{Kind: gatectl.KindRouteAdd, Destination: "::/0", Gateway: "fd00::1"}},
		"route delete ::/0":                                    {{Kind: gatectl.KindRouteDelete, Destination: "::/0"}},
		"dns -T 1 192.0.2.1 192.0.2.2":                         {{Kind: gatectl.KindDNS, Rdomain: 1, Servers: []string{"192.0.2.1", "192.0.2.2"}}},
	} {
		f := strings.Fields(line)
		if got, err := parsers[f[0]](f[1:], s); err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %+v %v", line, got, err)
		}
	}
	for _, line := range []string{
		"interface", "interface vio0", "interface vio0 address", "interface vio0 address 10.0.0.2/24 dhcp", "interface vio0 mtu 9000",
		"interface vio0 role int role ext", "interface vio0 dns 192.0.2.1", "interface vio0 gateway 10.0.0.1", "interface vio0 delete now",
		"route", "route add default", "route delete default 10.0.0.1", "route flush", "route set default 10.0.0.1", "dns", "dns -T 1", "dns -x", "dns -x 192.0.2.1", "route add -x default 10.0.0.1",
	} {
		f := strings.Fields(line)
		var wrong console.UsageError
		if _, err := parsers[f[0]](f[1:], s); !errors.As(err, &wrong) {
			t.Errorf("%s: %v", line, err)
		}
	}
	for _, line := range []string{"interface vio1 rdomain 1", "interface vio0 rdomain 256", "route add -T x default 10.0.0.1"} {
		f := strings.Fields(line)
		if _, err := parsers[f[0]](f[1:], s); err == nil {
			t.Errorf("%s accepted", line)
		}
	}
}

func TestParseLogTarget(t *testing.T) {
	for in, want := range map[string]gatectl.Setting{
		"none":                     {},
		"udp://192.0.2.9":          {LogProto: "udp", LogHost: "192.0.2.9", LogPort: 514},
		"tls://[2001:db8::9]":      {LogProto: "tls", LogHost: "2001:db8::9", LogPort: 6514},
		"tcp://[2001:db8::9]:6000": {LogProto: "tcp", LogHost: "2001:db8::9", LogPort: 6000},
		"tls://log.example":        {LogProto: "tls", LogHost: "log.example", LogPort: 6514},
		"tcp://192.0.2.9:6000":     {LogProto: "tcp", LogHost: "192.0.2.9", LogPort: 6000},
	} {
		want.Kind = gatectl.SettingSyslog
		if got, err := parseLogTarget(in); err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %+v %v", in, got, err)
		}
	}
	for _, in := range []string{"", "192.0.2.9", "tls://", "http://192.0.2.9", "tcp://2001:db8::9", "tcp://192.0.2.9:x"} {
		if _, err := parseLogTarget(in); err == nil {
			t.Errorf("%q accepted", in)
		}
	}
}

func TestParseProxy(t *testing.T) {
	for in, want := range map[string]gatectl.UpdateProxy{
		"none": {}, "proxy.example.org:3128": {Host: "proxy.example.org", Port: 3128},
		"svc@[2001:db8::8]:8080": {Host: "2001:db8::8", Port: 8080, User: "svc"},
		"svc@192.0.2.8:8080":     {Host: "192.0.2.8", Port: 8080, User: "svc"},
	} {
		if got, err := parseProxy(in); err != nil || got != want {
			t.Errorf("%s: %+v %v", in, got, err)
		}
	}
	// A password on the command line would show in the list of processes.
	for _, in := range []string{"", "proxy.example.org", ":3128", "@h.example:1", "u:p@h.example:1", "h.example:x"} {
		if _, err := parseProxy(in); err == nil {
			t.Errorf("%q accepted", in)
		}
	}
}

func TestChangedLines(t *testing.T) {
	got := changedLines("group MGMT\ninet 10.0.0.1/24\nup\nup\n", "group MGMT\ninet 10.0.0.2/24\nup\n")
	if want := []string{"- inet 10.0.0.1/24", "- up", "+ inet 10.0.0.2/24"}; !reflect.DeepEqual(got, want) {
		t.Errorf("%q", got)
	}
}

func TestKeepHint(t *testing.T) {
	if s := keepHint(true); strings.Contains(s, "SSH") {
		t.Errorf("local console: %q", s)
	}
	if s := keepHint(false); !strings.Contains(s, "new SSH session") {
		t.Errorf("SSH: %q", s)
	}
}

func TestRouteSectionShowsDHCP(t *testing.T) {
	s := gatectl.State{
		Interfaces: []gatectl.Interface{{Name: "em0", Mode: "static"}, {Name: "em2", Rdomain: 1, Mode: "dhcp"}},
		Gateways:   []gatectl.Gateway{{Address: "192.0.2.1", File: "/etc/mygate"}, {Rdomain: 1}},
	}
	rows := routeSection(s).Rows
	if len(rows) != 2 || rows[1][2] != "dhcp" || rows[1][3] != "/etc/hostname.em2" {
		t.Fatalf("rows = %v", rows)
	}
	s.Interfaces[1].Mode = "static"
	if rows = routeSection(s).Rows; len(rows) != 1 {
		t.Fatalf("no gateway: rows = %v", rows)
	}
}

func TestParseTimeServers(t *testing.T) {
	for in, want := range map[string]string{"192.0.2.1": "192.0.2.1", "-t 192.0.2.1 192.0.2.2": "192.0.2.1 192.0.2.2 (trusted)"} {
		if s, err := parseTimeServers(strings.Fields(in)); err != nil || timeServers(s.Servers, s.Trusted) != want {
			t.Errorf("%q: %+v %v", in, s, err)
		}
	}
	for _, in := range []string{"", "-t", "-x 192.0.2.1"} {
		if _, err := parseTimeServers(strings.Fields(in)); err == nil {
			t.Errorf("%q accepted", in)
		}
	}
}

func TestPairVersion(t *testing.T) {
	defer func(v string) { Version, pair.Version = v, v }(Version)
	Version = "9.8.7"
	run([]string{"version"}, io.Discard)
	if pair.Version != "9.8.7" {
		t.Errorf("the nodes compare version %q", pair.Version)
	}
}
