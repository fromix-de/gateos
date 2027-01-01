package outbound

import (
	"maps"
	"reflect"
	"strings"
	"testing"

	"github.com/fromix-de/gateos"
	"github.com/fromix-de/gateos/internal/profile"
	"github.com/fromix-de/libgate/gatectl"
)

const forward = "server:\n\tinterface: 127.0.0.1\nforward-zone:\n\tname: \".\"\n\tforward-addr: 192.0.2.1\n"

func TestResolvers(t *testing.T) {
	for name, c := range map[string]struct {
		files []string
		want  gatectl.Target
	}{
		"none":        {nil, gatectl.Target{Ports: "53"}},
		"one":         {[]string{forward}, gatectl.Target{Hosts: []string{"192.0.2.1"}, Ports: "53"}},
		"two domains": {[]string{forward, strings.Replace(forward, "2.1", "2.2", 1)}, gatectl.Target{Hosts: []string{"192.0.2.1", "192.0.2.2"}, Ports: "53"}},
		"tls":         {[]string{forward + "\tforward-addr: 192.0.2.9@853#dns.example.org\n"}, gatectl.Target{Hosts: []string{"192.0.2.1", "192.0.2.9"}, Ports: "53, 853"}},
		"recursive":   {[]string{"server:\n\tinterface: 127.0.0.1\n"}, gatectl.Target{Any: true, Ports: "53"}},
		"one zone":    {[]string{strings.Replace(forward, `"."`, `"example.org"`, 1)}, gatectl.Target{Any: true, Ports: "53"}},
		"by name":     {[]string{forward + "\tforward-host: dns.example.org\n"}, gatectl.Target{Any: true, Ports: "53"}},
		"fallback":    {[]string{forward + "\tforward-first: yes\n"}, gatectl.Target{Any: true, Ports: "53"}},
		"include":     {[]string{forward + "include: \"/etc/x\"\n"}, gatectl.Target{Any: true, Ports: "53"}},
		"comment":     {[]string{forward + "\t# forward-addr: 192.0.2.8\n"}, gatectl.Target{Hosts: []string{"192.0.2.1"}, Ports: "53"}},
	} {
		if got := resolvers(c.files); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

func TestNativeServices(t *testing.T) {
	for name, c := range map[string]struct{ got, want gatectl.Target }{
		"ntp address": {timeServers("servers 192.0.2.1\nserver 192.0.2.2 weight 5\nsensor *\n"), gatectl.Target{Hosts: []string{"192.0.2.1", "192.0.2.2"}, Ports: "123"}},
		"ntp name":    {timeServers("servers 192.0.2.1\nservers pool.ntp.org\n"), gatectl.Target{Any: true, Ports: "123"}},
		"log none":    {logServers("*.*\t/var/log/messages\n"), gatectl.Target{Ports: "514"}},
		"log udp":     {logServers("*.*\t@udp4://192.0.2.1:514\n*.*\t@192.0.2.2\n"), gatectl.Target{Ports: "514"}},
		"log tcp":     {logServers("*.*\t@tcp4://192.0.2.1:6000\n"), gatectl.Target{Hosts: []string{"192.0.2.1"}, Ports: "6000"}},
		"log tls":     {logServers("# *.* @tls://a\n*.*\t@tls://192.0.2.1\n"), gatectl.Target{Hosts: []string{"192.0.2.1"}, Ports: "6514"}},
		"log name":    {logServers("*.*\t@tls4://log.example.org:6514\n"), gatectl.Target{Any: true, Ports: "6514"}},
		"mail direct": {relays("action \"local\" mbox\naction \"outbound\" relay\n"), gatectl.Target{Any: true, Ports: "25, 465, 587"}},
		"mail relay":  {relays("action \"o\" relay host smtp+tls://label@192.0.2.1:2525 auth <s>\n"), gatectl.Target{Hosts: []string{"192.0.2.1"}, Ports: "25, 465, 587, 2525"}},
		"mail name":   {relays("action \"o\" relay host mail.example.org\n"), gatectl.Target{Any: true, Ports: "25, 465, 587"}},
		"mail split":  {relays("action \"o\" \\\n\trelay host \"192.0.2.1\"\n"), gatectl.Target{Hosts: []string{"192.0.2.1"}, Ports: "25, 465, 587"}},
		"mail none":   {relays("listen on lo0\n"), gatectl.Target{Ports: "25, 465, 587"}},
	} {
		if !reflect.DeepEqual(c.got, c.want) {
			t.Errorf("%s: %+v", name, c.got)
		}
	}
}

func TestCheckTarget(t *testing.T) {
	got, err := checkTarget(gatectl.Target{Hosts: []string{"192.0.2.1"}, Ports: "1024:65535, 443, 80, 443"})
	if err != nil || got.Ports != "80, 443, 1024:65535" {
		t.Errorf("%+v, %v", got, err)
	}
	for _, bad := range []gatectl.Target{
		{Any: true}, {Any: true, Ports: "0"}, {Any: true, Ports: "080"}, {Any: true, Ports: "1:65535"}, {Any: true, Ports: "80 } user root"}, {Any: true, Ports: ftpData},
		{Hosts: []string{"proxy.example.org"}, Ports: "80"}, {Hosts: []string{"0.0.0.0/0"}, Ports: "80"}, {Hosts: []string{"::"}, Ports: "80"}, {Hosts: []string{"fe80::1%em0"}, Ports: "80"}, {Hosts: []string{"2001:DB8::1"}, Ports: "80"}, {Hosts: []string{"0.0.0.0"}, Ports: "80"},
	} {
		if _, err := checkTarget(bad); err == nil {
			t.Errorf("%+v accepted", bad)
		}
	}
}

// The installed file is what render writes before gatectl has run, and the
// rules refer to every table and macro of it.
func TestTemplates(t *testing.T) {
	if gateos.OutboundTemplate != render(open()) {
		t.Errorf("template differs:\n%s", render(open()))
	}
	if !managed(gateos.PFTemplate) || managed("# "+include) {
		t.Error("include not recognised")
	}
	rules := gateos.PFTemplate
	for _, name := range profile.Products() {
		p, err := profile.Find(name)
		if err != nil {
			t.Fatal(err)
		}
		rules += p.Rules
	}
	if got := list(open(), gateos.PFTemplate); len(got) != 4 {
		t.Errorf("services without a product: %v", got)
	}
	for _, name := range order {
		if !strings.Contains(rules, "to <out_"+name+">") || name != ntp && !strings.Contains(rules, "$out_"+name+"_ports ") {
			t.Errorf("%s is not used", name)
		}
	}
	for _, name := range []string{inTCP, inUDP} {
		if !strings.Contains(rules, "port $"+name+"_ports") {
			t.Errorf("%s is not used", name)
		}
	}
	if !strings.Contains(rules, "to <out_ntp> port "+ntpPort+" ") {
		t.Error("the rule of ntp has another port than the one shown")
	}
}

// TestReload: the tables are replaced in the running rules only if the
// kernel has all of them.
func TestReload(t *testing.T) {
	full := parse(render(open()))
	if reload(full, full) {
		t.Error("reload without a change")
	}
	old := maps.Clone(full)
	delete(old, service6)
	if !reload(old, full) {
		t.Error("a table of a newer version needs the rules loaded")
	}
	ports := maps.Clone(full)
	ports[inTCP] = gatectl.Target{Ports: "3128"}
	if !reload(full, ports) {
		t.Error("changed ports need the rules loaded")
	}
}

func TestWanted(t *testing.T) {
	n := native{unbound: []string{forward}, ntpd: "servers 192.0.2.3\n", syslog: "*.* @tcp4://192.0.2.4:6514\n", smtp: "action \"o\" relay\n"}
	product := gatectl.Outbound{Proxy: gatectl.Target{Hosts: []string{"192.0.2.5"}, Ports: "3128"}, DNS: gatectl.Target{Ports: "53"}, Mail: gatectl.Target{Ports: "25"}}
	first, err := wanted(n, gateos.OutboundTemplate, &product)
	if err != nil {
		t.Fatal(err)
	}
	text := render(first)
	if !reflect.DeepEqual(parse(text), first) {
		t.Errorf("parse(render) = %+v, want %+v", parse(text), first)
	}
	// A product without a directory sends none and nothing is open for it.
	if d := first[productDirectory]; d.Any || len(d.Hosts) != 0 || d.Ports != ldapsPort {
		t.Errorf("directory without a setting: %+v", d)
	}
	product.Directory = gatectl.Target{Hosts: []string{"192.0.2.6"}, Ports: "636, 3269"}
	if with, err := wanted(n, text, &product); err != nil || !reflect.DeepEqual(with[productDirectory], product.Directory) {
		t.Errorf("directory: %+v, %v", with[productDirectory], err)
	}
	product.Directory = gatectl.Target{}
	// Without the product its destinations stay.
	n.ntpd = "servers pool.ntp.org\n"
	second, err := wanted(n, text, nil)
	if err != nil || !second[ntp].Any || !reflect.DeepEqual(second[proxy], first[proxy]) || len(second[productDNS].Hosts) != 0 || second[productDNS].Any {
		t.Errorf("%+v, %v", second, err)
	}
	// An unreadable file falls back to the open defaults of the product.
	third, err := wanted(n, "garbage", nil)
	if err != nil || !third[proxy].Any {
		t.Errorf("%+v, %v", third, err)
	}
	if third[inTCP].Ports != noPort {
		t.Errorf("open ports without a product: %+v", third[inTCP])
	}
	product.Listen = gatectl.Listen{TCP: "6514, 5514"}
	fourth, err := wanted(n, text, &product)
	if err != nil || fourth[inTCP].Ports != "5514, 6514" || fourth[inUDP].Ports != noPort || !reflect.DeepEqual(parse(render(fourth)), fourth) {
		t.Errorf("%+v, %v", fourth, err)
	}
	for _, bad := range []string{"514", "1024:65535", "5514 }"} {
		product.Listen.UDP = bad
		if _, err := wanted(n, text, &product); err == nil {
			t.Errorf("port %q accepted", bad)
		}
	}
	product.Listen.UDP = ""
	product.Proxy.Ports = ""
	if _, err := wanted(n, text, &product); err == nil {
		t.Error("invalid product accepted")
	}
}
