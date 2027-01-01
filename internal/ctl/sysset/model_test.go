package sysset

import (
	"strings"
	"testing"

	"github.com/fromix-de/libgate/gatectl"
)

func TestHostsWithName(t *testing.T) {
	in := "127.0.0.1\tlocalhost\n10.0.0.2\tpg.example.org pg\t# gateos-config\n"
	got, ok := hostsWithName(in, "proxy", "corp.example")
	if !ok || got != "127.0.0.1\tlocalhost\n10.0.0.2\tproxy.corp.example proxy\t# gateos-config\n" {
		t.Fatalf("%q", got)
	}
	if _, ok := hostsWithName("127.0.0.1 localhost\n", "a", "b.c"); ok {
		t.Fatal("unmarked hosts changed")
	}
}

func TestValidServers(t *testing.T) {
	for _, tt := range []struct {
		servers string
		trusted bool
		ok      bool
	}{
		{"192.0.2.1 ntp.example.org", false, true}, {"192.0.2.1 192.0.2.2", true, true},
		{"192.0.2.1 ntp.example.org", true, false}, {"", false, false}, {"-x", false, false},
		{"192.0.2.1:123", false, false}, {"ntp.example.org:1123", false, false}, {"1 2 3 4 5 6 7 8 9", false, false},
	} {
		if err := validServers(strings.Fields(tt.servers), tt.trusted); (err == nil) != tt.ok {
			t.Errorf("%q trusted=%v: %v", tt.servers, tt.trusted, err)
		}
	}
	if err := validServers([]string{"192.0.2.1:123"}, false); err == nil || !strings.Contains(err.Error(), "give 192.0.2.1 without a port") {
		t.Errorf("address with a port: %v", err)
	}
}

func TestNTPServers(t *testing.T) {
	in := "# comment\nservers pool.ntp.org\nserver 10.0.0.1\nsensor *\nconstraints from \"https://9.9.9.9\"\n"
	if got := strings.Join(ntpServers(in), " "); got != "pool.ntp.org 10.0.0.1" {
		t.Fatal(got)
	}
	// constraint lines are always left out.
	in += "constraint from \"9.9.9.9\"\n"
	out := withNTPServers(in, []string{"ntp1.example.org", "ntp2.example.org"}, false)
	want := "# comment\nservers ntp1.example.org\nservers ntp2.example.org\nsensor *\n"
	if out != want {
		t.Fatalf("%q", out)
	}
	if withNTPServers("", []string{"a.b"}, false) != "servers a.b\n" {
		t.Fatal("empty file")
	}
	trusted := withNTPServers(in, []string{"192.0.2.1", "192.0.2.2"}, true)
	if want := "# comment\nservers 192.0.2.1 trusted\nservers 192.0.2.2 trusted\nsensor *\n"; trusted != want {
		t.Fatalf("%q", trusted)
	}
	if ntpTrust(trusted) != gatectl.TrustYes || strings.Join(ntpServers(trusted), " ") != "192.0.2.1 192.0.2.2" {
		t.Fatal("trusted servers not read back")
	}
	for _, text := range []string{out, withNTPServers(trusted, []string{"192.0.2.1"}, false), "servers 192.0.2.1 # trusted\n", "sensor * trusted\n"} {
		if ntpTrust(text) != gatectl.TrustNo {
			t.Errorf("trusted: %q", text)
		}
	}
	if ntpTrust("server 192.0.2.1 weight 5 trusted\n") != gatectl.TrustYes {
		t.Error("trusted after weight not seen")
	}
}

func TestLogTarget(t *testing.T) {
	base := "*.notice;auth,authpriv,cron,ftp,kern,lpr,mail,user.none\t/var/log/messages\n"
	set := withLogTarget(base, "log.example.org", 6514, "tls")
	if h, p, proto := logTarget(set); h != "log.example.org" || p != 6514 || proto != "tls" {
		t.Fatal(h, p, proto)
	}
	again := withLogTarget(set, "10.0.0.9", 514, "udp")
	if strings.Count(again, syslogMark) != 1 || !strings.HasSuffix(again, "@udp4://10.0.0.9:514\n") {
		t.Fatalf("%q", again)
	}
	if withLogTarget(again, "", 0, "") != base {
		t.Fatal("remove")
	}
	if checkLog("log.example.org", 0, "udp") == nil || checkLog("log.example.org", 514, "http") == nil || checkLog("", 0, "") != nil {
		t.Fatal("checkLog")
	}
}

func TestValid(t *testing.T) {
	if ValidHost("proxy-1") != nil || ValidHost("Proxy") == nil || ValidHost("a.b") == nil {
		t.Fatal("host")
	}
	if ValidDomain("corp.example") != nil || ValidDomain("local") == nil {
		t.Fatal("domain")
	}
	if ValidZone("Europe/Berlin") != nil || ValidZone("../etc/passwd") == nil || ValidZone("UTC") != nil {
		t.Fatal("zone")
	}
	if ValidTarget("10.1.2.3") != nil || ValidTarget("ntp.example.org") != nil || ValidTarget("0.0.0.0") == nil || ValidTarget("-x") == nil {
		t.Fatal("target")
	}
}

func TestValidMirror(t *testing.T) {
	for _, ok := range []string{"https://cdn.openbsd.org/pub/OpenBSD", "http://mirror.intern:8080/pub/OpenBSD"} {
		if err := ValidMirror(ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "ftp://x/pub", "file:///var/db", "https://x/pub;id", "https://u:p@x/pub", "https://x/pub\n"} {
		if ValidMirror(bad) == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestNewProxy(t *testing.T) {
	stored := gatectl.UpdateProxy{Host: "proxy.example.org", Port: 3128, User: "svc", Password: "s3cret!", HasPassword: true}
	conf := writeProxy("GATEOS_CONF='1'\nHTTP_PROXY=''\nADMIN_USER='admin'\n", stored)
	if want := "GATEOS_CONF='1'\nHTTP_PROXY='svc:s3cret!@proxy.example.org:3128'\nADMIN_USER='admin'\n"; conf != want {
		t.Errorf("written %q", conf)
	}
	if got := readProxy(conf); got != stored {
		t.Errorf("read %+v", got)
	}
	if got := writeProxy("A='1'\n", gatectl.UpdateProxy{Host: "192.0.2.8", Port: 80}); got != "A='1'\nHTTP_PROXY='192.0.2.8:80'\n" {
		t.Errorf("added %q", got)
	}
	if got := readProxy("HTTP_PROXY='192.0.2.8'\n"); got.Port != 80 || got.Host != "192.0.2.8" {
		t.Errorf("without port %+v", got)
	}
	if got := writeProxy(conf, gatectl.UpdateProxy{}); readProxy(got).Host != "" {
		t.Errorf("removed %q", got)
	}
	kept, err := newProxy(gatectl.UpdateProxy{Host: "Proxy.example.org", Port: 8080, User: "svc", HasPassword: true}, stored)
	if err != nil || kept.Password != "s3cret!" || kept.Host != "proxy.example.org" {
		t.Errorf("kept %+v %v", kept, err)
	}
	if none, err := newProxy(gatectl.UpdateProxy{Host: "proxy.example.org", Port: 1, HasPassword: true}, stored); err != nil || none.Password != "" {
		t.Errorf("without login %+v %v", none, err)
	}
	if p, err := newProxy(gatectl.UpdateProxy{Host: "other.example.org", Port: 3128, User: "svc", HasPassword: true}, stored); err == nil {
		t.Errorf("stored password for another proxy: %+v", p)
	}
	// What the installer accepts stays valid when the form sends it again.
	for _, good := range []string{"proxy:3128", "svc:a%b#c\"d:e@proxy:3128", "192.0.2.8"} {
		installed := readProxy("HTTP_PROXY='" + good + "'\n")
		form := installed
		form.Password = ""
		if p, err := newProxy(form, installed); err != nil || p != installed {
			t.Errorf("%s: %+v %v", good, p, err)
		}
	}
	for _, bad := range []gatectl.UpdateProxy{
		{User: "svc"}, {Host: "-proxy", Port: 1}, {Host: "a.example", Port: 0}, {Host: "a.example", Port: 70000},
		{Host: "a.example'", Port: 1}, {Host: "a.example", Port: 1, User: "svc"},
		{Host: "a.example", Port: 1, User: "a:b", Password: "x"}, {Host: "a.example", Port: 1, User: "a", Password: "x'y"},
		{Host: "a.example", Port: 1, User: "a", Password: "x@y"}, {Host: "a.example", Port: 1, User: "a", Password: "x\ny"},
	} {
		if p, err := newProxy(bad, gatectl.UpdateProxy{}); err == nil {
			t.Errorf("accepted %+v", p)
		}
	}
}
