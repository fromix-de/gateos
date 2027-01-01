package inventory

import (
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"strings"
	"testing"

	"github.com/fromix-de/gateos/internal/ctl/accounts"
)

func TestMounts(t *testing.T) {
	got := mounts("/dev/sd0a on / type ffs (local)\n/dev/sd0d on /tmp type ffs (local, nodev, nosuid)\nnoise\n")
	if len(got) != 2 || got[1].Path != "/tmp" || got[1].Type != "ffs" || got[1].Options != "local, nodev, nosuid" {
		t.Errorf("mounts = %+v", got)
	}
}

func TestListeners(t *testing.T) {
	const text = `USER     CMD          PID   FD MOUNT        INUM MODE         R/W    SZ|DV
root     sshd       42163    6* internet stream tcp 0xffff800000e59700 *:22
root     sshd       42163    7* internet6 stream tcp 0xffff800000e59420 *:22
_patchga patchgate  54837    9* internet stream tcp 0xffff800000e58e60 192.0.2.5:8443
_patchga patchgate  54837   13* internet stream tcp 0xffff800000eb45d0 192.0.2.5:8443 <-- 192.0.2.20:59970
_syslogd syslogd    74427    3* internet stream tcp 0xffff800000eb4e70 192.0.2.5:14385 --> 192.0.2.200:6514
_ntp     ntpd       63915    6* internet dgram udp 192.0.2.5:27678 <-> 192.0.2.1:123
_dhcp    dhcpleased  2465    4* internet dgram udp *:0
_unbound unbound    73261    3* internet dgram udp 127.0.0.1:53
_unbound unbound    73262    3* internet dgram udp 127.0.0.1:53
_squid   squid      82530   10* internet stream tcp 0xffff8000010c09f0 198.51.100.5:3128 rtable 1
_unbound unbound    46861    3* internet dgram udp 127.0.0.1:53 rtable 1
root     pflogd      1000    3* route raw 0 0x0
`
	got := listeners(text, []string{"root", "_patchgate", "_unbound"})
	var all []string
	for _, s := range got {
		all = append(all, fmt.Sprintf("%s %s %s %s %d", s.Protocol, s.Address, s.User, s.Program, s.Rdomain))
	}
	want := "tcp *:22 root sshd 0|tcp 192.0.2.5:8443 _patchgate patchgate 0|tcp 198.51.100.5:3128 _squid squid 1|" +
		"tcp6 *:22 root sshd 0|udp 127.0.0.1:53 _unbound unbound 0|udp 127.0.0.1:53 _unbound unbound 1"
	if strings.Join(all, "|") != want {
		t.Errorf("listeners = %q", all)
	}
	if fullName("_syslogx", []string{"_syslogx1", "_syslogx2"}) != "_syslogx" {
		t.Error("ambiguous name was completed")
	}
}

func TestUsers(t *testing.T) {
	const passwd = `root:*:0:0:daemon:0:0:Charlie &:/root:/bin/ksh
_ntp:*:83:83::0:0:NTP:/var/empty:/sbin/nologin
admin:$2b$12$abc:1001:1001::0:0:Administrator:/home/admin:/bin/ksh
`
	const group = "wheel:*:0:root,admin\nadmin:*:1001:\ngateadmin:*:1002:admin\n"
	logins, names, others := users(passwd, group)
	if len(logins) != 2 || len(names) != 3 || others != 1 {
		t.Fatalf("users = %+v, %v, %d", logins, names, others)
	}
	admin := logins[1]
	if !admin.Password || logins[0].Password || strings.Join(admin.Groups, ",") != "admin,wheel,gateadmin" || admin.home != "/home/admin" {
		t.Errorf("admin = %+v", admin)
	}
}

func TestPublicKeys(t *testing.T) {
	const kind = "ssh-ed25519"
	blob := binary.BigEndian.AppendUint32(nil, uint32(len(kind)))
	blob = append(append(blob, kind...), 1, 2, 3)
	key := kind + " " + base64.StdEncoding.EncodeToString(blob)
	got := accounts.PublicKeys("# note\n" + key + " me@example\nfrom=\"192.0.2.1\" " + key + "\nssh-ed25519 AAAA\n")
	if len(got) != 2 || got[0].Name != "me@example" || got[1].Name != `[from="192.0.2.1"]` || !strings.HasPrefix(got[0].Fingerprint, "SHA256:") ||
		got[0].Type != kind {
		t.Errorf("keys = %+v", got)
	}
	if _, ok := signifyKey("/etc/signify/a.pub", "untrusted comment: a\nRWQAAAA=\n"); !ok {
		t.Error("signify key not read")
	}
}

func TestRuleUsers(t *testing.T) {
	got := ruleUsers("pass out proto tcp all user = 0 flags S/SA\npass out proto udp all user = 53 keep state\npass out all user = 99",
		"root:x:0:0::0:0:Charlie:/root:/bin/ksh\ntoor:x:0:0::0:0::/root:/bin/ksh\n_unbound:*:53:53::0:0::/var/unbound:/sbin/nologin\nother:*:1:1::0:0::/:/bin/sh")
	if len(got) != 3 || got["0"] != "root" || got["53"] != "_unbound" || got["99"] != "" {
		t.Errorf("rule users = %v", got)
	}
}

func TestRuleTables(t *testing.T) {
	got := ruleTables("pass out proto udp from any to <out_ntp> port = 123\npass out proto tcp from any to <out_dns> port = 53\npass out proto udp from any to <out_dns> port = 53\npass in from <MGMT_HOSTS> to any")
	if len(got) != 2 || got[0] != "out_ntp" || got[1] != "out_dns" {
		t.Errorf("tables = %v", got)
	}
}
