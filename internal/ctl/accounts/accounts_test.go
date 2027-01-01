package accounts

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestValidName(t *testing.T) {
	for _, ok := range []string{"admin", "m-mueller", "a_b1"} {
		if ValidName(ok) != nil {
			t.Errorf("%s refused", ok)
		}
	}
	for _, bad := range []string{"root", "_patchgate", "Admin", "a.b", "1abc", "", strings.Repeat("a", 32)} {
		if ValidName(bad) == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestValidHash(t *testing.T) {
	good := "$2a$12$" + strings.Repeat("a", 53)
	if ValidHash(good) != nil || ValidHash("$1$abc") == nil || ValidHash(good+"x") == nil {
		t.Fatal("hash check")
	}
}

func TestNormalizeKey(t *testing.T) {
	key := "ssh-ed25519   AAAAC3NzaC1lZDI1NTE5AAAAIGtestkeytestkeytestkeytestkeytestkey  user@host"
	got, err := NormalizeKey(key)
	if err != nil || got != "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGtestkeytestkeytestkeytestkeytestkey user@host" {
		t.Fatalf("%q %v", got, err)
	}
	for _, bad := range []string{`from="10.0.0.1" ` + got, "ssh-dss AAAAB3NzaC1kc3MAAACBAtestkeytestkeytestkeytestkeytestkey", "ssh-ed25519 short"} {
		if _, err := NormalizeKey(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestMembers(t *testing.T) {
	list, ok := members(strings.NewReader("wheel:*:0:root,admin\ngateadmin:*:1001:admin,m-mueller\nempty:*:5:\n"), "gateadmin")
	if !ok || strings.Join(list, " ") != "admin m-mueller" {
		t.Fatalf("%v %v", list, ok)
	}
	if list, ok = members(strings.NewReader("empty:*:5:\n"), "empty"); !ok || list != nil {
		t.Fatal("empty group")
	}
}

func TestChanges(t *testing.T) {
	key := func(c string) string {
		return "ssh-ed25519 " + base64.StdEncoding.EncodeToString([]byte("\x00\x00\x00\x0bssh-ed25519"+c))
	}
	a, b := key("a"), key("b")
	print := func(k string) string { return PublicKeys(k)[0].Fingerprint }
	for _, tt := range []struct {
		created, password bool
		old, next, want   string
	}{
		{true, true, "", a, "created, key added " + print(a)},
		{false, true, a, a + " other comment", "password changed"},
		{false, false, "# note\n" + a, b, "key added " + print(b) + ", key removed " + print(a)},
		{false, false, a, a, "unchanged"},
	} {
		if got := changes(tt.created, tt.password, tt.old, tt.next); got != tt.want {
			t.Errorf("got %q, want %q", got, tt.want)
		}
	}
}

func TestWithHash(t *testing.T) {
	const text = "root:x:0:0:daemon:0:0:Charlie &:/root:/bin/ksh\nanna:old:1000:1000:staff:0:0:Anna:/home/anna:/bin/ksh\nannabel:other:1001:1001:staff:0:0::/home/annabel:/bin/ksh\n"
	got, err := withHash(text, "anna", "new")
	if want := strings.Replace(text, "anna:old:", "anna:new:", 1); err != nil || got != want {
		t.Errorf("%q, %v", got, err)
	}
	for _, name := range []string{"ann", "nobody"} {
		if _, err := withHash(text, name, "new"); err == nil {
			t.Errorf("account %s accepted", name)
		}
	}
	if _, err := withHash("anna:old:1000\n", "anna", "new"); err == nil {
		t.Error("damaged entry accepted")
	}
}
