package sysset

import (
	"testing"

	"github.com/fromix-de/gateos/internal/ctl/accounts"
	"github.com/fromix-de/libgate/gatectl"
)

func TestWithKeyOnly(t *testing.T) {
	const conf = "# comment\nPermitRootLogin no\nPasswordAuthentication yes\n"
	on := withKeyOnly(conf, true)
	if want := sshMark + "\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n" + conf; on != want {
		t.Fatalf("%q", on)
	}
	if again := withKeyOnly(on, true); again != on {
		t.Errorf("not repeatable: %q", again)
	}
	if off := withKeyOnly(on, false); off != conf {
		t.Errorf("off: %q", off)
	}
	if off := withKeyOnly(conf, false); off != conf {
		t.Errorf("lines of the administrator changed: %q", off)
	}
}

func TestKeyOnly(t *testing.T) {
	for text, want := range map[string]bool{
		"port 22\npasswordauthentication no\nkbdinteractiveauthentication no\n":  true,
		"Port 22\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n":  true, // OpenBSD 8.0
		"port 22\npasswordauthentication no\nkbdinteractiveauthentication yes\n": false,
		"passwordauthentication yes\nkbdinteractiveauthentication no\n":          false,
		"": false,
	} {
		if keyOnly(text) != want {
			t.Errorf("%q: not %v", text, want)
		}
	}
}

func TestKeyProven(t *testing.T) {
	const key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f"
	admins := []gatectl.Account{{Name: "other"}, {Name: "admin", Keys: []string{key}}}
	print := accounts.PublicKeys(key)[0].Fingerprint
	line := func(what, name, sum string) string {
		return "Dec 31 10:00:00 gate sshd-session[123]: " + what + " for " + name + " from 192.0.2.7 port 50000 ssh2: ED25519 " + sum + "\n"
	}
	for name, tt := range map[string]struct {
		log  string
		want bool
	}{
		"proven":        {line("Accepted publickey", "admin", print), true},
		"removed key":   {line("Accepted publickey", "admin", "SHA256:other"), false},
		"other account": {line("Accepted publickey", "other", print), false},
		"refused":       {line("Failed publickey", "admin", print), false},
		"empty":         {"", false},
	} {
		if got := keyProven(tt.log, admins); got != tt.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}
