package cli

import (
	"testing"

	"github.com/fromix-de/libgate/gatectl"
)

func TestParseOffsite(t *testing.T) {
	stored := gatectl.Offsite{Host: "a.example", Port: 22, User: "gate", Directory: "x", HostKey: "ssh-ed25519 AAAA", Hour: 2, Keep: 14}
	parse := func(args ...string) gatectl.Offsite {
		t.Helper()
		s, err := parseOffsite(stored, args)
		if err != nil {
			t.Fatal(args, err)
		}
		return s
	}
	if s := parse("server", "gate@b.example:2222", "/srv"); s.Host != "b.example" || s.Port != 2222 || s.Directory != "/srv" || s.HostKey != "" {
		t.Errorf("other server: %+v", s)
	}
	if s := parse("server", "other@a.example"); s.HostKey == "" || s.Directory != "" || s.User != "other" {
		t.Errorf("other user: %+v", s)
	}
	if s := parse("on"); !s.Enabled {
		t.Error("not switched on")
	}
	if s := parse("hour", "4"); s.Hour != 4 {
		t.Error("hour")
	}
	if s := parse("keep", "0"); s.Keep != 0 {
		t.Error("keep")
	}
	for _, bad := range [][]string{{"on", "x"}, {"server"}, {"server", "a.example"}, {"hostkey", "x"}, {"hour", "x"}, {"keep"}, {"passphrase", "secret"}, {"x"}} {
		if _, err := parseOffsite(stored, bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
