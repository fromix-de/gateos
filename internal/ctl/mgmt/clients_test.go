package mgmt

import (
	"context"
	"strings"
	"testing"
)

func TestSourceList(t *testing.T) {
	for in, want := range map[string]string{
		"10.0.0.0/24":                                 "10.0.0.0/24",
		"10.0.0.0/24, 192.0.2.7":                      "10.0.0.0/24, 192.0.2.7",
		"10.0.0.0/24\n192.0.2.7\r\n":                  "10.0.0.0/24, 192.0.2.7",
		"10.0.0.0/24, FD00:0:0:1::/64, 2001:db8:0::7": "10.0.0.0/24, fd00:0:0:1::/64, 2001:db8::7",
	} {
		if got, err := SourceList(in); err != nil || got != want {
			t.Errorf("SourceList(%q) = %q, %v", in, got, err)
		}
	}
	for _, in := range []string{"", " , ", "10.0.0.1/24", "10.0.0.0/8, 10.1.0.0/16", "0.0.0.0/0", "224.0.0.1", "fe80::1", "::/0", "::ffff:192.0.2.1", "fd00::1/64", "fd00::/48, fd00:0:0:1::/64", "net"} {
		if _, err := SourceList(in); err == nil {
			t.Errorf("SourceList(%q) accepted", in)
		}
	}
}

// The client list changes only its rule in patchgate.conf; the management
// sources stay as they are.
func TestClientsApply(t *testing.T) {
	s, base, loads := testSystem(t)
	err := s.apply(t.Context(), product.ClientsKey(), "198.51.100.0/24, 192.0.2.9", base.Revision, func(context.Context) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.read()
	if err != nil {
		t.Fatal(err)
	}
	if got.Primary != base.Primary || !strings.Contains(got.Related, "{ 198.51.100.0/24, 192.0.2.9 } to (em2) port 3128") ||
		!strings.Contains(got.Related, "{ "+old+", 203.0.113.7 } to (self) port 8443") || len(*loads) != 1 {
		t.Fatalf("%q %v", got.Related, *loads)
	}
	// A stale revision is refused.
	s2, _, _ := testSystem(t)
	if err := s2.apply(t.Context(), product.ClientsKey(), "198.51.100.0/24", "stale", func(context.Context) error { return nil }); err == nil {
		t.Error("stale revision accepted")
	}
}
