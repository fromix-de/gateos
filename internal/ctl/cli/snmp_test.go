package cli

import (
	"reflect"
	"strings"
	"testing"

	"github.com/fromix-de/libgate/gatectl"
)

func TestParseSNMP(t *testing.T) {
	stored := gatectl.SNMP{Sources: []string{"192.0.2.10"}, Port: 161, User: "monitor", Hash: "sha256", V2c: true}
	for args, change := range map[string]func(*gatectl.SNMP){
		"on":                           func(s *gatectl.SNMP) { s.Enabled = true },
		"off":                          func(*gatectl.SNMP) {},
		"source 192.0.2.1 192.0.2.2":   func(s *gatectl.SNMP) { s.Sources = []string{"192.0.2.1", "192.0.2.2"} },
		"user other sha512":            func(s *gatectl.SNMP) { s.User, s.Hash = "other", "sha512" },
		"user none":                    func(s *gatectl.SNMP) { s.User = "" },
		"community none":               func(s *gatectl.SNMP) { s.V2c = false },
		"community":                    func(*gatectl.SNMP) {},
		"port 1161":                    func(s *gatectl.SNMP) { s.Port = 1161 },
		"arp on":                       func(s *gatectl.SNMP) { s.ARP = true },
		"location Main building, r. 1": func(s *gatectl.SNMP) { s.Location = "Main building, r. 1" },
	} {
		want := stored
		change(&want)
		if got, err := parseSNMP(stored, strings.Fields(args)); err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %+v, %v", args, got, err)
		}
	}
	// A community as an argument would stand in the list of processes.
	for _, args := range []string{"community secret-community", "on now", "source", "user", "port x", "port 0", "arp", "arp maybe", "trap 192.0.2.1", "user a\"b", "user monitor md5"} {
		if _, err := parseSNMP(stored, strings.Fields(args)); err == nil {
			t.Errorf("%s accepted", args)
		}
	}
}
