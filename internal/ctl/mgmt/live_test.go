package mgmt

import (
	"errors"
	"strings"
	"testing"
)

func TestCompareLive(t *testing.T) {
	const rules = "block drop log all\npass in from <MGMT_HOSTS>\n"
	const preview = "set skip on { lo }\ntable <MGMT_HOSTS> const { 192.0.2.0/25 203.0.113.7 }\n" + rules
	const table = "   203.0.113.7/32\n   " + old + "\n"
	for _, tc := range []struct{ name, key, value string }{
		{"valid", "", ""},
		{"host without prefix", "-t MGMT_HOSTS -T show", old + "\n203.0.113.7\n"},
		{"valid with included files", "-nvf", strings.Replace(preview, rules, "table <snmp_hosts> const { 192.0.2.9 }\nout_ports = \"{ 53 }\"\n"+rules, 1)},
		{"disabled", "-si", "Status: Disabled\n"},
		{"empty preview", "-nvf", ""},
		{"empty active rules", "-sr", ""},
		{"unknown format", "-nvf", rules},
		{"missing rules", "-nvf", "header\ntable <MGMT_HOSTS> const { }\n"},
		{"extra rule", "-sr", "pass all\n" + rules},
		{"missing rule", "-sr", "pass in from <MGMT_HOSTS>\n"},
		{"missing host", "-t MGMT_HOSTS -T show", old + "\n"},
		{"extra host", "-t MGMT_HOSTS -T show", table + "203.0.113.8\n"},
		{"negation", "-t MGMT_HOSTS -T show", "!" + table},
		{"duplicate", "-t MGMT_HOSTS -T show", table + old + "\n"},
		{"error", "-sr", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := compareLive("copy", fixture(), func(args ...string) (string, error) {
				k := strings.Join(args, " ")
				if k == "-nvf copy" {
					k = "-nvf"
				}
				if k == tc.key {
					if tc.name == "error" {
						return "", errors.New("query failed")
					}
					return tc.value, nil
				}
				switch k {
				case "-nvf":
					return preview, nil
				case "-sr":
					return rules, nil
				case "-t MGMT_HOSTS -T show":
					return table, nil
				case "-si":
					return "Status: Enabled for 0 days\n", nil
				}
				t.Fatalf("unexpected query %s", k)
				return "", nil
			})
			if (err == nil) != (strings.HasPrefix(tc.name, "valid") || tc.name == "host without prefix") {
				t.Fatal(err)
			}
		})
	}
}
