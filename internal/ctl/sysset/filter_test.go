package sysset

import (
	"slices"
	"testing"
)

func TestSplitServices(t *testing.T) {
	services, switches := splitServices([]string{"check_quotas", "cron", "library_aslr", "pf", "pflogd"})
	if !slices.Equal(services, []string{"cron", "pflogd"}) || !slices.Equal(switches, []string{"check_quotas", "library_aslr"}) {
		t.Errorf("services %v, switches %v", services, switches)
	}
}

func TestParseFilter(t *testing.T) {
	const on = "Status: Enabled for 0 days 13:30:21              Debug: err\n\nInterface Stats"
	for _, c := range []struct {
		info, rules string
		active      bool
		count       int
	}{
		{on, "block drop log all\npass out all flags S/SA", true, 2},
		{on, "", false, 0},
		{"Status: Disabled for 0 days 00:00:05   Debug: err", "block drop all", false, 1},
	} {
		f, err := parseFilter(c.info, c.rules)
		if err != nil || f.Active() != c.active || f.Rules != c.count {
			t.Errorf("%q, %q: %+v, %v", c.info, c.rules, f, err)
		}
	}
	if _, err := parseFilter("", ""); err == nil {
		t.Error("unknown output accepted")
	}
}
