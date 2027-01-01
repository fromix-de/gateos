package mgmt

import (
	"strings"
	"testing"

	"github.com/fromix-de/gateos"
)

func TestWithRoles(t *testing.T) {
	base := fixture() // MGMT em0, EXT em1, INT em2
	next, err := WithRoles(product, base, "vio10", "vio11", "vio10")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"set loginterface vio11", `ext_if        =     "vio11"`, `mgmt_if       =     "em0"`} {
		if !strings.Contains(next.Primary, want) {
			t.Errorf("pf.conf without %q", want)
		}
	}
	for _, want := range []string{"to (vio10) port 3128", "on { vio10, vio11 }", "on em0 proto tcp"} {
		if !strings.Contains(next.Related, want) {
			t.Errorf("patchgate.conf without %q:\n%s", want, next.Related)
		}
	}
	// pf(4) loads a rule per list entry: a shared card is named once.
	shared, err := WithRoles(product, next, "em0", "em0", "em0")
	if err != nil || !strings.Contains(shared.Related, "pass out quick on em0 proto tcp to <out_proxy>") {
		t.Errorf("shared card: %v\n%s", err, shared.Related)
	}
	// The rule must name the cards of the other lines.
	for _, wrong := range []string{"em7", "{ em0, em7 }", "{ em7, em0 }", "{ em0 }", "{ em0, em0, em0 }"} {
		values := map[string]string{}
		if _, err := matchAll(shared.Primary, gateos.PFTemplate, values); err != nil {
			t.Fatal(err)
		}
		foreign := strings.Replace(shared.Related, "out quick on em0 proto", "out quick on "+wrong+" proto", 1)
		if _, err := matchAll(foreign, product.Rules, values); err == nil {
			t.Errorf("%q accepted", wrong)
		}
	}
	back, err := WithRoles(product, next, "em2", "em1", "em2")
	if err != nil || back.Primary != base.Primary || back.Related != base.Related {
		t.Errorf("way back differs: %v", err)
	}
	base.Primary += "pass in quick from any\n"
	if _, err = WithRoles(product, base, "em2", "em2", "em2"); err == nil {
		t.Error("local rules accepted")
	}
	if _, err = WithRoles(product, fixture(), "em2; pass", "em2", "em2"); err == nil {
		t.Error("invalid card accepted")
	}
}
