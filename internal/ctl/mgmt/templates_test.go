package mgmt

import (
	"strings"
	"testing"

	"github.com/fromix-de/gateos"
	"github.com/fromix-de/gateos/internal/change"
)

func TestMigrate(t *testing.T) {
	// The earlier templates lack a rule and have another comment.
	older := func(s string) string {
		return "# earlier version\n" + strings.Replace(s, "_pkgfetch, _file }", "_pkgfetch }", 1)
	}
	templates := change.Snapshot{Primary: older(gateos.PFTemplate), Related: product.Rules}
	now := fixture()
	now.Primary = strings.TrimPrefix(now.Primary, "# local "+old+"\n")
	before := change.Snapshot{Primary: older(now.Primary), Related: now.Related, Revision: "rev"}
	if before.Primary == "# earlier version\n"+now.Primary {
		t.Fatal("the fixture does not change a rule")
	}
	if next, local := migrate(product, before, templates); len(local) != 0 || next != now {
		t.Errorf("unchanged files do not follow the templates: %v", local)
	}
	// Already the new rules, whatever the old templates and comments are.
	noted := now
	noted.Primary += "# note\n"
	if next, local := migrate(product, noted, templates); len(local) != 0 || next != noted {
		t.Errorf("current files changed: %v", local)
	}
	// Local changes, also a comment, keep the file; the other one still
	// tells the values for the proposal.
	for _, edit := range []string{"pass in all\n", "# note\n"} {
		edited := before
		edited.Primary += edit
		next, local := migrate(product, edited, templates)
		if len(local) != 1 || !local[mainPF] || next.Related != before.Related {
			t.Errorf("%q: %v", edit, local)
		}
		if !strings.Contains(next.Primary, "_file }") || !strings.Contains(next.Primary, "{ "+old+", 203.0.113.7 }") {
			t.Errorf("%q: proposal without values", edit)
		}
	}
	// Both outdated, one of them changed: both stay and both are reported.
	olderWeb := func(s string) string { return strings.Replace(s, "user _squid modulate", "user _squid", 1) }
	templates.Related = olderWeb(product.Rules)
	both := change.Snapshot{Primary: before.Primary + "pass in all\n", Related: olderWeb(now.Related), Revision: "rev"}
	_, local := migrate(product, both, templates)
	if own, kept := local[product.PFFile()]; !local[mainPF] || own || !kept {
		t.Errorf("file kept with a changed one not reported: %v", local)
	}
}
