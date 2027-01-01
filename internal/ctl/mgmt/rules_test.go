package mgmt

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fromix-de/gateos"
	"github.com/fromix-de/gateos/internal/change"
	"github.com/fromix-de/gateos/internal/profile"
)

const old = "192.0.2.0/25"
const next = "198.51.100.0/25"

// product is the profile of the fixture.
var product = func() profile.Profile {
	p, err := profile.Find("patchgate")
	if err != nil {
		panic(err)
	}
	return p
}()

func fixture() change.Snapshot {
	r := strings.NewReplacer("@MGMT_IF@", "em0", "@EXT_IF@", "em1", "@MGMT_ACL@", old+", 203.0.113.7", "@PF_INCLUDES@", product.Include(), "@PATCHGATE_ACL@", old, "@INT_SERVICE@", "(em2)", "@SERVICE_IFS@", "{ em2, em1 }")
	return change.Snapshot{Primary: "# local " + old + "\n" + r.Replace(gateos.PFTemplate), Related: r.Replace(product.Rules), Revision: "rev"}
}

func TestServiceAddress(t *testing.T) {
	addresses := func(name string) ([]net.Addr, error) {
		switch name {
		case "carp1":
			return []net.Addr{
				&net.IPNet{IP: net.ParseIP("fe80::1"), Mask: net.CIDRMask(64, 128)},
				&net.IPNet{IP: net.ParseIP("192.0.2.10"), Mask: net.CIDRMask(24, 32)}}, nil
		case "em2":
			return nil, nil
		}
		return nil, errors.New("no such interface")
	}
	for service, want := range map[string]string{"(carp1)": "192.0.2.10", "(em2)": "", "(em9)": "", "192.0.2.1": "192.0.2.1", "": ""} {
		if got := serviceAddress(service, addresses); got != want {
			t.Errorf("%q: %q, want %q", service, got, want)
		}
	}
}

func TestPropose(t *testing.T) {
	base := fixture()
	got, err := propose(product, base, keyManagement, "198.51.100.0/25\n203.0.113.7")
	if err != nil {
		t.Fatal(err)
	}
	from, to := "{ "+old+", 203.0.113.7 }", "{ "+next+", 203.0.113.7 }"
	if got.Primary != strings.Replace(base.Primary, from, to, 1) || got.Related != strings.Replace(base.Related, from, to, 1) || got.Primary == base.Primary || got.Related == base.Related {
		t.Error("unrelated line changed or a rule missed")
	}
	back, err := propose(product, got, keyManagement, old+", 203.0.113.7")
	if err != nil || back.Primary != base.Primary || back.Related != base.Related {
		t.Error("the way back differs", err)
	}
	for _, bad := range []string{"", old + ", 203.0.113.7", "0.0.0.0/0", "127.0.0.1", "any", next + "\npass in all"} {
		if _, err := propose(product, base, keyManagement, bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestRejectAmbiguousRules(t *testing.T) {
	b := fixture()
	for _, pair := range [][2]string{
		{b.Primary + "\npass in all", b.Related},
		{b.Primary, b.Related + "\nblock all"},
		{strings.Replace(b.Primary, "port 22 ", "port 2222 ", 1), b.Related},
		{strings.Replace(b.Primary, product.PFFile(), "/etc/extra", 1), b.Related},
		{b.Primary, strings.Replace(b.Related, old, next, 1)},
		{b.Primary, strings.Replace(b.Related, "em0", "em9", 1)},
		{b.Primary, strings.Replace(b.Related, "8443", "8444", 1)},
		{b.Primary, strings.Replace(b.Related, "3128", "3129", 1)},
		{"# note\\\n" + b.Primary, b.Related},
		{b.Primary, ""},
	} {
		if _, err := propose(product, change.Snapshot{Primary: pair[0], Related: pair[1]}, keyManagement, next); err == nil {
			t.Error("ambiguous profile accepted")
		}
	}
}

func TestPrivateInclude(t *testing.T) {
	const include = `include "/etc/pf.d/patchgate.conf"`
	for _, eol := range []string{"", "\n"} {
		dir := t.TempDir()
		s := fixture()
		s.Primary = "# " + include + "\n" + strings.TrimSuffix(s.Primary, "\n") + eol
		text, err := stagePF(product, dir, s)
		if err != nil {
			t.Fatal(err)
		}
		private := filepath.Join(dir, "patchgate.conf")
		if !strings.HasPrefix(text, "# "+include+"\n") || !strings.HasSuffix(text, `include "`+private+`"`+eol) {
			t.Error("wrong active include")
		}
		data, err := os.ReadFile(private)
		if err != nil || string(data) != s.Related {
			t.Fatal("wrong include contents")
		}
	}
	for _, bad := range []string{"# " + include, include + "\n" + include} {
		if _, err := stagePF(product, t.TempDir(), change.Snapshot{Primary: bad}); err == nil {
			t.Fatal("ambiguous include")
		}
	}
}

func TestEndOfFileComment(t *testing.T) {
	if !strings.HasSuffix(gateos.PFTemplate, "\n") {
		t.Fatal("PF template must end with newline")
	}
	base := strings.TrimSuffix(fixture().Primary, "\n")
	for _, suffix := range []string{"", "\n# local edit\n", "# local edit\n"} {
		_, err := matchAll(base+suffix, gateos.PFTemplate, map[string]string{})
		if (err != nil) != strings.HasPrefix(suffix, "#") {
			t.Errorf("%q: %v", suffix, err)
		}
	}
}

// A system without a product has no clients; everything else works alike.
func TestWithoutProduct(t *testing.T) {
	p, err := profile.Find(profile.Base)
	if err != nil {
		t.Fatal(err)
	}
	r := strings.NewReplacer("@MGMT_IF@", "em0", "@EXT_IF@", "em1", "@MGMT_ACL@", old, "@PF_INCLUDES@", p.Include())
	base := change.Snapshot{Primary: r.Replace(gateos.PFTemplate), Related: r.Replace(p.Rules)}
	got, err := propose(p, base, keyManagement, next)
	if err != nil || strings.Count(got.Primary, next) != 1 || got.Related != base.Related {
		t.Errorf("management sources: %v", err)
	}
	if _, err = propose(p, base, p.ClientsKey(), next); !errors.Is(err, errNoClients) {
		t.Errorf("client sources: %v", err)
	}
	if got, err = WithRoles(p, base, "em2", "em3", "em2"); err != nil || !strings.Contains(got.Primary, "loginterface em3") {
		t.Errorf("roles: %v", err)
	}
	if _, err = propose(product, base, keyManagement, next); err == nil {
		t.Error("rules of another product accepted")
	}
	if now, local := migrate(p, base, change.Snapshot{Primary: gateos.PFTemplate, Related: p.Rules}); len(local) != 0 || now != base {
		t.Errorf("templates: %v", local)
	}
}
