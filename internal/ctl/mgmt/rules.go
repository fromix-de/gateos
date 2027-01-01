// Package mgmt changes the sources of the management access (SSH and HTTPS)
// and of the proxy in the packet filter rules. It edits only the source lists
// of rules that match the templates of gateOS.
package mgmt

import (
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/fromix-de/gateos"
	"github.com/fromix-de/gateos/internal/change"
	"github.com/fromix-de/gateos/internal/profile"
	"github.com/fromix-de/libgate/gatectl"
)

const mainPF = "/etc/pf.conf"

type location struct {
	line       int
	start, end int
}

// keyManagement is the placeholder of the common sources of SSH and the web
// interface. That of the clients depends on the product (ClientsKey).
const keyManagement = "@MGMT_ACL@"

// keyIncludes is the placeholder of the line with the file of the product.
const keyIncludes = "@PF_INCLUDES@"

// keyServices is the placeholder for the interfaces of INT and EXT.
const keyServices = "@SERVICE_IFS@"

// serviceInterfaces names the interfaces of INT and EXT for a rule, like
// service_ifs of gateos-config. pf(4) loads one rule per list entry, even
// for equal ones, so a shared interface is named once.
func serviceInterfaces(internal, external string) string {
	if internal == external {
		return external
	}
	return "{ " + internal + ", " + external + " }"
}

// splitInterfaces is the reverse of serviceInterfaces.
func splitInterfaces(v string) (internal, external string, ok bool) {
	internal, external = v, v
	if list, found := strings.CutPrefix(v, "{ "); found {
		if list, found = strings.CutSuffix(list, " }"); !found {
			return "", "", false
		}
		if internal, external, found = strings.Cut(list, ", "); !found {
			return "", "", false
		}
	}
	return internal, external, device.MatchString(internal) && device.MatchString(external)
}

// sameServices reports whether the interfaces of a rule are those that the
// lines before it name for INT and EXT. In a pair the service address is on
// a carp(4) interface above the card.
func sameServices(v string, values map[string]string) bool {
	internal, external, ok := splitInterfaces(v)
	service, ext := values["@INT_SERVICE@"], values["@EXT_IF@"]
	return ok && (service == "" || service == "("+internal+")" || strings.HasPrefix(service, "(carp")) && (ext == "" || ext == external)
}

// serviceAddress is the address clients use for the product. The rule names the
// interface as "(carp0)", so that it follows an address change; people need
// the address. It is empty when the interface has none.
func serviceAddress(service string, addresses func(string) ([]net.Addr, error)) string {
	name, isInterface := strings.CutPrefix(service, "(")
	if !isInterface {
		return service
	}
	list, err := addresses(strings.TrimSuffix(name, ")"))
	if err != nil {
		return ""
	}
	return strings.Join(Hosts(list), ", ")
}

// Hosts returns the addresses services listen on, IPv4 first. The link-local
// ones of IPv6 belong to the card and are none.
func Hosts(list []net.Addr) []string {
	var four, six []string
	for _, a := range list {
		n, ok := a.(*net.IPNet)
		switch {
		case !ok || n.IP.To4() == nil && n.IP.IsLinkLocalUnicast():
		case n.IP.To4() != nil:
			four = append(four, n.IP.String())
		default:
			six = append(six, n.IP.String())
		}
	}
	return append(four, six...)
}

var errNoClients = gatectl.Errorf("this system has no service for clients")

// NetPending is the record of an open network change (package netcfg).
const NetPending = change.Dir + "/net-pending.json"

// matchAll matches every active line against the template and returns the
// locations of all placeholders in file order. Repeated values must agree,
// across both files when values is passed on.
func matchAll(text, profile string, values map[string]string) (map[string][]location, error) {
	found := map[string][]location{}
	rules := strings.Split(profile, "\n")
	pos := 0
	for i, raw := range strings.Split(text, "\n") {
		line := strings.Trim(raw, " \t")
		if strings.HasPrefix(line, "#") && strings.HasSuffix(line, "\\") {
			return nil, gatectl.Errorf("ambiguous continuation in line %d", i+1)
		}
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		for pos < len(rules) && (strings.TrimSpace(rules[pos]) == "" || strings.HasPrefix(strings.TrimSpace(rules[pos]), "#")) {
			pos++
		}
		if pos == len(rules) {
			return nil, gatectl.Errorf("additional rule in line %d", i+1)
		}
		rule := strings.TrimSpace(rules[pos])
		pos++
		keys := placeholder.FindAllString(rule, -1)
		if len(keys) == 0 {
			if line != rule {
				return nil, gatectl.Errorf("local modification in line %d", i+1)
			}
			continue
		}
		// Only trusted, embedded template text becomes a pattern.
		pattern := placeholder.ReplaceAllString(regexp.QuoteMeta(rule), "(.+?)")
		offsets := regexp.MustCompile("^" + pattern + "$").FindStringSubmatchIndex(line)
		if offsets == nil {
			return nil, gatectl.Errorf("different rule in line %d", i+1)
		}
		for j, key := range keys {
			start, end := offsets[2*j+2], offsets[2*j+3]
			value := line[start:end]
			if !validField(key, value) || (values[key] != "" && values[key] != value) ||
				(key == keyServices && !sameServices(value, values)) {
				return nil, gatectl.Errorf("invalid or inconsistent value for %s in line %d", key, i+1)
			}
			values[key] = value
			indent := strings.Index(raw, line)
			found[key] = append(found[key], location{i + 1, indent + start, indent + end})
		}
	}
	for _, line := range rules[pos:] {
		if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "#") {
			return nil, gatectl.Errorf("a rule is missing")
		}
	}
	return found, nil
}

// match matches both files against the templates of the profile. The error
// names the file.
func match(p profile.Profile, s change.Snapshot, values map[string]string) (main, product map[string][]location, err error) {
	if main, err = matchAll(s.Primary, gateos.PFTemplate, values); err != nil {
		return nil, nil, gatectl.Errorf("%s: %w", mainPF, err)
	}
	if values[keyIncludes] != p.Include() {
		return nil, nil, gatectl.Errorf("%s: the rules of %s are not included", mainPF, p.Title())
	}
	if product, err = matchAll(s.Related, p.Rules, values); err != nil {
		return nil, nil, gatectl.Errorf("%s: %w", p.PFFile(), err)
	}
	return main, product, nil
}

// WithRoles names other cards for the roles INT and EXT in both files, and
// the interface with the address for the clients. The
// files may still name different cards, after an interruption between them.
func WithRoles(p profile.Profile, base change.Snapshot, internal, external, service string) (change.Snapshot, error) {
	next := map[string]string{"@EXT_IF@": external, "@INT_SERVICE@": "(" + service + ")", keyServices: serviceInterfaces(internal, external)}
	values := map[string]string{}
	out := base
	for _, f := range []struct {
		text    *string
		profile string
	}{{&out.Primary, gateos.PFTemplate}, {&out.Related, p.Rules}} {
		found, err := matchAll(*f.text, f.profile, values)
		if err != nil {
			return base, gatectl.Errorf("the rules differ from the template of gateOS, the roles can only be changed in the files: %w", err)
		}
		for key := range next {
			delete(values, key)
		}
		type edit struct {
			location
			value string
		}
		var edits []edit
		for key, value := range next {
			if !validField(key, value) {
				return base, gatectl.Errorf("invalid interface %q", value)
			}
			for _, at := range found[key] {
				edits = append(edits, edit{at, value})
			}
		}
		// From the end of a line, so that earlier columns stay valid.
		slices.SortFunc(edits, func(a, b edit) int { return b.start - a.start })
		for _, e := range edits {
			*f.text = e.edit(*f.text, e.value)
		}
	}
	return out, nil
}

var placeholder = regexp.MustCompile("@[A-Z_]+@")
var productInclude = regexp.MustCompile(`^include "/etc/pf\.d/[a-z]+\.conf"$`)
var device = regexp.MustCompile("^[a-z][a-z0-9]*[0-9]$")

func validField(key, v string) bool {
	switch key {
	case "@MGMT_IF@", "@EXT_IF@":
		return device.MatchString(v)
	case keyServices:
		_, _, ok := splitInterfaces(v)
		return ok
	case keyIncludes:
		return productInclude.MatchString(v)
	case "@INT_SERVICE@":
		return len(v) > 2 && v[0] == '(' && v[len(v)-1] == ')' && device.MatchString(v[1:len(v)-1])
	}
	if strings.HasSuffix(key, "_ACL@") {
		for item := range strings.SplitSeq(v, ", ") {
			if _, ok := network(item); !ok {
				return false
			}
		}
		return true
	}
	return false
}

func network(s string) (netip.Prefix, bool) {
	if !strings.Contains(s, "/") {
		if strings.Contains(s, ":") {
			s += "/128"
		} else {
			s += "/32"
		}
	}
	p, err := netip.ParsePrefix(s)
	return p, err == nil && !p.Addr().Is4In6() && p == p.Masked() && p.String() == s
}

func (l location) edit(text, value string) string {
	lines := strings.Split(text, "\n")
	line := lines[l.line-1]
	lines[l.line-1] = line[:l.start] + value + line[l.end:]
	return strings.Join(lines, "\n")
}

// propose returns both files with the complete new source list ("a, b") for
// the placeholder key. The list of the management access stands in both
// files, that of the clients only in the file of the
// product.
func propose(p profile.Profile, base change.Snapshot, key, list string) (change.Snapshot, error) {
	if key == "" {
		return base, errNoClients
	}
	next, err := SourceList(list)
	if err != nil {
		return base, err
	}
	values := map[string]string{}
	main, web, err := match(p, base, values)
	if err != nil {
		return base, err
	}
	if values[key] == next {
		return base, gatectl.Errorf("these sources are already set")
	}
	out := base
	places := 0
	for _, f := range []struct {
		text  *string
		found []location
	}{{&out.Primary, main[key]}, {&out.Related, web[key]}} {
		for _, at := range f.found {
			*f.text = at.edit(*f.text, next)
			places++
		}
	}
	if want := strings.Count(gateos.PFTemplate+p.Rules, key); want == 0 || places != want {
		return base, gatectl.Errorf("unexpected number of rules with %s", key)
	}
	checked := map[string]string{}
	if _, _, err = match(p, out, checked); err == nil && checked[key] != next {
		err = gatectl.Errorf("unexpected number of rules with %s", key)
	}
	return out, err
}

// Redirect only the active include, even if a comment repeats its text.
func stagePF(p profile.Profile, dir string, s change.Snapshot) (string, error) {
	path := filepath.Join(dir, filepath.Base(p.PFFile()))
	text, err := redirectInclude(s.Primary, p.Include(), path)
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(path, []byte(s.Related), 0600); err != nil {
		return "", err
	}
	return text, nil
}

// redirectInclude replaces the only active line include by one for path.
func redirectInclude(primary, include, path string) (string, error) {
	lines := strings.Split(primary, "\n")
	found := false
	for i, line := range lines {
		if strings.Trim(line, " \t") == include {
			if found {
				return "", gatectl.Errorf("more than one include of the product rules")
			}
			found = true
			lines[i] = `include "` + path + `"`
		}
	}
	if !found {
		return "", gatectl.Errorf("the include of the product rules is missing")
	}
	return strings.Join(lines, "\n"), nil
}

func validatePF(p profile.Profile) func(string, change.Snapshot) error {
	return func(dir string, s change.Snapshot) error {
		text, err := stagePF(p, dir, s)
		if err != nil {
			return err
		}
		return change.ValidateFile(dir, "pf.conf", text, "/sbin/pfctl", "-nf")
	}
}

// maxSources limits the list of a rule.
const maxSources = 64

// SourceList checks a list of sources, separated by commas, spaces
// or line breaks, and returns it in the form of the rule ("a, b").
func SourceList(list string) (string, error) {
	var items []string
	var nets []netip.Prefix
	for _, item := range strings.FieldsFunc(list, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\r' || r == '\t' }) {
		// The rule names an IPv6 address in its short form.
		if a, err := netip.ParseAddr(item); err == nil {
			item = a.String()
		} else if p, err := netip.ParsePrefix(item); err == nil {
			item = p.String()
		}
		p, ok := network(item)
		if ok && p.Bits() == 0 {
			return "", gatectl.Errorf("%s would allow every address, name the networks", item)
		}
		if !ok || !p.Addr().IsGlobalUnicast() || p.Addr().Is4() && (p.Addr().As4()[0] == 0 || p.Addr().As4()[0] >= 224) {
			return "", gatectl.Errorf("%q is neither an IP address nor a network with prefix", item)
		}
		for _, n := range nets {
			if n.Overlaps(p) {
				return "", gatectl.Errorf("%s overlaps with %s", item, n)
			}
		}
		nets = append(nets, p)
		items = append(items, item)
	}
	if len(items) == 0 {
		return "", gatectl.Errorf("give at least one source")
	}
	if len(items) > maxSources {
		return "", gatectl.Errorf("at most %d sources", maxSources)
	}
	return strings.Join(items, ", "), nil
}
