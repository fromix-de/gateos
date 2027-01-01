package dns

import (
	"fmt"
	"net/netip"
	"strings"

	"github.com/fromix-de/libgate/gatectl"
)

// Only accept the static profile emitted by gateos-config. Never interpret
// arbitrary Unbound syntax, expand includes, or regenerate the server block.
const staticProfile = `server:
interface: 127.0.0.1
access-control: 127.0.0.0/8 allow
do-ip6: %s
hide-identity: yes
hide-version: yes
module-config: "iterator"
pidfile: "/var/run/unbound.%d.pid"
remote-control:
control-enable: no
forward-zone:
name: "."`

const ip6Off, ip6On = "do-ip6: no", "do-ip6: yes"

type resolver struct {
	address string
	line    int
}

func validAddress(s string) bool {
	ip, err := netip.ParseAddr(s)
	if err != nil || ip.Is4In6() || !ip.IsGlobalUnicast() || ip.String() != s {
		return false
	}
	if ip.Is6() {
		return true
	}
	first := ip.As4()[0]
	return first != 0 && first < 224
}

// profileOf returns the static profile for the DNS servers of a routing
// domain. unbound(8) speaks IPv6 only for a server that needs it.
func profileOf(rdomain int, ip6 bool) string {
	word := "no"
	if ip6 {
		word = "yes"
	}
	return fmt.Sprintf(staticProfile, word, rdomain)
}

func isIP6(server string) bool { return strings.Contains(server, ":") }

// parseProfile reads the resolver of the services (routing domain 1).
func parseProfile(text string) ([]resolver, error) { return parseStatic(text, 1) }

// parseStatic reads the static profile of a routing domain.
func parseStatic(text string, rdomain int) ([]resolver, error) {
	expected := strings.Split(profileOf(rdomain, false), "\n")
	ip6 := false
	var servers []resolver
	seen := map[string]bool{}
	for i, line := range strings.Split(text, "\n") {
		raw, _, comment := strings.Cut(line, "#")
		// A suffix such as address#name can be a TLS authentication name.
		if comment && raw != "" && !strings.HasSuffix(raw, " ") && !strings.HasSuffix(raw, "\t") {
			return nil, gatectl.Errorf("line %d contains an ambiguous suffix", i+1)
		}
		value := strings.Trim(raw, " \t")
		if value == "" {
			continue
		}
		if len(expected) > 0 {
			if expected[0] == ip6Off && value == ip6On {
				ip6 = true
			} else if value != expected[0] {
				return nil, gatectl.Errorf("line %d differs from the static profile", i+1)
			}
			expected = expected[1:]
			continue
		}
		addr, ok := strings.CutPrefix(value, "forward-addr:")
		addr = strings.Trim(addr, " \t")
		if !ok || !validAddress(addr) || seen[addr] || isIP6(addr) && !ip6 {
			return nil, gatectl.Errorf("line %d contains another directive or an invalid or repeated server address", i+1)
		}
		seen[addr] = true
		servers = append(servers, resolver{addr, i + 1})
	}
	if len(servers) == 0 {
		return nil, gatectl.Errorf("no complete static profile with a server found")
	}
	return servers, nil
}
