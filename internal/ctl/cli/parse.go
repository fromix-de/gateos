package cli

import (
	"net"
	"strconv"
	"strings"

	"github.com/fromix-de/gateos/internal/ctl/console"
	"github.com/fromix-de/libgate/gatectl"
)

const (
	usageInterface = `[-n] interface name [address addr/prefix | dhcp | noaddress]
                         [address6 addr/prefix | noaddress6]
                         [rdomain n] [role int,ext] [gateway addr] [gateway6 addr]
                         [dns addr,...]
       gatectl [-n] interface aggrN ports interface,... [address ...]
       gatectl [-n] interface vlanN parent interface [address ...]
       gatectl [-n] interface name delete`
	usageRoute = `[-n] route add|change [-T rdomain] destination gateway
       gatectl [-n] route delete [-T rdomain] destination`
	usageDNS = "[-n] dns [-T rdomain] server ..."
)

func rdomain(s string) (int, error) {
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 || n > 255 {
		return 0, gatectl.Errorf("invalid rdomain %q", s)
	}
	return n, nil
}

// domainFlag reads -T n. A wrong option is answered with the usage.
func domainFlag(args []string, usage string) (int, []string, error) {
	given, rest, ok := console.Flags(args, "T:")
	if !ok {
		return 0, nil, console.UsageError(usage)
	}
	value, ok := given['T']
	if !ok {
		return 0, rest, nil
	}
	n, err := rdomain(value)
	return n, rest, err
}

// parseInterface reads the properties of a network card. An unused card is
// set up, a configured one keeps what is not named.
func parseInterface(args []string, s gatectl.State) ([]gatectl.NetChange, error) {
	wrong := console.UsageError(usageInterface)
	if len(args) < 2 {
		return nil, wrong
	}
	name, args := args[0], args[1:]
	if len(args) == 1 && args[0] == "delete" {
		return []gatectl.NetChange{{Kind: gatectl.KindRemove, Interface: name}}, nil
	}
	all := gatectl.NetChange{Interface: name}
	given := map[string]bool{}
	six := gatectl.NetChange{Kind: gatectl.KindAddress6, Interface: name}
	var link *gatectl.NetChange // makes the interface or changes its network cards
	for len(args) > 0 {
		word := args[0]
		if given[word] {
			return nil, wrong
		}
		given[word] = true
		if mode := map[string]string{"dhcp": "dhcp", "noaddress": "none"}[word]; mode != "" {
			if all.Mode != "" {
				return nil, wrong
			}
			all.Mode, args = mode, args[1:]
			continue
		}
		if word == "noaddress6" {
			args = args[1:]
			continue
		}
		if len(args) < 2 {
			return nil, wrong
		}
		value := args[1]
		args = args[2:]
		switch word {
		case "ports":
			link = &gatectl.NetChange{Kind: gatectl.KindBundle, Interface: name, Ports: strings.Split(value, ",")}
		case "parent":
			link = &gatectl.NetChange{Kind: gatectl.KindVLAN, Interface: name, Parent: value}
		case "address":
			if all.Mode != "" {
				return nil, wrong
			}
			all.Mode, all.Address = "static", value
		case "rdomain":
			n, err := rdomain(value)
			if err != nil {
				return nil, err
			}
			all.Rdomain = n
		case "role":
			all.Roles = strings.Split(strings.ToUpper(value), ",")
		case "gateway":
			all.Gateway = value
		case "address6":
			six.Address = value
		case "gateway6":
			six.Gateway = value
		case "dns":
			all.Servers = strings.Split(value, ",")
		default:
			return nil, wrong
		}
	}
	if given["address6"] && given["noaddress6"] || given["gateway6"] && !given["address6"] ||
		given["ports"] && given["parent"] || given["dns"] && !given["role"] {
		return nil, wrong
	}
	with6 := func(list []gatectl.NetChange) []gatectl.NetChange {
		if given["address6"] || given["noaddress6"] {
			list = append(list, six)
		}
		return list
	}
	configured := false
	for _, i := range s.Interfaces {
		configured = configured || i.Name == name && i.Mode != gatectl.ModeUnused
	}
	var out []gatectl.NetChange
	if link != nil {
		out, configured = append(out, *link), true
	}
	if !configured {
		if all.Mode == "" {
			return nil, gatectl.Errorf("%s is not in use, give an address or dhcp", name)
		}
		all.Kind = gatectl.KindAdd
		return with6([]gatectl.NetChange{all}), nil
	}
	if given["rdomain"] {
		out = append(out, gatectl.NetChange{Kind: gatectl.KindDomain, Interface: name, Rdomain: all.Rdomain})
	}
	switch {
	case all.Mode != "":
		all.Kind = gatectl.KindAddress
	case len(all.Roles) > 0:
		all.Kind = gatectl.KindRoles
	case given["gateway"]:
		return nil, wrong
	default:
		return with6(out), nil
	}
	all.Rdomain = 0
	return with6(append(out, all)), nil
}

func parseRoute(args []string, _ gatectl.State) ([]gatectl.NetChange, error) {
	wrong := console.UsageError(usageRoute)
	if len(args) == 0 {
		return nil, wrong
	}
	kind, ok := map[string]string{"add": gatectl.KindRouteAdd, "change": gatectl.KindRouteSet, "delete": gatectl.KindRouteDelete}[args[0]]
	n, rest, err := domainFlag(args[1:], usageRoute)
	if err != nil {
		return nil, err
	}
	want := 2
	if kind == gatectl.KindRouteDelete {
		want = 1
	}
	if !ok || len(rest) != want {
		return nil, wrong
	}
	ch := gatectl.NetChange{Kind: kind, Rdomain: n, Destination: rest[0]}
	if ch.Destination == "default" {
		ch.Destination = gatectl.DefaultRoute
	}
	if want == 2 {
		ch.Gateway = rest[1]
		if rest[0] == "default" && strings.Contains(ch.Gateway, ":") {
			ch.Destination = gatectl.DefaultRoute6
		}
	}
	return []gatectl.NetChange{ch}, nil
}

func parseDNS(args []string, _ gatectl.State) ([]gatectl.NetChange, error) {
	n, servers, err := domainFlag(args, usageDNS)
	if err != nil {
		return nil, err
	}
	if len(servers) == 0 {
		return nil, console.UsageError(usageDNS)
	}
	return []gatectl.NetChange{{Kind: gatectl.KindDNS, Rdomain: n, Servers: servers}}, nil
}

// parseLogTarget reads udp|tcp|tls://host[:port], or none.
func parseLogTarget(s string) (gatectl.Setting, error) {
	set := gatectl.Setting{Kind: gatectl.SettingSyslog}
	if s == "none" {
		return set, nil
	}
	proto, rest, ok := strings.Cut(s, "://")
	host, port, err := net.SplitHostPort(rest)
	if err != nil {
		host = strings.TrimSuffix(strings.TrimPrefix(rest, "["), "]")
		port = map[string]string{"udp": "514", "tcp": "514", "tls": "6514"}[proto]
	}
	n, err := strconv.Atoi(port)
	if !ok || host == "" || err != nil || strings.ContainsAny(host, "[]") || strings.Contains(host, ":") && !strings.HasPrefix(rest, "[") {
		return set, gatectl.Errorf("give the log host as udp://host[:port], tcp://host[:port], tls://host[:port] or none")
	}
	set.LogHost, set.LogProto, set.LogPort = host, proto, n
	return set, nil
}

// parseProxy reads [user@]host:port or none.
func parseProxy(s string) (gatectl.UpdateProxy, error) {
	var p gatectl.UpdateProxy
	if s == "none" {
		return p, nil
	}
	address := s
	if at := strings.LastIndex(s, "@"); at >= 0 {
		p.User, address = s[:at], s[at+1:]
	}
	host, port, _ := net.SplitHostPort(address)
	n, err := strconv.Atoi(port)
	if host == "" || err != nil || strings.Contains(p.User, ":") || strings.HasPrefix(s, "@") {
		return p, gatectl.Errorf("give the proxy as [user@]host:port or none; the password is asked for")
	}
	p.Host, p.Port = host, n
	return p, nil
}

// changedLines returns the lines that go (-) and come (+), as diff(1).
func changedLines(before, after string) []string {
	lines := func(s string) []string {
		return strings.FieldsFunc(s, func(r rune) bool { return r == '\n' })
	}
	count := func(list []string) map[string]int {
		m := map[string]int{}
		for _, l := range list {
			m[l]++
		}
		return m
	}
	old, next := lines(before), lines(after)
	var out []string
	rest := count(next)
	for _, l := range old {
		if rest[l]--; rest[l] < 0 {
			out = append(out, "- "+l)
		}
	}
	rest = count(old)
	for _, l := range next {
		if rest[l]--; rest[l] < 0 {
			out = append(out, "+ "+l)
		}
	}
	return out
}
