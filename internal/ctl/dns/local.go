package dns

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/fromix-de/libgate/gatectl"
)

// LocalFile configures the resolver of the system itself (routing domain 0).
const LocalFile = "/var/unbound/etc/unbound.0.conf"

const maxServers = 8

// Local returns the DNS servers of the system in file order. Without the
// local resolver the servers come from DHCP (resolvd) or are kept by hand.
func Local() gatectl.DNS {
	text, err := os.ReadFile(LocalFile)
	if errors.Is(err, os.ErrNotExist) {
		return gatectl.DNS{Error: gatectl.Textf("no local resolver: the DNS servers come from DHCP or %s", resolv)}
	}
	var servers []resolver
	if err == nil {
		servers, err = parseStatic(string(text), 0)
	}
	if err != nil {
		return gatectl.DNS{Error: gatectl.Textf("%s: %s", LocalFile, err)}
	}
	var d gatectl.DNS
	for _, s := range servers {
		d.Servers = append(d.Servers, s.address)
	}
	return d
}

// localOnly checks that resolv.conf leads every routing domain to its own
// resolver on 127.0.0.1.
func localOnly(text string) error {
	var directives []string
	for line := range strings.SplitSeq(text, "\n") {
		value, _, _ := strings.Cut(line, "#")
		if value = strings.TrimSpace(value); value != "" {
			directives = append(directives, value)
		}
	}
	if strings.Join(directives, "\n") != "nameserver 127.0.0.1\nlookup file bind" {
		return gatectl.Errorf("%s does not match the static profile of the local resolver", resolv)
	}
	return nil
}

// LocalResolver reports why the system does not use its local resolver.
func LocalResolver() error {
	if _, err := os.Stat(LocalFile); err != nil {
		return err
	}
	text, err := os.ReadFile(resolv)
	if err != nil {
		return err
	}
	return localOnly(string(text))
}

// ServiceProfile returns the text of ServiceFile for the DNS servers, the
// profile gateos-config writes.
func ServiceProfile(servers []string) (string, error) {
	if len(servers) == 0 || len(servers) > maxServers {
		return "", gatectl.Errorf("give one to %d DNS servers for the services", maxServers)
	}
	var b strings.Builder
	b.WriteString("# Written by gatectl.\n")
	for line := range strings.SplitSeq(profileOf(1, slices.ContainsFunc(servers, isIP6)), "\n") {
		if strings.HasSuffix(line, ":") {
			fmt.Fprintln(&b, line)
		} else {
			fmt.Fprintln(&b, "\t"+line)
		}
	}
	for _, s := range servers {
		fmt.Fprintf(&b, "\tforward-addr: %s\n", s)
	}
	// Also rejects invalid servers and servers named twice.
	_, err := parseProfile(b.String())
	return b.String(), err
}

// ServiceServers reads the DNS servers of ServiceFile or a copy of it,
// whether or not the resolver runs.
func ServiceServers(path string) ([]string, error) {
	text, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	servers, err := parseProfile(string(text))
	if err != nil {
		return nil, err
	}
	var out []string
	for _, s := range servers {
		out = append(out, s.address)
	}
	return out, nil
}

// WithServers replaces the DNS servers in the text of LocalFile (routing
// domain 0) or ServiceFile (1) and keeps everything else, comments included.
func WithServers(text string, servers []string, rdomain int) (string, error) {
	current, err := parseStatic(text, rdomain)
	if err != nil {
		return "", gatectl.Errorf("resolver of rdomain %d: %w", rdomain, err)
	}
	if len(servers) == 0 || len(servers) > maxServers {
		return "", gatectl.Errorf("give one to %d DNS servers", maxServers)
	}
	var block []string
	for _, s := range servers {
		if !validAddress(s) {
			return "", gatectl.Errorf("DNS server %q is not a valid unicast address", s)
		}
		block = append(block, "\tforward-addr: "+s)
	}
	drop := map[int]bool{}
	for _, s := range current {
		drop[s.line] = true
	}
	var lines []string
	want := ip6Off
	if slices.ContainsFunc(servers, isIP6) {
		want = ip6On
	}
	for i, line := range strings.Split(text, "\n") {
		if value := strings.TrimSpace(line); value == ip6Off || value == ip6On {
			line = strings.Replace(line, value, want, 1)
		}
		if i+1 == current[0].line {
			lines = append(lines, block...)
		}
		if !drop[i+1] {
			lines = append(lines, line)
		}
	}
	next := strings.Join(lines, "\n")
	// Also rejects servers named twice.
	if _, err = parseStatic(next, rdomain); err != nil {
		return "", err
	}
	return next, nil
}

// Silent returns the servers that do not answer a query for the root zone.
// Any answer counts, a refusal included.
func Silent(servers []string, port string, timeout time.Duration) []string {
	answers := make([]bool, len(servers))
	done := make(chan struct{})
	for i, s := range servers {
		go func() {
			answers[i] = answered(net.JoinHostPort(s, port), uint16(i+1), timeout)
			done <- struct{}{}
		}()
	}
	for range servers {
		<-done
	}
	var silent []string
	for i, s := range servers {
		if !answers[i] {
			silent = append(silent, s)
		}
	}
	return silent
}

func answered(address string, id uint16, timeout time.Duration) bool {
	conn, err := net.DialTimeout("udp", address, timeout)
	if err != nil {
		return false
	}
	defer conn.Close()
	// Header with recursion desired and one question: NS of the root zone.
	query := binary.BigEndian.AppendUint16(nil, id)
	query = append(query, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 1)
	if err = conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return false
	}
	if _, err = conn.Write(query); err != nil {
		return false
	}
	reply := make([]byte, 512)
	n, err := conn.Read(reply)
	return err == nil && n >= 12 && binary.BigEndian.Uint16(reply) == id && reply[2]&0x80 != 0
}
