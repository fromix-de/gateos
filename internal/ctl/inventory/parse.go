// Package inventory reads the state of the system for the documentation a
// product writes. It changes nothing. It runs as root, so it opens files in
// directories a service can write only when they belong to that service, and
// hides secrets before the answer leaves gatectl.
package inventory

import (
	"crypto/sha256"
	"encoding/base64"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/fromix-de/libgate/gatectl"
)

// lines returns the non-empty lines of text.
func lines(text string) []string {
	var out []string
	for l := range strings.SplitSeq(text, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return out
}

// mounts reads the output of mount(8): "/dev/sd0a on / type ffs (local)".
func mounts(text string) []gatectl.Mount {
	var out []gatectl.Mount
	for _, l := range lines(text) {
		device, rest, ok := strings.Cut(l, " on ")
		path, rest, ok2 := strings.Cut(rest, " type ")
		if !ok || !ok2 {
			continue
		}
		kind, options, _ := strings.Cut(rest, " ")
		out = append(out, gatectl.Mount{Device: device, Path: path, Type: kind, Options: strings.Trim(options, "()")})
	}
	return out
}

// listeners reads the output of fstat(1): sockets that wait for
// connections or datagrams have a local address and no peer. names maps the
// login names, which fstat shortens to eight characters.
func listeners(text string, names []string) []gatectl.Socket {
	var out []gatectl.Socket
	for _, l := range lines(text) {
		f := strings.Fields(l)
		at := slices.IndexFunc(f, func(s string) bool { return s == "internet" || s == "internet6" })
		// "rtable N" ends the line of a socket outside routing domain 0.
		rdomain := 0
		if len(f) > 2 && f[len(f)-2] == "rtable" {
			rdomain, _ = strconv.Atoi(f[len(f)-1])
			f = f[:len(f)-2]
		}
		if at < 3 || strings.Contains(l, "<--") || strings.Contains(l, "-->") || strings.Contains(l, "<->") || len(f) < at+4 {
			continue
		}
		protocol, address := f[at+2], f[len(f)-1]
		if protocol != "tcp" && protocol != "udp" || !strings.Contains(address, ":") || strings.HasSuffix(address, ":0") {
			continue
		}
		if f[at] == "internet6" {
			protocol += "6"
		}
		s := gatectl.Socket{Protocol: protocol, Address: address, User: fullName(f[0], names), Program: f[1], Rdomain: rdomain}
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	slices.SortFunc(out, func(a, b gatectl.Socket) int {
		if c := strings.Compare(a.Protocol, b.Protocol); c != 0 {
			return c
		}
		if c := strings.Compare(a.Address+a.Program, b.Address+b.Program); c != 0 {
			return c
		}
		return a.Rdomain - b.Rdomain
	})
	return out
}

// fullName completes a shortened login name when only one account fits.
func fullName(short string, names []string) string {
	if len(short) < 8 || slices.Contains(names, short) {
		return short
	}
	found := ""
	for _, name := range names {
		if strings.HasPrefix(name, short) {
			if found != "" {
				return short
			}
			found = name
		}
	}
	if found == "" {
		return short
	}
	return found
}

// login is an account with its home directory.
type login struct {
	gatectl.LocalUser
	home string
}

// users reads master.passwd(5). It returns the accounts with a login shell,
// all names and the number of the other accounts. Password hashes are only
// reduced to the fact that one is set.
func users(passwd, group string) (logins []login, names []string, others int) {
	memberOf := map[string][]string{}
	groupName := map[string]string{}
	for _, l := range lines(group) {
		f := strings.Split(l, ":")
		if len(f) != 4 {
			continue
		}
		groupName[f[2]] = f[0]
		for member := range strings.SplitSeq(f[3], ",") {
			if member != "" {
				memberOf[member] = append(memberOf[member], f[0])
			}
		}
	}
	for _, l := range lines(passwd) {
		f := strings.Split(l, ":")
		if len(f) != 10 || strings.HasPrefix(l, "#") {
			continue
		}
		names = append(names, f[0])
		if shell := f[9]; shell == "/sbin/nologin" || shell == "/usr/bin/false" {
			others++
			continue
		}
		groups := memberOf[f[0]]
		if primary := groupName[f[3]]; primary != "" && !slices.Contains(groups, primary) {
			groups = append([]string{primary}, groups...)
		}
		logins = append(logins, login{home: f[8], Name: f[0], ID: f[2], Comment: f[7], Shell: f[9],
			Groups: groups, Password: strings.HasPrefix(f[1], "$")})
	}
	return logins, names, others
}

// signifyKey describes a public key of signify(1): a comment line and the
// key in base64.
func signifyKey(path, text string) (gatectl.Key, bool) {
	l := lines(text)
	if len(l) != 2 {
		return gatectl.Key{}, false
	}
	blob, err := base64.StdEncoding.DecodeString(l[1])
	if err != nil {
		return gatectl.Key{}, false
	}
	sum := sha256.Sum256(blob)
	return gatectl.Key{Name: path, Type: "signify", Fingerprint: "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])}, true
}

var ruleUser = regexp.MustCompile(` user = (\d+)`)

// ruleUsers returns the names of the accounts that the rules of pfctl -s
// rules refer to by number.
func ruleUsers(rules, passwd string) map[string]string {
	used := map[string]string{}
	for _, m := range ruleUser.FindAllStringSubmatch(rules, -1) {
		used[m[1]] = ""
	}
	for line := range strings.SplitSeq(passwd, "\n") {
		f := strings.Split(line, ":")
		if len(f) < 3 {
			continue
		}
		if name, ok := used[f[2]]; ok && name == "" {
			used[f[2]] = f[0]
		}
	}
	return used
}

var ruleTable = regexp.MustCompile(` to <([A-Za-z0-9_]+)>`)

// ruleTables returns the tables the rules use as destinations.
func ruleTables(rules string) []string {
	var out []string
	for _, m := range ruleTable.FindAllStringSubmatch(rules, -1) {
		if !slices.Contains(out, m[1]) {
			out = append(out, m[1])
		}
	}
	return out
}
