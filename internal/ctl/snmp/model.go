// Package snmp sets up snmpd(8) for monitoring systems. The native files
// stay the only source: /etc/snmpd.conf holds the settings, /etc/pf.d/snmp.conf
// the systems that may ask, rc.conf.local(8) whether the service runs.
// Monitoring systems can only read.
package snmp

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/fromix-de/gateos"
	"github.com/fromix-de/gateos/internal/ctl/mgmt"
	"github.com/fromix-de/libgate/gatectl"
)

const (
	minSecret = 12
	maxSecret = 64
	maxText   = 200
	// The rule of pf(4), present only while the service is switched on.
	ruleLabel = "in.snmp"
	table     = "snmp_hosts"
)

const header = `# SNMP for monitoring systems. Written by gatectl; changes made here are
# overwritten.
`

// The command lines of the processes may hold secrets, the tables of pf(4)
// name the management systems and servers. Both stay hidden.
const hidden = `# Command lines of the processes
blocklist 1.3.6.1.2.1.25.4.2.1.5
# Addresses in the tables of the packet filter
blocklist 1.3.6.1.4.1.30155.1.9.129
`

const hiddenARP = `# ARP table
blocklist 1.3.6.1.2.1.4.22
blocklist 1.3.6.1.2.1.4.35
`

var (
	userName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$`)
	// Neither quotes nor backslashes: snmpd.conf(5) reads the value in quotes.
	secretText = regexp.MustCompile(`^[!#-\[\]-~]+$`)
	plainText  = regexp.MustCompile(`^[ !#-\[\]-~]*$`)

	listenLine    = regexp.MustCompile(`(?m)^listen on udp (\S+) port (\d+) read`)
	communityLine = regexp.MustCompile(`(?m)^read-only community "([^"]*)"$`)
	userLine      = regexp.MustCompile(`(?m)^user "([^"]*)" authkey "([^"]*)" auth hmac-(\S+) enckey "([^"]*)" enc aes$`)
	contactLine   = regexp.MustCompile(`(?m)^system contact "([^"]*)"$`)
	locationLine  = regexp.MustCompile(`(?m)^system location "([^"]*)"$`)
	tableLine     = regexp.MustCompile(`(?m)^table <` + table + `> const \{ (.*) \}$`)
	mgmtLine      = regexp.MustCompile(`(?m)^mgmt_if[ \t]*=[ \t]*"([a-z]+[0-9]+)"`)
)

// parse reads the settings with their secrets from the native files.
func parse(conf, rules string) gatectl.SNMP {
	s := gatectl.SNMP{Port: gatectl.SNMPPort, Hash: gatectl.SNMPHashes[0], Sources: []string{}}
	value := func(line *regexp.Regexp) string {
		if m := line.FindStringSubmatch(conf); m != nil {
			return m[1]
		}
		return ""
	}
	if m := listenLine.FindStringSubmatch(conf); m != nil {
		s.Port, _ = strconv.Atoi(m[2])
	}
	if m := userLine.FindStringSubmatch(conf); m != nil {
		s.User, s.AuthPassword, s.Hash, s.EncPassword = m[1], m[2], m[3], m[4]
	}
	s.Community = value(communityLine)
	s.V2c = s.Community != ""
	s.Contact, s.Location = value(contactLine), value(locationLine)
	s.ARP = conf != "" && !strings.Contains(conf, hiddenARP)
	if m := tableLine.FindStringSubmatch(rules); m != nil {
		s.Sources = strings.Split(m[1], ", ")
	}
	return s
}

// revision identifies the settings somebody saw before changing them. It
// leaves the secrets out, as they could be guessed from it.
func revision(s gatectl.SNMP) string {
	p := public(s)
	p.Revision = ""
	data, _ := json.Marshal(p) // plain values only
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// public is the state without the secrets.
func public(s gatectl.SNMP) *gatectl.SNMP {
	s.AuthPassword, s.EncPassword, s.Community = "", "", ""
	return &s
}

// CheckUser checks the name of the user and the method of its login, before
// anybody is asked for the passwords.
func CheckUser(s gatectl.SNMP) error {
	if !slices.Contains(gatectl.SNMPHashes, s.Hash) {
		return gatectl.Errorf("unknown method %q for the login of SNMPv3", s.Hash)
	}
	if s.User != "" && !userName.MatchString(s.User) {
		return gatectl.Errorf("invalid SNMP user %q: at most 32 letters, digits, dots, hyphens and underscores", s.User)
	}
	return nil
}

// complete checks new settings and fills in what they keep: the stored
// passwords of the same user and the community.
func complete(s, stored gatectl.SNMP) (gatectl.SNMP, error) {
	if s.Port == 0 {
		s.Port = gatectl.SNMPPort
	}
	if s.Hash == "" {
		s.Hash = gatectl.SNMPHashes[0]
	}
	if s.Port < 1 || s.Port > 65535 {
		return s, gatectl.Errorf("invalid port %d", s.Port)
	}
	if err := CheckUser(s); err != nil {
		return s, err
	}
	list := []string{}
	if len(s.Sources) > 0 {
		text, err := mgmt.SourceList(strings.Join(s.Sources, ","))
		if err != nil {
			return s, err
		}
		list = strings.Split(text, ", ")
	}
	s.Sources = list
	if s.User == "" {
		s.AuthPassword, s.EncPassword = "", ""
	} else {
		// Another user does not take over what the former one knows.
		if s.User == stored.User {
			s.AuthPassword = cmp.Or(s.AuthPassword, stored.AuthPassword)
			s.EncPassword = cmp.Or(s.EncPassword, stored.EncPassword)
		}
		if s.AuthPassword == "" || s.EncPassword == "" {
			return s, gatectl.Errorf("SNMPv3 needs a password for the login and one for the encryption")
		}
	}
	if !s.V2c {
		s.Community = ""
	} else if s.Community == "" {
		if s.Community = stored.Community; s.Community == "" {
			return s, gatectl.Errorf("SNMPv2c needs a community")
		}
	}
	for _, secret := range []string{s.AuthPassword, s.EncPassword, s.Community} {
		if secret != "" && (len(secret) < minSecret || len(secret) > maxSecret || !secretText.MatchString(secret)) {
			return s, gatectl.Errorf("the SNMP passwords and the community need %d to %d characters: letters, digits and special characters except spaces, quotation marks and backslashes", minSecret, maxSecret)
		}
	}
	for _, text := range []*string{&s.Contact, &s.Location} {
		if *text = strings.TrimSpace(*text); len(*text) > maxText || !plainText.MatchString(*text) {
			return s, gatectl.Errorf("contact and location of SNMP take at most %d characters, without umlauts, quotation marks and backslashes", maxText)
		}
	}
	if s.Enabled && len(s.Sources) == 0 {
		return s, gatectl.Errorf("name the monitoring systems that may use SNMP")
	}
	if s.Enabled && s.User == "" && !s.V2c {
		return s, gatectl.Errorf("SNMP needs a user for SNMPv3 or a community for SNMPv2c")
	}
	return s, nil
}

// ErrForeign: the settings would replace the work of somebody else.
var ErrForeign = gatectl.Errorf("/etc/snmpd.conf was not written by gatectl and is left as it is; move it away to set up SNMP here")

func foreign(conf string) bool { return conf != "" && !strings.HasPrefix(conf, header) }

// pureOff reports whether the change only switches the service off. That
// works with any stored settings, also with such that a check would refuse.
func pureOff(next, stored gatectl.SNMP) bool {
	stored.Enabled = false
	return !next.Enabled && next.AuthPassword+next.EncPassword+next.Community == "" && revision(next) == revision(stored)
}

var errStale = gatectl.Errorf("the settings of SNMP were changed in the meantime, nothing was changed here; check them and try again")

// render returns /etc/snmpd.conf.
func render(s gatectl.SNMP, addresses []string) string {
	var b strings.Builder
	b.WriteString(header)
	for _, address := range addresses {
		fmt.Fprintf(&b, "listen on udp %s port %d read", address, s.Port)
		if s.V2c {
			b.WriteString(" snmpv2c")
		}
		if s.User != "" || !s.V2c {
			b.WriteString(" snmpv3")
		}
		b.WriteString("\n")
	}
	b.WriteString("seclevel enc\n")
	if s.User != "" {
		fmt.Fprintf(&b, "user \"%s\" authkey \"%s\" auth hmac-%s enckey \"%s\" enc aes\n", s.User, s.AuthPassword, s.Hash, s.EncPassword)
	}
	if s.V2c {
		fmt.Fprintf(&b, "read-only community \"%s\"\n", s.Community)
	}
	if s.Contact != "" {
		fmt.Fprintf(&b, "system contact \"%s\"\n", s.Contact)
	}
	if s.Location != "" {
		fmt.Fprintf(&b, "system location \"%s\"\n", s.Location)
	}
	b.WriteString(hidden)
	if !s.ARP {
		b.WriteString(hiddenARP)
	}
	return b.String()
}

// withAddresses names other addresses in the lines "listen on".
func withAddresses(conf string, addresses []string) string {
	var out []string
	done := false
	for line := range strings.SplitSeq(conf, "\n") {
		if !listenLine.MatchString(line) {
			out = append(out, line)
			continue
		}
		for _, address := range addresses {
			if !done {
				out = append(out, listenLine.ReplaceAllString(line, "listen on udp "+address+" port ${2} read"))
			}
		}
		done = true
	}
	return strings.Join(out, "\n")
}

// rulesOf returns /etc/pf.d/snmp.conf. The sources stay in the file while
// the service is switched off; without the rule they allow nothing.
func rulesOf(s gatectl.SNMP) string {
	text := gateos.SNMPTemplate
	if len(s.Sources) > 0 {
		text += fmt.Sprintf("table <%s> const { %s }\n", table, strings.Join(s.Sources, ", "))
	}
	if s.Enabled {
		text += fmt.Sprintf("pass in quick on $mgmt_if proto udp from <%s> to ($mgmt_if) port %d keep state (source-track rule, max-src-states 500) label \"%s\"\n",
			table, s.Port, ruleLabel)
	}
	return text
}

// Describe names the settings without their secrets.
func Describe(s gatectl.SNMP) string {
	switch {
	case s.Foreign && s.Enabled:
		return "on, /etc/snmpd.conf is not managed by gatectl"
	case s.Foreign:
		return "off, /etc/snmpd.conf is not managed by gatectl"
	case !s.Enabled:
		return "off"
	}
	return "on, " + details(s)
}

// details names the settings for the system log, also while the service is
// switched off.
func details(s gatectl.SNMP) string {
	var ways []string
	if s.User != "" {
		ways = append(ways, "SNMPv3 user "+s.User+" ("+s.Hash+", aes)")
	}
	if s.V2c {
		ways = append(ways, "SNMPv2c without encryption")
	}
	if len(ways) == 0 {
		ways = []string{"no user"}
	}
	text := fmt.Sprintf("port %d, %s, for %s", s.Port, strings.Join(ways, " and "), cmp.Or(strings.Join(s.Sources, " "), "nobody"))
	if s.ARP {
		text += ", with the ARP table"
	}
	return text
}

var enabledLine = regexp.MustCompile(`(?m)^snmpd_flags=(.*)$`)

// Restored names the access that the files of a backup bring back; empty
// without settings of SNMP.
func Restored(conf, rules, services string) string {
	if conf == "" {
		return ""
	}
	s := gatectl.SNMP{Foreign: true}
	if !foreign(conf) {
		s = parse(conf, rules)
	}
	if m := enabledLine.FindStringSubmatch(services); m != nil {
		s.Enabled = strings.Trim(m[1], `"' `) != "NO"
	}
	if s.Enabled || s.Foreign {
		return Describe(s)
	}
	return "off, " + details(s)
}
