package cli

import (
	"slices"
	"strconv"
	"strings"

	"github.com/fromix-de/gateos/internal/ctl/console"
	"github.com/fromix-de/gateos/internal/ctl/snmp"
	"github.com/fromix-de/libgate/gatectl"
)

// parseSNMP changes one part of the settings of SNMP. The passwords and the
// community are never arguments: the list of processes would show them.
func parseSNMP(s gatectl.SNMP, args []string) (gatectl.SNMP, error) {
	wrong := console.UsageError(usageSet)
	what, values := args[0], args[1:]
	one := func(allowed ...string) bool {
		return len(values) == 1 && (len(allowed) == 0 || slices.Contains(allowed, values[0]))
	}
	switch {
	case (what == "on" || what == "off") && len(values) == 0:
		s.Enabled = what == "on"
	case what == "source" && len(values) > 0:
		s.Sources = values
	case what == "user" && one("none"):
		s.User = ""
	case what == "user" && (len(values) == 1 || len(values) == 2):
		s.User = values[0]
		if len(values) == 2 {
			s.Hash = values[1]
		}
		if err := snmp.CheckUser(s); err != nil {
			return s, err
		}
	case what == "community" && (len(values) == 0 || one("none")):
		s.V2c = len(values) == 0
	case what == "port" && one():
		n, err := strconv.Atoi(values[0])
		if err != nil || n == 0 {
			return s, wrong
		}
		s.Port = n
	case what == "arp" && one("on", "off"):
		s.ARP = values[0] == "on"
	case what == "contact" && len(values) > 0:
		s.Contact = strings.Join(values, " ")
	case what == "location" && len(values) > 0:
		s.Location = strings.Join(values, " ")
	default:
		return s, wrong
	}
	return s, nil
}

// askSNMP asks for the secrets of the part that changes.
func askSNMP(next *gatectl.SNMP, stored gatectl.SNMP, part string) error {
	ask := func(prompt string, kept bool, value *string) (err error) {
		if kept {
			prompt += " (empty keeps the stored one)"
		}
		*value, err = console.Secret(prompt + ": ")
		return err
	}
	switch {
	case part == "user" && next.User != "":
		if err := ask("Password for the login", stored.User == next.User, &next.AuthPassword); err != nil {
			return err
		}
		return ask("Password for the encryption", stored.User == next.User, &next.EncPassword)
	case part == "community" && next.V2c:
		return ask("Community", stored.V2c, &next.Community)
	}
	return nil
}

// snmpValue shows the part of the settings that changes.
func snmpValue(s gatectl.SNMP, part string) string {
	onOff := func(on bool) string { return map[bool]string{true: "on", false: "off"}[on] }
	switch part {
	case "source":
		return strings.Join(s.Sources, " ")
	case "user":
		if s.User == "" {
			return "none"
		}
		return s.User + " (" + s.Hash + ")"
	case "community":
		if s.V2c {
			return "set (SNMPv2c, without encryption)"
		}
		return "none"
	case "port":
		return strconv.Itoa(s.Port)
	case "arp":
		return onOff(s.ARP)
	case "contact":
		return s.Contact
	case "location":
		return s.Location
	}
	return snmp.Describe(s)
}
