package cli

import (
	"fmt"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/fromix-de/gateos/internal/ctl/backup"
	"github.com/fromix-de/gateos/internal/ctl/console"
	"github.com/fromix-de/gateos/internal/ctl/dns"
	"github.com/fromix-de/gateos/internal/ctl/inventory"
	"github.com/fromix-de/gateos/internal/ctl/mgmt"
	"github.com/fromix-de/gateos/internal/ctl/netcfg"
	"github.com/fromix-de/gateos/internal/ctl/outbound"
	"github.com/fromix-de/gateos/internal/ctl/pair"
	"github.com/fromix-de/gateos/internal/ctl/snmp"
	"github.com/fromix-de/gateos/internal/ctl/sysset"
	"github.com/fromix-de/gateos/internal/ctl/update"
	"github.com/fromix-de/gateos/internal/ctl/watch"
	"github.com/fromix-de/libgate/gatectl"
)

const usageShow = "[-j] show [interfaces | routes | dns | access | accounts | outbound | ha | backup | system | alarms | updates | sbom]"

// show prints one part of the state, or all but the updates and the bill of materials.
func show(o options, args []string) error {
	if len(args) == 1 && args[0] == "sbom" {
		// CycloneDX is JSON with and without -j.
		bill, err := update.Bill()
		if err == nil {
			_, err = os.Stdout.WriteString(bill)
		}
		return err
	}
	parts := []string{"system", "alarms", "interfaces", "routes", "dns", "access", "accounts", "outbound", "ha", "backup"}
	if len(args) == 1 && (slices.Contains(parts, args[0]) || args[0] == "updates") {
		parts = args
	} else if len(args) != 0 {
		return console.UsageError(usageShow)
	}
	if parts[0] == "updates" {
		return console.Print(os.Stdout, o.json, update.Installed()...)
	}
	s, err := netcfg.State()
	if err != nil {
		return err
	}
	var sections []console.Section
	for _, part := range parts {
		switch part {
		case "system":
			sections = append(sections, systemSection(sysset.Info(gatectl.DetailLog)))
		case "alarms":
			section, err := alarmSection()
			if err != nil {
				return err
			}
			sections = append(sections, section)
		case "interfaces":
			sections = append(sections, interfaceSection(s))
		case "routes":
			sections = append(sections, routeSection(s))
		case "dns":
			section, err := dnsSection(s)
			if err != nil {
				return err
			}
			sections = append(sections, section)
		case "backup":
			o, err := backup.OffsiteState()
			if err != nil {
				return err
			}
			sections = append(sections, offsiteSection(*o))
		case "ha":
			lines, err := pair.Section()
			if err != nil {
				return err
			}
			section := console.Section{Name: "ha", Title: "HIGH AVAILABILITY", Record: true}
			for _, l := range lines {
				section.Add(l[0], l[1])
			}
			sections = append(sections, section)
		case "access":
			a := mgmt.Access()
			if err = a.Error.Err(); err != nil {
				if len(parts) == 1 {
					return err
				}
				fmt.Fprintln(os.Stderr, "gatectl:", err)
				continue
			}
			sections = append(sections, accessSection(a))
		case "accounts":
			users, err := inventory.Users()
			if err != nil {
				return err
			}
			sections = append(sections, accountSections(users)...)
		case "outbound":
			services, err := outbound.State()
			if err != nil {
				if len(parts) == 1 {
					return err
				}
				fmt.Fprintln(os.Stderr, "gatectl:", err)
				continue
			}
			sections = append(sections, outboundSection(services))
		}
	}
	open := s.Pending
	if open == nil {
		open = mgmt.Pending()
	}
	if open != nil {
		p := console.Section{Name: "pending", Title: "PENDING CHANGE", Record: true}
		p.Add("waiting for confirmation", open.Summary.String())
		p.Add("until", open.Deadline.Local().Format(time.DateTime))
		// It runs against a deadline, so it stands first.
		sections = slices.Insert(sections, 0, p)
	}
	return console.Print(os.Stdout, o.json, sections...)
}

func alarmSection() (console.Section, error) {
	t := console.Section{Name: "alarms", Columns: []string{"SINCE", "ALARM"}}
	list, err := watch.Alarms()
	for _, a := range list {
		t.Add(a.Since.Local().Format(time.DateTime), watch.TextOf(a.Alarm).String())
	}
	return t, err
}

func interfaceSection(s gatectl.State) console.Section {
	// An unused card has no routing domain yet.
	t := console.Section{Name: "interfaces", Columns: []string{"INTERFACE", "RDOMAIN", "MODE", "ADDRESS", "ROLES", "PORTS", "STATE"}}
	for _, i := range s.Interfaces {
		state, mode, address := "active", i.Mode, i.Address
		rdomain := any(i.Rdomain)
		if address == "" {
			address = strings.Join(i.Live, " ")
		} else if i.Address6 != "" {
			address += " " + i.Address6
		}
		switch {
		case i.Mode == gatectl.ModeUnused:
			state, mode, rdomain = "unused", "", nil
		case i.Link != "" && i.Link != "active":
			state = i.Link
		case i.Mode == "static" && !slices.Contains(i.Live, i.Address),
			i.Address6 != "" && !slices.Contains(i.Live, i.Address6):
			state = "not active"
		}
		if len(i.PortsDown) > 0 {
			state += ", without " + strings.Join(i.PortsDown, " ")
		}
		if !i.Note.IsZero() {
			state += " (" + i.Note.String() + ")"
		}
		ports := i.Ports
		if i.Parent != "" {
			ports = []string{i.Parent}
		}
		t.Add(i.Name, rdomain, mode, address, lower(i.Roles), ports, state)
	}
	return t
}

func lower(list []string) []string {
	out := make([]string, len(list))
	for i, s := range list {
		out[i] = strings.ToLower(s)
	}
	return out
}

func routeSection(s gatectl.State) console.Section {
	t := console.Section{Name: "routes", Columns: []string{"RDOMAIN", "DESTINATION", "GATEWAY", "FILE"}}
	for _, g := range s.Gateways {
		if g.Address != "" {
			t.Add(g.Rdomain, "default", g.Address, g.File)
			continue
		}
		for _, i := range s.Interfaces {
			if i.Mode == "dhcp" && i.Rdomain == g.Rdomain {
				t.Add(g.Rdomain, "default", "dhcp", "/etc/hostname."+i.Name)
				break
			}
		}
	}
	for _, r := range s.Routes {
		t.Add(r.Rdomain, r.Destination, r.Gateway, "/etc/hostname."+r.Interface)
	}
	return t
}

func dnsSection(s gatectl.State) (console.Section, error) {
	t := console.Section{Name: "dns", Title: "DNS SERVERS", Columns: []string{"RDOMAIN", "SERVERS", "FILE"}}
	if local := dns.Local(); local.Error.IsZero() {
		t.Add(0, local.Servers, dns.LocalFile)
	} else {
		t.Add(0, local.Servers, "/etc/resolv.conf")
	}
	if s.ServiceRdomain() == 1 {
		servers, err := dns.Servers()
		if err != nil {
			return t, err
		}
		t.Add(1, servers, dns.ServiceFile)
	}
	return t, nil
}

func accessSection(a gatectl.Access) console.Section {
	t := console.Section{Name: "access", Title: "ACCESS LISTS (allowed sources)", Columns: []string{"ACCESS", "LISTEN", "SOURCES"}}
	t.Add("mgmt", a.Interface, a.Sources)
	if len(a.Clients) > 0 {
		t.Add("clients", a.ClientsAddress, a.Clients)
	}
	return t
}

func accountSections(users []gatectl.LocalUser) []console.Section {
	list := console.Section{Name: "accounts", Title: "LOCAL ACCOUNTS", Columns: []string{"ACCOUNT", "UID", "GROUPS", "PASSWORD", "KEYS"}}
	keys := console.Section{Name: "keys", Title: "SSH KEYS", Columns: []string{"ACCOUNT", "TYPE", "FINGERPRINT", "COMMENT"}}
	for _, u := range users {
		password := "no"
		if u.Password {
			password = "yes"
		}
		list.Add(u.Name, u.ID, u.Groups, password, len(u.Keys))
		for _, k := range u.Keys {
			keys.Add(u.Name, k.Type, k.Fingerprint, k.Name)
		}
	}
	if len(keys.Rows) == 0 {
		return []console.Section{list}
	}
	return []console.Section{list, keys}
}

func outboundSection(services []gatectl.OutboundService) console.Section {
	t := console.Section{Name: "outbound", Title: "OUTBOUND DESTINATIONS (allowed by pf)", Columns: []string{"SERVICE", "DESTINATIONS", "PORTS"}}
	for _, s := range services {
		hosts := s.Hosts
		if s.Any {
			hosts = []string{"any"}
		}
		t.Add(s.Name, hosts, s.Ports)
	}
	return t
}

func systemSection(i gatectl.SystemInfo) console.Section {
	t := console.Section{Name: "system", Record: true}
	t.Add("hostname", strings.TrimSuffix(i.Hostname+"."+i.Domain, "."))
	t.Add("version", i.Version)
	t.Add("time", i.Time.Local().Format(time.DateTime))
	t.Add("timezone", i.Zone)
	t.Add("ntp servers", i.NTPServers)
	t.Add("ntp trusted", i.NTPTrust)
	t.Add("ntp status", i.NTPStatus)
	if i.LogHost == "" {
		t.Add("syslog", "none")
	} else {
		t.Add("syslog", i.LogProto+"://"+net.JoinHostPort(i.LogHost, strconv.Itoa(i.LogPort)))
	}
	if i.LogLink != nil {
		state := i.LogLink.State
		if !i.LogLink.Detail.IsZero() {
			state += ", " + i.LogLink.Detail.String()
		}
		t.Add("syslog state", state)
	}
	if s := i.SNMP; s != nil {
		t.Add("snmp", snmp.Describe(*s))
	}
	if i.SSH != nil {
		t.Add("ssh login", loginMethods(*i.SSH))
	}
	if len(i.Errors) > 0 {
		var list []string
		for _, e := range i.Errors {
			list = append(list, e.String())
		}
		t.Add("errors", list)
	}
	return t
}
