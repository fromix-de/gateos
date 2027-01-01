package cli

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/fromix-de/gateos/internal/ctl/console"
	"github.com/fromix-de/gateos/internal/ctl/mgmt"
	"github.com/fromix-de/gateos/internal/ctl/netcfg"
	"github.com/fromix-de/gateos/internal/ctl/offsite"
	"github.com/fromix-de/gateos/internal/ctl/snmp"
	"github.com/fromix-de/gateos/internal/ctl/syslog"
	"github.com/fromix-de/gateos/internal/ctl/sysset"
	"github.com/fromix-de/libgate/gatectl"
)

const (
	usageAccess = "[-n] access mgmt|clients source ..."
	usageSet    = `[-n] set hostname host.domain
       gatectl [-n] set timezone zone
       gatectl [-n] set ntp [-t] server ...
       gatectl [-n] set syslog udp|tcp|tls://host[:port] [ca-file]
       gatectl [-n] set syslog none
       gatectl [-n] set snmp on|off
       gatectl [-n] set snmp source address ...
       gatectl [-n] set snmp user name [sha256|sha384|sha512]
       gatectl [-n] set snmp user|community none
       gatectl [-n] set snmp community
       gatectl [-n] set snmp port number
       gatectl [-n] set snmp arp on|off
       gatectl [-n] set snmp contact|location text
       gatectl [-n] set ssh key|password
       gatectl [-n] set backup server user@host[:port] [directory]
       gatectl [-n] set backup hostkey type key
       gatectl [-n] set backup passphrase
       gatectl [-n] set backup hour|keep number
       gatectl [-n] set backup on|off
       gatectl [-n] set mirror url
       gatectl [-n] set proxy [user@]host:port
       gatectl [-n] set proxy none`
)

// confirmation announces that a change has to be confirmed.
func confirmation() {
	console.Detail("confirmation", fmt.Sprintf("within %d seconds, otherwise taken back", int(gatectl.ConfirmWindow.Seconds())))
}

// agree ends a dry run or asks before the change.
func agree(o options) (bool, error) {
	if o.dry {
		console.Detail("result", "checked only, nothing was changed")
		return false, nil
	}
	return true, console.Ask("Apply?")
}

// change runs a command for the network: check, show, ask, activate.
func change(parse func([]string, gatectl.State) ([]gatectl.NetChange, error)) func(options, []string) error {
	return func(o options, args []string) error {
		s, err := netcfg.State()
		if err != nil {
			return err
		}
		changes, err := parse(args, s)
		if err != nil {
			return err
		}
		p, err := netcfg.Plan(changes, s.Revision)
		if err != nil {
			return err
		}
		console.Detail("change", p.Summary.String())
		for _, f := range p.Files {
			console.Detail("file", append([]string{f.Path}, changedLines(f.Before, f.After)...)...)
		}
		if p.Confirm {
			confirmation()
		}
		if ok, err := agree(o); !ok || err != nil {
			return err
		}
		return report(netcfg.Apply(changes, s.Revision, console.Actor()))
	}
}

func report(p *gatectl.Pending, summary gatectl.Text, err error) error {
	if err != nil {
		return err
	}
	if p != nil {
		console.Detail("active", p.Summary.String())
		console.Detail("until", p.Deadline.Local().Format(time.TimeOnly)+", then taken back")
		console.Detail("to keep it", keepHint(console.Local()))
		return nil
	}
	console.Detail("saved", summary.String())
	return nil
}

// keepHint names the way to confirm that is open to this session: the local
// console may confirm itself, an SSH session needs a new one.
func keepHint(local bool) string {
	if local {
		return "check the access, then run gatectl confirm"
	}
	return "open a new SSH session and run gatectl confirm there"
}

func oldNew(old, next string) {
	console.Detail("old", or(old, "-"))
	console.Detail("new", or(next, "-"))
}

func or(s, alt string) string {
	if s == "" {
		return alt
	}
	return s
}

// access replaces the sources of the management access or of the clients.
func access(o options, args []string) error {
	if len(args) < 2 || args[0] != "mgmt" && args[0] != "clients" {
		return console.UsageError(usageAccess)
	}
	a := mgmt.Access()
	if err := a.Error.Err(); err != nil {
		return err
	}
	clients, old := args[0] == "clients", a.Sources
	if clients {
		old = a.Clients
	}
	list := strings.Join(args[1:], ", ")
	if err := mgmt.Check(clients, list, a.Revision); err != nil {
		return err
	}
	console.Detail("change", "sources of "+map[bool]string{true: "the clients", false: "the management access"}[clients])
	oldNew(strings.Join(old, ", "), list)
	if !clients {
		confirmation()
	}
	if ok, err := agree(o); !ok || err != nil {
		return err
	}
	if clients {
		return report(nil, gatectl.Textf("client sources %s", list), mgmt.SetClients(list, a.Revision, console.Actor()))
	}
	p, err := mgmt.SetSources(list, a.Revision, console.Actor())
	return report(p, gatectl.Text{}, err)
}

// parseTimeServers reads "[-t] server ...".
func parseTimeServers(args []string) (gatectl.Setting, error) {
	flags, servers, ok := console.Flags(args, "t")
	if !ok || len(servers) == 0 {
		return gatectl.Setting{}, console.UsageError(usageSet)
	}
	_, trusted := flags['t']
	return gatectl.Setting{Kind: gatectl.SettingTime, Servers: servers, Trusted: trusted}, nil
}

// Values of gatectl set ssh.
const (
	loginKey      = "key"
	loginPassword = "password"
)

// loginMethods names what sshd(8) accepts.
func loginMethods(s gatectl.SSH) string {
	if s.KeyOnly {
		return "key only"
	}
	return "key or password"
}

// timeServers shows the servers and whether they are trusted.
func timeServers(servers []string, trusted bool) string {
	list := strings.Join(servers, " ")
	if trusted {
		list += " (trusted)"
	}
	return list
}

// set changes a setting of the system.
func set(o options, args []string) error {
	wrong := console.UsageError(usageSet)
	if len(args) < 2 {
		return wrong
	}
	now := sysset.Info("")
	target := func(proto, host string, port int) string {
		if host == "" {
			return "none"
		}
		return proto + "://" + net.JoinHostPort(host, strconv.Itoa(port))
	}
	var s gatectl.Setting
	var old, next string
	switch what, values := args[0], args[1:]; {
	case what == "hostname" && len(values) == 1:
		s.Kind = gatectl.SettingHostname
		s.Hostname, s.Domain, _ = strings.Cut(values[0], ".")
		old, next = now.Hostname+"."+now.Domain, values[0]
	case what == "timezone" && len(values) == 1:
		s = gatectl.Setting{Kind: gatectl.SettingTime, Zone: values[0], Servers: now.NTPServers, Trusted: now.NTPTrust == gatectl.TrustYes}
		old, next = now.Zone, values[0]
	case what == "ntp":
		var err error
		if s, err = parseTimeServers(values); err != nil {
			return err
		}
		s.Zone = now.Zone
		old, next = timeServers(now.NTPServers, now.NTPTrust == gatectl.TrustYes), timeServers(s.Servers, s.Trusted)
	case what == "syslog" && len(values) <= 2:
		var err error
		if s, err = parseLogTarget(values[0]); err != nil {
			return err
		}
		if len(values) == 2 {
			if s.LogProto != "tls" {
				return wrong
			}
			if s.LogCA, err = readCA(values[1]); err != nil {
				return err
			}
		}
		old, next = target(now.LogProto, now.LogHost, now.LogPort), target(s.LogProto, s.LogHost, s.LogPort)
		if s.LogProto == "tls" {
			next += " (CA certificates: " + map[bool]string{true: "of the system", false: "from the file"}[s.LogCA == ""] + ")"
		}
	case what == "snmp":
		stored, err := snmp.State()
		if err != nil {
			return err
		}
		if stored.Foreign {
			return snmp.ErrForeign
		}
		next, err := parseSNMP(*stored, values)
		if err != nil {
			return err
		}
		if err = askSNMP(&next, *stored, values[0]); err != nil {
			return err
		}
		s = gatectl.Setting{Kind: gatectl.SettingSNMP, SNMP: &next}
		// The detail of the change, also while the service is off.
		if _, err = sysset.Set(s, true); err != nil {
			return err
		}
		console.Detail("change", "snmp "+values[0])
		oldNew(snmpValue(*stored, values[0]), snmpValue(next, values[0]))
		return apply(o, s)
	case what == "backup":
		stored, err := offsite.State()
		if err != nil {
			return err
		}
		next, err := parseOffsite(*stored, values)
		if err != nil {
			return err
		}
		s = gatectl.Setting{Kind: gatectl.SettingOffsite, Offsite: &next}
		if next.HostKey == "" && next.Host != "" {
			if next.HostKey, next.Fingerprint, err = offsite.HostKey(next); err != nil {
				return err
			}
		}
		if _, err = sysset.Set(s, true); err != nil {
			return err
		}
		console.Detail("change", "backup "+values[0])
		oldNew(offsiteValue(*stored, values[0]), offsiteValue(next, values[0]))
		if next.HostKey != stored.HostKey && values[0] == "server" {
			console.Detail("host key", next.Fingerprint, "compare it with the one on the server: ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub")
		}
		return apply(o, s)
	case what == "ssh" && len(values) == 1 && (values[0] == loginKey || values[0] == loginPassword):
		if now.SSH == nil {
			return gatectl.Errorf("the setting of sshd cannot be read")
		}
		s = gatectl.Setting{Kind: gatectl.SettingSSH, SSH: &gatectl.SSH{KeyOnly: values[0] == loginKey}}
		old, next = loginMethods(*now.SSH), loginMethods(*s.SSH)
	case what == "mirror" && len(values) == 1:
		s = gatectl.Setting{Kind: gatectl.SettingSource, Mirror: values[0]}
		old, next = sysset.Mirror(), values[0]
	case what == "proxy" && len(values) == 1:
		stored := sysset.Proxy()
		p, err := parseProxy(values[0])
		if err != nil {
			return err
		}
		if p.User != "" {
			prompt := "Password of the proxy: "
			if p.HasPassword = stored.HasPassword && p.User == stored.User && strings.EqualFold(p.Host, stored.Host); p.HasPassword {
				prompt = "Password of the proxy (empty keeps the stored one): "
			}
			if p.Password, err = console.Secret(prompt); err != nil {
				return err
			}
		}
		s = gatectl.Setting{Kind: gatectl.SettingSource, Proxy: &p}
		old, next = or(stored.Address(), "none"), values[0]
	default:
		return wrong
	}
	if _, err := sysset.Set(s, true); err != nil {
		return err
	}
	console.Detail("change", args[0])
	oldNew(old, next)
	return apply(o, s)
}

// apply asks and carries out a setting that was checked and shown.
func apply(o options, s gatectl.Setting) error {
	if ok, err := agree(o); !ok || err != nil {
		return err
	}
	summary, err := sysset.Set(s, false)
	if err != nil {
		syslog.Logf("%s: setting %s refused: %v", console.Actor(), s.Kind, err)
		return err
	}
	syslog.Logf("%s: setting %s", console.Actor(), s.Kind)
	return report(nil, summary, nil)
}

func readCA(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 64<<10)) // the setting checks the size
	return string(data), err
}

var errNothingOpen = gatectl.Errorf("no change is waiting for confirmation")

// confirm keeps the open change if this session proves the access.
func confirm() error {
	if p := mgmt.Pending(); p != nil {
		remote, err := console.NewSession(p.Active)
		if err != nil {
			return err
		}
		if err = mgmt.Confirm(p.Token, remote, console.Actor()); err != nil {
			return err
		}
		console.Detail("confirmed", p.Summary.String())
		return nil
	}
	s, err := netcfg.State()
	if err != nil {
		return err
	}
	if s.Pending == nil {
		return errNothingOpen
	}
	if _, err = console.NewSession(s.Pending.Active); err != nil {
		return err
	}
	if err = netcfg.Confirm(s.Pending.Token, console.Actor()); err != nil {
		return err
	}
	console.Detail("confirmed", s.Pending.Summary.String())
	return nil
}

// rollback takes back an open change at once, otherwise, after a question,
// the last completed change of the network.
func rollback() error {
	summary, open, err := mgmt.Rollback(console.Actor())
	if err != nil {
		return err
	}
	if open {
		console.Detail("taken back", summary.String())
		return nil
	}
	s, err := netcfg.State()
	if err != nil {
		return err
	}
	if s.Pending == nil {
		if s.Previous.IsZero() {
			return errors.New("there is no change to take back")
		}
		console.Detail("last change", s.Previous.String())
		if err = console.Ask("Take back?"); err != nil {
			return err
		}
	}
	p, summary, err := netcfg.Rollback("", console.Actor())
	if err == nil && p == nil {
		console.Detail("taken back", strings.TrimPrefix(summary.String(), "taken back: "))
		return nil
	}
	return report(p, summary, err)
}
