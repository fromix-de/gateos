package pair

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/fromix-de/gateos/internal/command"
	"github.com/fromix-de/gateos/internal/ctl/accounts"
	"github.com/fromix-de/gateos/internal/ctl/dns"
	"github.com/fromix-de/gateos/internal/ctl/mgmt"
	"github.com/fromix-de/gateos/internal/ctl/netcfg"
	"github.com/fromix-de/gateos/internal/ctl/offsite"
	"github.com/fromix-de/gateos/internal/ctl/snmp"
	"github.com/fromix-de/gateos/internal/ctl/syslog"
	"github.com/fromix-de/gateos/internal/ctl/sysset"
	"github.com/fromix-de/libgate/gatectl"
)

const partnerActor = "partner node"

// resolvers are the DNS servers of the system and, with a routing domain of
// their own, of the services.
type resolvers struct {
	System  []string `json:"system"`
	Service []string `json:"service"`
}

type account struct {
	Name string   `json:"name"`
	Hash string   `json:"hash"`
	Keys []string `json:"keys"`
}

// typed makes a group from functions with the type of its value.
func typed[T any](read func() (T, error), apply func(T, setting) (string, error)) group {
	return group{
		read: func() (any, error) { return read() },
		apply: func(s setting) (string, error) {
			var v T
			if err := json.Unmarshal(s.Value, &v); err != nil {
				return "", err
			}
			if s.Dry && s.Name != GroupShares {
				return "", nil
			}
			return apply(v, s)
		},
	}
}

func tokenOf(p *gatectl.Pending, err error) (string, error) {
	if err != nil || p == nil {
		return "", err
	}
	return p.Token, nil
}

// system is a group that sysset reads and sets.
func system(read func(gatectl.SystemInfo) gatectl.Setting, kind string) group {
	return typed(
		func() (gatectl.Setting, error) {
			s := read(sysset.Info(""))
			s.Kind = kind
			return s, nil
		},
		func(v gatectl.Setting, _ setting) (string, error) {
			v.Kind = kind
			_, err := sysset.Set(v, false)
			return "", err
		})
}

func sources(list func(gatectl.Access) []string, set func(list, revision string) (string, error)) group {
	return typed(
		func() ([]string, error) {
			a := mgmt.Access()
			return list(a), a.Error.Err()
		},
		func(v []string, _ setting) (string, error) {
			a := mgmt.Access()
			if err := a.Error.Err(); err != nil {
				return "", err
			}
			return set(strings.Join(v, ", "), a.Revision)
		})
}

var systemGroups = groups{
	GroupDNS: typed(readResolvers, setResolvers),
	GroupTime: system(func(i gatectl.SystemInfo) gatectl.Setting {
		return gatectl.Setting{Zone: i.Zone, Servers: i.NTPServers, Trusted: i.NTPTrust == gatectl.TrustYes}
	}, gatectl.SettingTime),
	GroupLog: system(func(i gatectl.SystemInfo) gatectl.Setting {
		return gatectl.Setting{LogHost: i.LogHost, LogPort: i.LogPort, LogProto: i.LogProto, LogCA: i.LogCA}
	}, gatectl.SettingSyslog),
	// With the secrets, as the partner has to serve the same requests.
	GroupSNMP: typed(snmp.Stored, func(v gatectl.SNMP, _ setting) (string, error) {
		_, err := snmp.Set(v, false)
		return "", err
	}),
	// With the public key of the backups; each node logs in with its own key.
	GroupBackup: typed(offsite.Load, func(v offsite.Stored, _ setting) (string, error) { return "", offsite.Adopt(v) }),
	// The login with a key was proven on the other node, which has the same
	// accounts.
	GroupSSH: typed(
		func() (bool, error) {
			s := sysset.Info("")
			if s.SSH == nil {
				return false, errors.New("the setting of sshd cannot be read")
			}
			return s.SSH.KeyOnly, nil
		},
		func(on bool, _ setting) (string, error) {
			_, err := sysset.SetKeyOnly(on, false, false)
			return "", err
		}),
	GroupSource: system(func(gatectl.SystemInfo) gatectl.Setting {
		p := sysset.Proxy()
		p.HasPassword = false
		return gatectl.Setting{Mirror: sysset.Mirror(), Proxy: &p}
	}, gatectl.SettingSource),
	GroupAccess: sources(func(a gatectl.Access) []string { return a.Sources }, func(list, revision string) (string, error) {
		return tokenOf(mgmt.SetSources(list, revision, partnerActor))
	}),
	GroupClients: sources(func(a gatectl.Access) []string { return a.Clients }, func(list, revision string) (string, error) {
		return "", mgmt.SetClients(list, revision, partnerActor)
	}),
	GroupAccounts: typed(readAccounts, setAccounts),
	GroupRoutes: typed(
		func() (routing, error) {
			s, err := netcfg.State()
			return routingOf(s).withZones(s, true), err
		},
		func(v routing, _ setting) (string, error) {
			s, err := netcfg.State()
			if err != nil {
				return "", err
			}
			changes := routingOf(s).changes(v.withZones(s, false))
			if len(changes) == 0 {
				return "", nil
			}
			p, _, err := netcfg.Apply(changes, s.Revision, partnerActor)
			return tokenOf(p, err)
		}),
	GroupShares: typed(readShares, setShares),
}

func readResolvers() (resolvers, error) {
	s, err := netcfg.State()
	if err != nil {
		return resolvers{}, err
	}
	local := dns.Local()
	if err = local.Error.Err(); err != nil {
		return resolvers{}, err
	}
	r := resolvers{System: local.Servers, Service: []string{}}
	if s.ServiceRdomain() == 1 {
		r.Service, err = dns.Servers()
	}
	return r, err
}

func setResolvers(v resolvers, _ setting) (string, error) {
	now, err := readResolvers()
	if err != nil {
		return "", err
	}
	s, err := netcfg.State()
	if err != nil {
		return "", err
	}
	var changes []gatectl.NetChange
	if !slices.Equal(now.System, v.System) {
		changes = append(changes, gatectl.NetChange{Kind: gatectl.KindDNS, Servers: v.System})
	}
	if len(now.Service) > 0 && len(v.Service) > 0 && !slices.Equal(now.Service, v.Service) {
		changes = append(changes, gatectl.NetChange{Kind: gatectl.KindDNS, Rdomain: 1, Servers: v.Service})
	}
	if len(changes) == 0 {
		return "", errors.New("the services of the nodes are in different routing domains")
	}
	p, _, err := netcfg.Apply(changes, s.Revision, partnerActor)
	return tokenOf(p, err)
}

func readAccounts() ([]account, error) {
	list, err := accounts.List(accounts.Admin)
	if err != nil {
		return nil, err
	}
	out := []account{}
	for _, a := range list {
		hash, err := passwordOf(a.Name)
		if err != nil {
			return nil, err
		}
		out = append(out, account{a.Name, hash, append([]string{}, a.Keys...)})
	}
	slices.SortFunc(out, func(a, b account) int { return strings.Compare(a.Name, b.Name) })
	return out, nil
}

func setAccounts(v []account, _ setting) (string, error) {
	if len(v) == 0 {
		return "", errors.New("the partner sent no administrator account")
	}
	for _, a := range v {
		if _, err := accounts.Sync(accounts.Admin, gatectl.Account{Name: a.Name, Present: true, Hash: a.Hash, Keys: a.Keys}); err != nil {
			return "", err
		}
	}
	list, err := accounts.List(accounts.Admin)
	if err != nil {
		return "", err
	}
	for _, a := range list {
		if slices.ContainsFunc(v, func(w account) bool { return w.Name == a.Name }) {
			continue
		}
		if _, err = accounts.Sync(accounts.Admin, gatectl.Account{Name: a.Name}); err != nil {
			return "", err
		}
	}
	return "", nil
}

// passwordOf returns the password hash of an account.
func passwordOf(name string) (string, error) {
	passwd, err := os.ReadFile("/etc/master.passwd")
	if err != nil {
		return "", err
	}
	for line := range strings.SplitSeq(string(passwd), "\n") {
		if f := strings.Split(line, ":"); len(f) > 2 && f[0] == name {
			return f[1], accounts.ValidHash(f[1])
		}
	}
	return "", fmt.Errorf("account %s is missing", name)
}

// waitingChange reports whether a change on this node waits for its
// confirmation. Nothing is sent before: it may be taken back.
func waitingChange() (bool, error) {
	s, err := netcfg.State()
	return s.Pending != nil || mgmt.Pending() != nil, err
}

// confirmChange keeps the change the partner has just made here.
func confirmChange(token string) error {
	if p := mgmt.Pending(); p != nil && p.Token == token {
		return mgmt.Confirm(token, "", partnerActor)
	}
	return netcfg.Confirm(token, partnerActor)
}

// applySetting serves the partner.
func applySetting(s setting) (string, error) {
	r, err := readRecord()
	if err != nil {
		return "", err
	}
	if r == nil {
		return "", errors.New("this node belongs to no pair")
	}
	token, err := systemGroups.receive(s, r.Open)
	if err != nil || s.Dry {
		if err != nil {
			syslog.Logf("%s: %s refused: %v", partnerActor, s.Name, err)
		}
		return token, err
	}
	syslog.Logf("%s: %s set", partnerActor, s.Name)
	return token, update(func(now *record) (*record, error) {
		if now != nil {
			now.Open = without(now.Open, s.Name)
		}
		return now, nil
	})
}

func readSetting(name string) (setting, error) {
	v, err := systemGroups.value(name)
	if err != nil {
		return setting{}, err
	}
	skew, err := ownSkew()
	return setting{Name: name, Value: v, Skew: skew}, err
}

// Changed runs a guided change of system settings and notes the groups it
// changed, so that the partner gets them. Without a pair it only runs fn.
func Changed(names []string, fn func() error) (sending bool, err error) {
	r, err := readRecord()
	if err != nil {
		return false, err
	}
	if r == nil || r.Phase == phaseWaiting {
		return false, fn()
	}
	before := systemGroups.digests(names...)
	problem := fn()
	after := systemGroups.digests(names...)
	var changed []string
	for _, name := range names {
		if before[name] != after[name] && after[name] != "" {
			changed = append(changed, name)
		}
	}
	if len(changed) == 0 {
		return false, problem
	}
	if err = markOpen(changed...); err != nil {
		return false, errors.Join(problem, err)
	}
	return true, problem
}

func markOpen(names ...string) error {
	return update(func(r *record) (*record, error) {
		if r != nil {
			r.Open = with(r.Open, names...)
		}
		return r, nil
	})
}

// Start sends the open groups in the background; the web interface does not
// wait for the partner. The job of cron(8) repeats what fails.
func Start() {
	cmd := command.Detached(gatectlBin, SyncJob)
	if err := cmd.Start(); err != nil {
		syslog.Logf("comparison of the pair not started: %v", err)
		return
	}
	_ = cmd.Process.Release()
}

// sendOpen sends the groups noted in the record.
func sendOpen(r *record, force bool) error {
	if len(r.Open) == 0 {
		return nil
	}
	if waits, err := waitingChange(); err != nil || waits {
		return err
	}
	if slices.Contains(r.Open, GroupShares) {
		// The connection for the states may be missing here as well, after
		// the partner was replaced.
		if err := refreshShares(r); err != nil {
			return err
		}
	}
	skew, err := ownSkew()
	if err != nil {
		return err
	}
	return systemGroups.push(r.Open, force, skew, partnerOf(r, nil), func(name, digest string) error {
		if systemGroups.digests(name)[name] != digest {
			return nil // changed again meanwhile
		}
		return update(func(now *record) (*record, error) {
			if now != nil {
				now.Open = without(now.Open, name)
			}
			return now, nil
		})
	})
}

// fetch takes the groups that differ from the partner.
func fetch(r *record) error {
	partner := partnerOf(r, nil)
	for _, name := range with(r.Open, r.Different...) {
		a, err := partner.ask(request{Op: opRead, Setting: &setting{Name: name}})
		if err == nil && a.Setting == nil {
			err = errors.New("the partner sent no settings")
		}
		if err != nil {
			return err
		}
		a.Setting.Name, a.Setting.Force = name, true
		token, err := systemGroups.receive(*a.Setting, nil)
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		if token != "" {
			// The partner still answers over the changed network.
			if _, err = partner.ask(request{Op: opRead, Setting: &setting{Name: name}}); err != nil {
				return fmt.Errorf("%s: not kept, the partner cannot be reached with it: %w", name, err)
			}
			if err = confirmChange(token); err != nil {
				return err
			}
		}
		if err = update(func(now *record) (*record, error) {
			if now != nil {
				now.Open = without(now.Open, name)
			}
			return now, nil
		}); err != nil {
			return err
		}
	}
	return nil
}
