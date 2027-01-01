// Package web implements gatectl web, the single command a product web
// interface may run through doas(1). It reads one request of the protocol
// in libgate/gatectl from standard input and answers on standard output.
// Every request is validated here again; the product service gains no
// other access to system files.
package web

import (
	"encoding/json"
	"fmt"
	"io"
	"regexp"

	"github.com/fromix-de/gateos/internal/ctl/accounts"
	"github.com/fromix-de/gateos/internal/ctl/backup"
	"github.com/fromix-de/gateos/internal/ctl/dns"
	"github.com/fromix-de/gateos/internal/ctl/inventory"
	"github.com/fromix-de/gateos/internal/ctl/mgmt"
	"github.com/fromix-de/gateos/internal/ctl/netcfg"
	"github.com/fromix-de/gateos/internal/ctl/offsite"
	"github.com/fromix-de/gateos/internal/ctl/outbound"
	"github.com/fromix-de/gateos/internal/ctl/pair"
	"github.com/fromix-de/gateos/internal/ctl/syslog"
	"github.com/fromix-de/gateos/internal/ctl/sysset"
	"github.com/fromix-de/gateos/internal/ctl/update"
	"github.com/fromix-de/gateos/internal/ctl/watch"
	"github.com/fromix-de/libgate/gatectl"
)

var actorPattern = regexp.MustCompile(`^[A-Za-z0-9._@-]{1,64}$`)

// Run answers one request. It fails only when no answer can be written.
func Run(in io.Reader, out io.Writer) error {
	response := handle(in)
	return json.NewEncoder(out).Encode(response)
}

func handle(in io.Reader) (response gatectl.Response) {
	data, err := io.ReadAll(io.LimitReader(in, gatectl.MaxMessage+1))
	if err == nil && len(data) > gatectl.MaxMessage {
		err = gatectl.Errorf("the request is too large")
	}
	var r gatectl.Request
	if err == nil {
		err = json.Unmarshal(data, &r)
	}
	if err == nil && !actorPattern.MatchString(r.Actor) {
		err = gatectl.Errorf("the user of the request is missing or invalid")
	}
	if err == nil {
		var sending bool
		sending, err = pair.Changed(sharedGroups(r), func() (err error) {
			response, err = dispatch(r)
			return err
		})
		if sending {
			pair.Start()
		}
	}
	if err != nil {
		response = gatectl.Response{Error: gatectl.TextOf(err)}
	}
	return response
}

// sharedGroups names the settings a request may change that both nodes of
// a pair have in common.
func sharedGroups(r gatectl.Request) []string {
	switch r.Op {
	case gatectl.OpNet:
		return []string{pair.GroupDNS, pair.GroupRoutes}
	case gatectl.OpRollback:
		return []string{pair.GroupDNS, pair.GroupRoutes, pair.GroupAccess}
	case gatectl.OpAccount:
		return []string{pair.GroupAccounts}
	case gatectl.OpSource:
		return []string{pair.GroupAccess}
	case gatectl.OpClients:
		return []string{pair.GroupClients}
	case gatectl.OpSetting:
		return []string{pair.GroupTime, pair.GroupLog, pair.GroupSNMP, pair.GroupSSH, pair.GroupBackup, pair.GroupSource}
	}
	return nil
}

// check validates a change that the web interface saves in its draft; nothing
// is changed. The change itself checks again.
func check(r gatectl.Request) error {
	switch {
	case r.Setting != nil:
		_, err := sysset.Set(*r.Setting, true)
		return err
	case r.Source != nil:
		return mgmt.Check(false, r.Source.New, r.Revision)
	case r.Clients != nil:
		return mgmt.Check(true, r.Clients.New, r.Revision)
	}
	return gatectl.Errorf("the change is missing")
}

func dispatch(r gatectl.Request) (gatectl.Response, error) {
	actor := r.Actor
	if r.Remote != "" {
		actor = fmt.Sprintf("%s (web %.64s)", r.Actor, r.Remote)
	}
	switch r.Op {
	case gatectl.OpState:
		s, err := netcfg.State()
		if err != nil {
			return gatectl.Response{}, err
		}
		if s.ServiceRdomain() != 1 {
			// The services use the resolver of the system.
		} else if servers, err := dns.Servers(); err != nil {
			s.DNS.Error = gatectl.TextOf(err)
		} else {
			s.DNS.Servers = servers
		}
		s.SystemDNS = dns.Local()
		// Without the group gateadmin (installations before the system
		// accounts) the list stays empty; creating an account names the cause.
		s.Accounts, _ = accounts.List(accounts.Admin)
		s.Access = mgmt.Access()
		if s.Outbound.Services, err = outbound.State(); err != nil {
			s.Outbound.Error = gatectl.TextOf(err)
		}
		return gatectl.Response{State: &s}, nil
	case gatectl.OpNet:
		p, summary, err := netcfg.Apply(r.Net, r.Revision, actor)
		return gatectl.Response{Pending: p, Message: summary}, err
	case gatectl.OpConfirm:
		return gatectl.Response{}, netcfg.Confirm(r.Token, actor)
	case gatectl.OpRollback:
		// A token names a change of the network, or the open one of the access.
		if o := mgmt.Pending(); r.Token == "" || o != nil && o.Token == r.Token {
			if summary, open, err := mgmt.Rollback(actor); open || err != nil {
				return gatectl.Response{Message: gatectl.Textf("taken back: %s", summary)}, err
			}
		}
		p, summary, err := netcfg.Rollback(r.Token, actor)
		return gatectl.Response{Pending: p, Message: summary}, err
	case gatectl.OpAccount:
		if r.Account == nil {
			return gatectl.Response{}, gatectl.Errorf("the account is missing")
		}
		done, err := accounts.Sync(accounts.Admin, *r.Account)
		if err != nil {
			return gatectl.Response{}, refused(actor, "system account "+r.Account.Name, err)
		}
		message := gatectl.Textf("system account %s: %s", r.Account.Name, done)
		syslog.Logf("%s: %s", actor, message)
		return gatectl.Response{Message: message}, nil
	case gatectl.OpSource:
		if r.Source == nil {
			return gatectl.Response{}, gatectl.Errorf("the change is missing")
		}
		p, err := mgmt.SetSources(r.Source.New, r.Revision, actor)
		if err != nil {
			return gatectl.Response{}, refused(actor, "management sources "+r.Source.New, err)
		}
		return gatectl.Response{Pending: p, Message: p.Summary}, nil
	case gatectl.OpClients:
		if r.Clients == nil {
			return gatectl.Response{}, gatectl.Errorf("the change is missing")
		}
		if err := mgmt.SetClients(r.Clients.New, r.Revision, actor); err != nil {
			return gatectl.Response{}, refused(actor, "client sources "+r.Clients.New, err)
		}
		return gatectl.Response{Message: gatectl.Textf("client sources set")}, nil
	case gatectl.OpOutbound:
		if r.Outbound == nil {
			return gatectl.Response{}, gatectl.Errorf("the destinations are missing")
		}
		return gatectl.Response{}, outbound.Set(*r.Outbound, actor)
	case gatectl.OpSourceConfirm:
		return gatectl.Response{Message: gatectl.Textf("management source confirmed")}, mgmt.Confirm(r.Token, r.Remote, actor)
	case gatectl.OpSystem:
		info := sysset.Info(r.Detail)
		info.Backup = backup.WebState()
		var err error
		if info.Offsite, err = backup.OffsiteState(); err != nil {
			info.Errors = append(info.Errors, gatectl.TextOf(err))
		}
		return gatectl.Response{System: &info}, nil
	case gatectl.OpInventory:
		v := inventory.Read()
		return gatectl.Response{Inventory: &v}, nil
	case gatectl.OpAlarms:
		list, err := watch.Alarms()
		return gatectl.Response{Alarms: list}, err
	case gatectl.OpBill:
		bill, err := update.Bill()
		return gatectl.Response{Output: bill}, err
	case gatectl.OpSetting:
		if r.Setting == nil {
			return gatectl.Response{}, gatectl.Errorf("the setting is missing")
		}
		msg, err := sysset.Set(*r.Setting, false)
		logResult(actor, "setting "+r.Setting.Kind, err)
		return gatectl.Response{Message: msg}, err
	case gatectl.OpCheck:
		return gatectl.Response{}, check(r)
	case gatectl.OpService:
		msg, err := sysset.Restart(r.Service)
		logResult(actor, "restart of service "+r.Service, err)
		return gatectl.Response{Message: msg}, err
	case gatectl.OpPower:
		msg, err := sysset.Power(r.Action)
		logResult(actor, "action "+r.Action, err)
		return gatectl.Response{Message: msg}, err
	case gatectl.OpDiagnose:
		if r.Diagnose == nil {
			return gatectl.Response{}, gatectl.Errorf("the test is missing")
		}
		out, err := sysset.Diagnose(*r.Diagnose)
		return gatectl.Response{Output: out}, err
	case gatectl.OpBackup:
		err := backup.StartWeb([]byte(r.Passphrase))
		logResult(actor, "backup for download", err)
		return gatectl.Response{Message: gatectl.Textf("backup started")}, err
	case gatectl.OpOffsiteTest:
		msg, err := offsite.Test()
		logResult(actor, "test of the backup on another system", err)
		return gatectl.Response{Message: msg}, err
	case gatectl.OpOffsiteSend:
		err := backup.StartOffsite()
		logResult(actor, "backup on another system", err)
		return gatectl.Response{Message: gatectl.Textf("backup started")}, err
	case gatectl.OpBackupDelete:
		err := backup.DeleteExport(r.File)
		logResult(actor, "backup deleted", err)
		return gatectl.Response{}, err
	case gatectl.OpUpdateState:
		if err := update.PrepareImport(); err != nil {
			return gatectl.Response{}, err
		}
		return gatectl.Response{Update: update.WebState()}, nil
	case gatectl.OpUpdateCheck:
		st, err := update.WebCheck()
		logResult(actor, "check of uploaded update files", err)
		return gatectl.Response{Update: st}, err
	case gatectl.OpUpdateSearch, gatectl.OpUpdateFetch, gatectl.OpUpdateTest:
		if r.Update == nil {
			return gatectl.Response{}, gatectl.Errorf("the request is incomplete")
		}
		switch r.Op {
		case gatectl.OpUpdateSearch:
			err := update.WebSearch(*r.Update)
			logResult(actor, "search for updates", err)
			return gatectl.Response{}, err
		case gatectl.OpUpdateFetch:
			err := update.WebFetch(*r.Update)
			logResult(actor, "download of updates ("+r.Update.Kind+")", err)
			return gatectl.Response{}, err
		}
		text, err := update.WebTest(*r.Update)
		return gatectl.Response{Message: text}, err
	case gatectl.OpUpdateStart:
		err := update.WebStart()
		logResult(actor, "update started", err)
		return gatectl.Response{Message: gatectl.Textf("update started")}, err
	case gatectl.OpUpdateRestore:
		err := update.WebRestore()
		logResult(actor, "restore of the product started", err)
		return gatectl.Response{Message: gatectl.Textf("restore started")}, err
	case gatectl.OpUpdateDiscard:
		err := update.WebDiscard()
		logResult(actor, "update files discarded", err)
		return gatectl.Response{}, err
	case gatectl.OpUpdateLatest:
		if r.Update == nil {
			return gatectl.Response{}, gatectl.Errorf("the request is incomplete")
		}
		latest, err := update.WebLatest(*r.Update)
		return gatectl.Response{Update: &gatectl.UpdateState{Latest: latest}}, err
	}
	return gatectl.Response{}, gatectl.Errorf("unknown operation %q", r.Op)
}

// refused logs a change that was not made and returns its error; the change
// itself is logged where it is carried out.
func refused(actor, what string, err error) error {
	logResult(actor, what, err)
	return err
}

func logResult(actor, what string, err error) {
	if err != nil {
		syslog.Logf("%s: %s refused: %v", actor, what, err)
		return
	}
	syslog.Logf("%s: %s", actor, what)
}
