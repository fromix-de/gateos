package cli

import (
	"fmt"
	"strconv"
	"time"

	"github.com/fromix-de/gateos/internal/ctl/console"
	"github.com/fromix-de/gateos/internal/ctl/pair"
	"github.com/fromix-de/libgate/gatectl"
)

const usagePair = `[-n] ha add [-l interface] host mgmt|int|ext=address ...
       gatectl [-n] ha join -l interface | address
       gatectl [-n] ha share [-v vhid] int|ext=address ...
       gatectl [-n] ha unshare
       gatectl ha master [-f] host
       gatectl ha prefer [-w minutes] host | none
       gatectl ha address address
       gatectl ha resolve local | partner
       gatectl ha leave`

// pairing couples this node with a second one.
func pairing(o options, args []string) error {
	wrong := console.UsageError(usagePair)
	if len(args) == 0 {
		return wrong
	}
	what := args[0]
	given, args, ok := console.Flags(args[1:], "fl:v:w:")
	link, linked := given['l']
	number, numbered := given['v']
	_, force := given['f']
	minutes, waits := given['w']
	if !ok || linked && what != "add" && what != "join" || numbered && what != "share" || force && what != "master" || waits && what != "prefer" {
		return wrong
	}
	switch {
	case what == "add" && len(args) >= 2:
		return pairAdd(o, link, args)
	case what == "join" && linked && len(args) == 0:
		return pairJoin(o, link, "")
	case what == "join" && !linked && len(args) == 1:
		return pairJoin(o, "", args[0])
	case what == "share" && len(args) > 0:
		vhid := 0
		if numbered {
			var err error
			if vhid, err = strconv.Atoi(number); err != nil || vhid < 1 || vhid > 255 {
				return wrong
			}
		}
		return pairShare(o, func() (*pair.SharePlan, error) { return pair.PlanShare(vhid, args) }, pair.Share)
	case what == "unshare" && len(args) == 0:
		return pairShare(o, pair.PlanUnshare, pair.Unshare)
	case what == "master" && !o.dry && len(args) == 1:
		if err := pair.Master(args[0], force, console.Actor()); err != nil {
			return err
		}
		return show(options{}, []string{"ha"})
	case what == "prefer" && !o.dry && len(args) == 1:
		wait := pair.DefaultWait
		if waits {
			var err error
			if wait, err = strconv.Atoi(minutes); err != nil || wait < 0 || wait > pair.MaxWait || args[0] == "none" {
				return wrong
			}
		}
		if err := pair.Prefer(args[0], wait, console.Actor()); err != nil {
			return err
		}
		return show(options{}, []string{"ha"})
	case what == "address" && !o.dry && len(args) == 1:
		if err := pair.SetAddress(args[0], console.Actor()); err != nil {
			return err
		}
		return show(options{}, []string{"ha"})
	case what == "resolve" && !o.dry && len(args) == 1 && (args[0] == "local" || args[0] == "partner"):
		console.Detail("change", map[string]string{
			"local":   "the partner adopts the state and settings of this node, its own changes are lost",
			"partner": "this node adopts the state and settings of the partner, its own changes are lost",
		}[args[0]])
		if err := console.Ask("Continue?"); err != nil {
			return err
		}
		if err := pair.Sync(args[0]); err != nil {
			return err
		}
		return show(options{}, []string{"ha"})
	case what == "leave" && !o.dry && len(args) == 0:
		console.Detail("change", "end the pair, both nodes keep their configuration", "shared addresses stay with the master")
		if err := console.Ask("End the pair?"); err != nil {
			return err
		}
		told, err := pair.Leave(console.Actor())
		if err != nil {
			return err
		}
		console.Detail("done", "this node belongs to no pair")
		if !told {
			console.Detail("partner", "not reached, run gatectl ha leave there as well")
		}
		return nil
	}
	return wrong
}

func pairAdd(o options, link string, args []string) error {
	p, err := pair.PlanAdd(link, args[0], args[1:])
	if err != nil {
		return err
	}
	console.Detail("second node", p.Name)
	console.Detail("addresses", p.Cards...)
	console.Detail("connection", over(link, p.Address))
	if ok, err := agree(o); !ok || err != nil {
		return err
	}
	code, until, err := pair.Add(p, console.Actor())
	if err != nil {
		return err
	}
	console.Detail("code", code)
	console.Detail("valid until", until.Local().Format(time.DateTime)+", for one node")
	console.Detail("next", "install the second node with this code, or run", "gatectl ha join there")
	return nil
}

// pairShare begins or ends the sharing of the service addresses.
func pairShare(o options, plan func() (*pair.SharePlan, error), apply func(*pair.SharePlan, string) (*gatectl.Pending, error)) error {
	p, err := plan()
	if err != nil {
		return err
	}
	console.Detail("change", p.Lines...)
	console.Detail("interruption", "connections through this node end")
	if p.Confirm {
		confirmation()
	}
	if ok, err := agree(o); !ok || err != nil {
		return err
	}
	pending, err := apply(p, console.Actor())
	if err != nil {
		return err
	}
	if pending != nil {
		console.Detail("partner", "follows after the confirmation")
		return report(pending, gatectl.Text{}, nil)
	}
	return show(options{}, []string{"ha"})
}

func pairJoin(o options, link, address string) error {
	first, err := pair.CheckJoin(link, address)
	if err != nil {
		return err
	}
	console.Detail("first node", over(link, first))
	console.Detail("replaced", "rules, users, administrators, network and system settings", "of this node by those of the first one")
	console.Detail("kept", "logs, statistics, SSH host keys, web certificate")
	console.Detail("backup", "gatectl backup create, this cannot be taken back")
	if o.dry {
		_, err = agree(o)
		return err
	}
	if err = console.Ask("Is there a backup, and may the configuration be replaced?"); err != nil {
		return err
	}
	code, err := console.Secret("Code of the first node: ")
	if err != nil {
		return err
	}
	if err = pair.Join(link, first, code); err != nil {
		return err
	}
	console.Detail("paired", "the system restarts in a few seconds")
	return nil
}

func over(link, address string) string {
	if link == "" {
		return fmt.Sprintf("%s over the management network", address)
	}
	return fmt.Sprintf("%s over %s", address, link)
}
