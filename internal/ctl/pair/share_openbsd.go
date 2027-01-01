package pair

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"time"

	gateos "github.com/fromix-de/gateos"
	"github.com/fromix-de/gateos/internal/change"
	"github.com/fromix-de/gateos/internal/ctl/netcfg"
	"github.com/fromix-de/gateos/internal/ctl/outbound"
	"github.com/fromix-de/gateos/internal/ctl/syslog"
	"github.com/fromix-de/gateos/internal/ctl/sysset"
	"github.com/fromix-de/gateos/internal/profile"
	"github.com/fromix-de/gateos/internal/sshclient"
	"github.com/fromix-de/libgate/gatectl"
	"github.com/fromix-de/libgate/pairstate"
)

const (
	rulesFile = "/etc/pf.d/pair.conf"
	// Marks of a demotion; rc(8) empties the directory at the start of the
	// system, when the demotion is gone as well.
	heldMark   = "/var/run/gatectl.pair-held"
	switchMark = "/var/run/gatectl.pair-switch"
	// The preferred master stays backup until its next start.
	stayMark = "/var/run/gatectl.pair-stay"
)

// EnsureRules creates the file the packet filter rules include.
func EnsureRules() error {
	if err := root(); err != nil {
		return err
	}
	return outbound.EnsureRules(rulesFile, gateos.PairTemplate)
}

func rulesOf(list []netcfg.Share, link string) string {
	var cards []string
	for _, s := range list {
		cards = append(cards, s.Interface)
	}
	return rulesFor(cards, link)
}

// setSharing lets the nodes hear each other before an address is shared;
// otherwise both would serve it.
func setSharing(want netcfg.Sharing, link, actor string) (*gatectl.Pending, error) {
	if len(want.Shares) > 0 {
		if err := outbound.SetRules(rulesFile, rulesOf(want.Shares, link)); err != nil {
			return nil, err
		}
	}
	p, summary, err := netcfg.SetSharing(want, actor)
	if err != nil {
		return nil, errors.Join(err, syncRules(link))
	}
	if !summary.IsZero() {
		syslog.Logf("%s: %s", actor, summary)
	}
	if len(want.Shares) == 0 && p == nil {
		err = outbound.SetRules(rulesFile, rulesOf(nil, ""))
	}
	return p, err
}

// syncRules brings the rules in line with the shared addresses.
func syncRules(link string) error {
	list, err := netcfg.Shares()
	if err != nil {
		return err
	}
	return outbound.SetRules(rulesFile, rulesOf(list, link))
}

func readShares() ([]shared, error) {
	s, err := netcfg.State()
	if err != nil {
		return nil, err
	}
	list, err := netcfg.Shares()
	return sharedBy(s, list), err
}

func ownSkew() (int, error) {
	list, err := netcfg.Shares()
	if err != nil || len(list) == 0 {
		return skewFirst, err
	}
	return list[0].Skew, nil
}

func wanted(r *record, want []shared, skew int) (netcfg.Sharing, error) {
	s, err := netcfg.State()
	if err != nil {
		return netcfg.Sharing{}, err
	}
	present, err := netcfg.Shares()
	if err != nil {
		return netcfg.Sharing{}, err
	}
	return sharing(want, s, present, skew, r.Link, r.First)
}

// setShares serves the partner.
func setShares(want []shared, s setting) (string, error) {
	r, err := readRecord()
	if err != nil {
		return "", err
	}
	if r == nil {
		return "", errors.New("this node belongs to no pair")
	}
	if err = checkRules(); err != nil {
		return "", err
	}
	next, err := wanted(r, want, otherSkew(s.Skew))
	if err != nil {
		return "", err
	}
	if s.Dry {
		if _, err = netcfg.PlanSharing(next); err != nil && len(next.Shares) > 0 {
			return "", err
		}
		return "", nil
	}
	list, err := netcfg.Shares()
	if err != nil {
		return "", err
	}
	// The master stays the master when the addresses are new here: it ranks
	// lower for some seconds while pfsync(4) asks this node for its states.
	joins := len(list) == 0 && len(next.Shares) > 0
	if joins {
		if err = demote(heldMark, demoteHeld, true); err != nil {
			return "", err
		}
	}
	token, err := tokenOf(setSharing(next, r.Link, partnerActor))
	if err != nil && joins {
		err = errors.Join(err, demote(heldMark, demoteHeld, false))
	}
	if err == nil {
		if problem := refreshStatus(); problem != nil { // the next minute repeats it
			syslog.Logf("role of this node not noted: %v", problem)
		}
	}
	return token, err
}

// refreshShares brings pfsync(4) in line with the pair.
func refreshShares(r *record) error {
	list, err := readShares()
	if err != nil || len(list) == 0 {
		return err
	}
	next, err := wanted(r, list, skewFirst)
	if err != nil {
		return err
	}
	_, err = setSharing(next, r.Link, "gatectl ha")
	return err
}

// SharePlan is the check of Share and Unshare for the question before the
// change.
type SharePlan struct {
	Lines   []string
	Confirm bool // the management address of this node changes

	record *record
	want   netcfg.Sharing
}

// equalPair asks the partner and checks that the states were equal at the
// last comparison. Other results can be accepted.
func equalPair(accepted ...string) (*record, status, error) {
	if err := errors.Join(root(), checkRules()); err != nil {
		return nil, status{}, err
	}
	r, err := readRecord()
	if err != nil {
		return nil, status{}, err
	}
	if r == nil || r.Phase != phasePaired {
		return nil, status{}, errors.New("this node is not paired yet")
	}
	if waits, err := waitingChange(); err != nil || waits {
		return nil, status{}, errors.Join(err, errors.New("a change is waiting for confirmation"))
	}
	product, err := installed()
	if err != nil {
		return nil, status{}, err
	}
	theirs, err := partnerOf(r, node{product, r}.Status).Status()
	if err == nil && r.Result != resultSame && !slices.Contains(accepted, r.Result) {
		err = errors.New("the states of the nodes are not equal, see gatectl show ha")
	}
	return r, theirs, err
}

// PlanShare checks new shared addresses on both nodes.
func PlanShare(vhid int, addresses []string) (*SharePlan, error) {
	r, theirs, err := equalPair()
	if err != nil {
		return nil, err
	}
	s, err := netcfg.State()
	if err != nil {
		return nil, err
	}
	if present, err := netcfg.Shares(); err != nil {
		return nil, err
	} else if len(present) > 0 {
		return nil, errors.New("the addresses are shared already, end this first with gatectl ha unshare")
	}
	own, err := cards(s)
	if err != nil {
		return nil, err
	}
	want, address, err := newShares(own, addresses, theirs.Cards, vhid, func() string {
		var raw [10]byte
		_, _ = rand.Read(raw[:]) // never fails
		return hex.EncodeToString(raw[:])[:19]
	})
	if err != nil {
		return nil, err
	}
	p := &SharePlan{record: r}
	if p.want, err = sharing(want, s, nil, skewFirst, r.Link, r.First); err != nil {
		return nil, err
	}
	p.want.Own = map[string]netcfg.Addresses{}
	d, err := profile.Installed()
	if err != nil {
		return nil, err
	}
	// The settings file holds the address of the web interface as soon as
	// the product has started once; before, config.yaml does.
	config, err := os.ReadFile(d.Settings())
	if errors.Is(err, os.ErrNotExist) {
		config, err = os.ReadFile(d.Config())
	}
	if err != nil {
		return nil, err
	}
	for i, w := range want {
		name := p.want.Shares[i].Interface
		p.want.Own[name] = address[w.Card]
		p.Lines = append(p.Lines, fmt.Sprintf("%s: %s shared (vhid %d), this node gets %s", name, p.want.Shares[i].Address, w.VHID, address[w.Card]))
		if w.Card == "all" && (listensOn(string(config), p.want.Shares[i].Address.V4.Addr()) || listensOn(string(config), p.want.Shares[i].Address.V6.Addr())) {
			return nil, errors.New("the web interface is bound to the address that is to be shared; set only the port in its settings first")
		}
	}
	plan, err := netcfg.PlanSharing(p.want)
	if err != nil {
		return nil, err
	}
	p.Confirm = plan.Confirm
	value, err := json.Marshal(want)
	if err != nil {
		return nil, err
	}
	_, err = partnerOf(r, nil).ask(request{Op: opApply, Setting: &setting{Name: GroupShares, Value: value, Dry: true}})
	return p, err
}

// Share shares the addresses. This node changes first: the partner cannot
// serve an address that is still in use here.
func Share(p *SharePlan, actor string) (*gatectl.Pending, error) {
	pending, err := setSharing(p.want, p.record.Link, actor)
	if err != nil {
		return nil, err
	}
	if err = markOpen(GroupShares); err != nil || pending != nil {
		return pending, err
	}
	return nil, Sync("")
}

// PlanUnshare checks the end of the shared addresses.
func PlanUnshare() (*SharePlan, error) {
	r, err := readRecord()
	if err != nil {
		return nil, err
	}
	if r == nil {
		// The pair has ended and this node kept the addresses.
		if err = errors.Join(root(), checkRules()); err != nil {
			return nil, err
		}
		r = &record{}
	} else if r, _, err = equalPair(); err != nil {
		return nil, err
	}
	list, err := netcfg.Shares()
	if err != nil {
		return nil, err
	}
	if len(list) == 0 {
		return nil, errors.New("no addresses are shared")
	}
	p := &SharePlan{record: r, want: netcfg.Sharing{Own: map[string]netcfg.Addresses{}}}
	for _, s := range list {
		if !s.Active() {
			return nil, errors.New("run this on the master, it keeps the addresses")
		}
		p.want.Own[s.Interface] = s.Address
		p.Lines = append(p.Lines, fmt.Sprintf("%s: %s belongs to this node alone, %s is given up", s.Interface, s.Address, s.Own))
	}
	plan, err := netcfg.PlanSharing(p.want)
	if err != nil {
		return nil, err
	}
	p.Confirm = plan.Confirm
	return p, nil
}

// Unshare ends the sharing; the partner gives the addresses up first.
func Unshare(p *SharePlan, actor string) (*gatectl.Pending, error) {
	if p.record.Phase == phasePaired {
		empty := setting{Name: GroupShares, Value: json.RawMessage("[]"), Force: true}
		if err := partnerOf(p.record, nil).send(empty); err != nil {
			return nil, err
		}
	}
	pending, err := setSharing(p.want, p.record.Link, actor)
	if err != nil {
		// The partner gets the addresses back.
		return nil, errors.Join(err, markOpen(GroupShares))
	}
	return pending, errors.Join(markOpen(GroupShares), refreshStatus())
}

// SetAddress follows a new management address of the partner.
func SetAddress(address, actor string) error {
	if err := root(); err != nil {
		return err
	}
	ip, err := nodeAddress(address)
	if err != nil {
		return err
	}
	return update(func(r *record) (*record, error) {
		if r == nil || r.Phase == phaseWaiting {
			return nil, errors.New("this node is not paired yet")
		}
		if r.Link != "" {
			return nil, fmt.Errorf("the nodes are connected over %s, their addresses there do not change", r.Link)
		}
		r.Address = ip.String()
		if err := change.WriteFile(knownHosts, []byte(r.Address+" "+r.HostKey+"\n"), 0600); err != nil {
			return nil, err
		}
		if err := allow(authorizedKey(r.PublicKey, r.Address, Serve, time.Time{}), Serve); err != nil {
			return nil, err
		}
		syslog.Logf("%s: the partner %s has the address %s", actor, r.Partner, r.Address)
		return r, setTable(r.Address)
	})
}

// demote changes the rank of this node by a mark. The mark is written
// first, so that a demotion is never forgotten.
func demote(mark string, by int, on bool) error {
	if marked(mark) == on {
		return nil
	}
	if on {
		if err := os.WriteFile(mark, nil, 0600); err != nil {
			return err
		}
		return run("/sbin/ifconfig", "-g", "carp", "carpdemote", fmt.Sprint(by))
	}
	// Without a shared address the rank is gone with the interfaces.
	list, err := netcfg.Shares()
	if err != nil {
		return err
	}
	if len(list) > 0 {
		if err = run("/sbin/ifconfig", "-g", "carp", "-carpdemote", fmt.Sprint(by)); err != nil {
			return err
		}
	}
	return os.Remove(mark)
}

func marked(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

// changeable are the results that allow another master. One node is updated
// before the other, so different versions always do; the rest needs force.
func changeable(force bool) []string {
	if force {
		return []string{resultVersion, resultConflict, string(pairstate.LocalNewer), string(pairstate.PartnerNewer), ""}
	}
	return []string{resultVersion}
}

// Master gives the shared addresses to the node with a host name. force
// does not wait for equal states.
func Master(name string, force bool, actor string) error {
	r, _, err := equalPair(changeable(force)...)
	if err != nil {
		return err
	}
	if list, err := netcfg.Shares(); err != nil {
		return err
	} else if len(list) == 0 {
		return errors.New("no addresses are shared")
	}
	side, err := r.sideOf(sysset.Info("").Hostname, name)
	if err != nil {
		return err
	}
	syslog.Logf("%s: %s becomes the master, forced: %v", actor, name, force)
	partner := partnerOf(r, nil)
	// The new master may still wait for a comparison, which different
	// versions prevent during an update.
	if side == preferPartner {
		if _, err = partner.ask(request{Op: opReady}); err == nil {
			err = yield(force)
		}
	} else if err = ready(); err == nil {
		if _, err = partner.ask(request{Op: opYield, Force: force}); err == nil {
			err = ignoreMissing(os.Remove(stayMark))
		}
	}
	return errors.Join(err, meet())
}

// ready lets this node compete for the addresses.
func ready() error { return errors.Join(root(), demote(heldMark, demoteHeld, false)) }

// yield hands the shared addresses to the partner. A preferred master stays
// backup then: an administrator wants it.
func yield(force bool) error {
	r, theirs, err := equalPair(changeable(force)...)
	if err != nil {
		return fmt.Errorf("the other node cannot take over: %w", err)
	}
	if theirs.Held {
		return errors.New("the other node cannot take over yet: it has just started")
	}
	unlock, err := lockSync()
	if err != nil {
		return err
	}
	defer unlock()
	v, err := look()
	if err != nil {
		return err
	}
	if len(v.shared) == 0 {
		return errors.New("no addresses are shared")
	}
	if v.active {
		if err = handOver(); err != nil {
			return err
		}
	}
	if r.Prefer == preferLocal {
		if err = os.WriteFile(stayMark, nil, 0600); err != nil {
			return err
		}
	}
	return refreshStatus()
}

// handOver demotes this node until the partner serves the addresses. Without
// preemption the partner keeps them afterwards.
func handOver() (err error) {
	if err = demote(switchMark, demoteSwitch, true); err != nil {
		return err
	}
	defer func() { err = errors.Join(err, demote(switchMark, demoteSwitch, false)) }()
	for range 10 { // the partner needs about three seconds
		time.Sleep(time.Second)
		if v, err := look(); err != nil || !v.active {
			return err
		}
	}
	return errors.New("the other node did not take over, this one keeps the addresses")
}

// Prefer names the preferred master on both nodes and the minutes before its
// return; none ends that.
func Prefer(name string, wait int, actor string) error {
	if err := root(); err != nil {
		return err
	}
	r, err := readRecord()
	if err != nil {
		return err
	}
	if r == nil || r.Phase != phasePaired {
		return errors.New("this node is not paired yet")
	}
	side := ""
	if name != "none" {
		if side, err = r.sideOf(sysset.Info("").Hostname, name); err != nil {
			return err
		}
	} else {
		wait = 0
	}
	if _, err = partnerOf(r, nil).ask(request{Op: opPrefer, Prefer: otherSide(side), Wait: wait}); err != nil {
		return err
	}
	return setPrefer(side, wait, actor)
}

func setPrefer(side string, wait int, actor string) error {
	if side != "" && otherSide(side) == "" || wait < 0 || wait > MaxWait {
		return errors.New("invalid preferred master")
	}
	err := update(func(r *record) (*record, error) {
		if r == nil || r.Phase != phasePaired {
			return nil, errors.New("this node is not paired yet")
		}
		r.Prefer, r.Wait, r.Ready = side, wait, time.Time{}
		name := r.preferred(sysset.Info("").Hostname)
		if name == "" {
			name = "none"
		}
		syslog.Logf("%s: preferred master: %s, minutes before its return: %d", actor, name, wait)
		return r, nil
	})
	if err == nil {
		err = ignoreMissing(os.Remove(stayMark))
	}
	return errors.Join(err, refreshStatus())
}

// comeBack lets the preferred master take the addresses back when it is due.
// After a failure it waits again.
func comeBack() error {
	var due *record
	err := update(func(r *record) (*record, error) {
		if r != nil && r.returns(time.Now()) {
			due, r.Ready = r, time.Time{}
		}
		return r, nil
	})
	if err != nil || due == nil {
		return err
	}
	if _, err = partnerOf(due, nil).ask(request{Op: opYield}); err != nil {
		syslog.Logf("preferred master, addresses not taken back: %s", sshclient.Printable(err.Error()))
		return err
	}
	syslog.Logf("preferred master, addresses taken back from %s", due.Partner)
	return meet()
}

// unite gives the addresses to one node when each of them has a part.
func unite() error {
	r, err := readRecord()
	if err != nil || r == nil {
		return err
	}
	v, err := look()
	if err != nil || !r.divided(v, time.Now()) {
		return err
	}
	syslog.Logf("the nodes have parts of the shared addresses, %s gets all of them", r.Partner)
	return errors.Join(handOver(), meet())
}

// meet exchanges the roles with the partner after a change.
func meet() error {
	r, err := readRecord()
	if err != nil || r == nil {
		return err
	}
	product, err := installed()
	if err != nil {
		return err
	}
	theirs, problem := partnerOf(r, node{product, r}.Status).Status()
	if problem == nil {
		err = update(func(r *record) (*record, error) {
			if r != nil {
				r.met(theirs)
			}
			return r, nil
		})
	}
	return errors.Join(problem, err, watch(problem))
}

// lockSync keeps the work of the minute and a change of the roles apart.
func lockSync() (func(), error) {
	work := filepath.Join(dir, "sync")
	if err := os.MkdirAll(work, 0700); err != nil {
		return nil, err
	}
	return gatectl.LockDir(work, lockWait)
}

// look reads the role of this node.
func look() (view, error) {
	list, err := netcfg.Shares()
	v := viewOf(list)
	v.held, v.stay = marked(heldMark), marked(stayMark)
	if info, missing := os.Lstat(heldMark); missing == nil {
		v.heldSince = info.ModTime()
	}
	return v, err
}
