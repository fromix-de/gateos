package pair

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fromix-de/gateos/internal/ctl/netcfg"
	"github.com/fromix-de/libgate/gatectl"
)

func testPass() string { return "0123456789abcdef012" }

func TestNewShares(t *testing.T) {
	own, err := cards(testState())
	if err != nil {
		t.Fatal(err)
	}
	partner := []string{"mgmt=192.0.2.2", "svc=198.51.100.2"}
	want, address, err := newShares(own, []string{"int=198.51.100.3"}, partner, 0, testPass)
	if err != nil {
		t.Fatal(err)
	}
	if len(want) != 1 || want[0] != (shared{"svc", "198.51.100.1/24", "", 1, testPass()}) || address["svc"].String() != "198.51.100.3/24" {
		t.Errorf("%+v %v", want, address)
	}
	if want, _, err = newShares(own, []string{"int=198.51.100.3"}, partner, 40, testPass); err != nil || want[0].VHID != 40 {
		t.Errorf("%+v %v", want, err)
	}
	for name, args := range map[string][]string{
		"missing":            {},
		"address in use":     {"int=198.51.100.1"},
		"of the partner":     {"int=198.51.100.2"},
		"other network":      {"int=203.0.113.3"},
		"management as well": {"int=198.51.100.3", "mgmt=192.0.2.3"},
	} {
		if _, _, err = newShares(own, args, partner, 0, testPass); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestSharing(t *testing.T) {
	s := testState()
	want := []shared{{"svc", "198.51.100.1/24", "", 1, testPass()}}
	got, err := sharing(want, s, nil, skewSecond, "em3", false)
	if err != nil {
		t.Fatal(err)
	}
	if got.Link != "em3" || got.Peer != linkFirst || got.Shares[0].Interface != "vlan20" || got.Shares[0].Skew != skewSecond {
		t.Errorf("%+v", got)
	}
	// The rank of a node stays when the addresses are sent again.
	present := []netcfg.Share{{Interface: "vlan20", Address: netcfg.Addresses{V4: netip.MustParsePrefix("198.51.100.1/24")}, VHID: 1, Skew: skewFirst, Pass: testPass()}}
	if got, err = sharing(want, s, present, skewSecond, "", true); err != nil || got.Shares[0].Skew != skewFirst || got.Link != "" {
		t.Errorf("%+v %v", got, err)
	}
	if back := sharedBy(s, present); !slices.Equal(back, want) {
		t.Errorf("%+v", back)
	}
	if _, err = sharing([]shared{{"int", "198.51.100.1/24", "", 1, testPass()}}, s, nil, 0, "", true); err == nil {
		t.Error("shared on a card that does not exist")
	}
	if otherSkew(skewFirst) == skewFirst || otherSkew(skewSecond) == skewSecond {
		t.Error("both nodes have the same rank")
	}
}

func TestRules(t *testing.T) {
	if got := rulesFor(nil, "em3"); strings.Contains(got, "pass") {
		t.Errorf("rules without a shared address:\n%s", got)
	}
	got := rulesFor([]string{"em2", "em1"}, "em3")
	for _, want := range []string{
		"\npass quick on em1 inet proto carp from (em1:network) to 224.0.0.18 keep state (no-sync)\npass quick on em1 inet6 proto carp from fe80::/10 to ff02::12 keep state (no-sync)\npass quick on em2 ",
		"\npass quick on em3 inet proto pfsync from (em3:network) keep state (no-sync)\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("%q missing in\n%s", want, got)
		}
	}
}

func TestListensOn(t *testing.T) {
	ip := netip.MustParseAddr("192.0.2.1")
	if six := "http:\n  listen: \"192.0.2.9:8443 [2001:db8::1]:8443\"\n"; !listensOn(six, netip.MustParseAddr("2001:db8::1")) || listensOn(six, ip) {
		t.Error("second address")
	}
	for config, want := range map[string]bool{
		"http:\n  tls: true\n  listen: \"192.0.2.1:8443\"\nsquid:\n  listen: 1:2\n": true,
		"http:\r\n  listen: 192.0.2.1:8443\r\n":                                     true,
		"http:\n  listen: \":8443\"\nsquid:\n  listen: \"192.0.2.1:3128\"\n":        false,
		"http:\n  tls: true\nsquid:\n  listen: \"192.0.2.1:3128\"\n":                false,
		"http:\n  listen: 192.0.2.10:8443\n":                                        false,
	} {
		if listensOn(config, ip) != want {
			t.Errorf("%q: want %v", config, want)
		}
	}
}

func TestBindTo(t *testing.T) {
	config := "squid:\n  # Proxy port\n\n  listen: \"3128\"\n  other: 1\nhttp:\n  listen: \"8443\"\n"
	list := func(names ...string) []card {
		var out []card
		for i, n := range names {
			out = append(out, card{name: n, address: netip.MustParsePrefix(fmt.Sprintf("192.0.2.%d/24", i+1))})
		}
		return out
	}
	want := strings.NewReplacer("3128", "192.0.2.2:3128", "8443", "192.0.2.1:8443").Replace(config)
	if got := bindTo(config, "squid", list("mgmt", "int", "ext")); got != want || bindTo(got, "squid", list("ext", "int", "mgmt")) != want {
		t.Errorf("two cards\n%s", got)
	}
	if got := bindTo(config, "squid", list("all")); got != strings.Replace(config, "3128", "192.0.2.1:3128", 1) {
		t.Errorf("one card\n%s", got)
	}
}

func TestBindToIPv6(t *testing.T) {
	both := card{name: "mgmt", address: netip.MustParsePrefix("192.0.2.1/24"), address6: netip.MustParsePrefix("2001:db8::1/64")}
	if got := bindTo("http:\n  listen: \"8443\"\n", "", []card{both}); got != "http:\n  listen: \"192.0.2.1:8443 [2001:db8::1]:8443\"\n" {
		t.Error(got)
	}
}

// TestLiveRole: gatectl show names the role CARP has now, not the one of the
// last comparison.
func TestLiveRole(t *testing.T) {
	now := time.Now()
	role := func(r record) string {
		for _, line := range report(&r, "gate1", now) {
			if line[0] == "role" {
				return line[1]
			}
		}
		return ""
	}
	shared := []string{"192.0.2.10"}
	noted := record{Phase: phasePaired, Contact: now, Shared: shared, Since: now}
	taken := noted
	taken.live(view{shared: shared, active: true})
	if got := role(taken); got != "master" {
		t.Errorf("after a takeover: %q", got)
	}
	same := noted
	same.live(view{shared: shared})
	if got := role(same); got != role(noted) || !strings.HasPrefix(got, "backup since ") {
		t.Errorf("unchanged: %q", got)
	}
	ended := noted
	ended.live(view{})
	if got := role(ended); got != "" {
		t.Errorf("without shared addresses: %q", got)
	}
}

func TestObserve(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	at := func(m int) time.Time { return now.Add(time.Duration(m) * time.Minute) }
	addresses := []string{"198.51.100.1"}
	passive, active := view{shared: addresses}, view{shared: addresses, active: true}
	r := &record{Phase: phasePaired, Result: resultSame, Synced: at(0), PartnerActive: true}
	if log := r.observe(passive, false, at(0)); len(log) != 1 || r.Active || r.Since != at(0) {
		t.Errorf("%v %+v", log, r)
	}
	if log := r.observe(passive, false, at(1)); len(log) != 0 {
		t.Errorf("repeated: %v", log)
	}
	// The partner is gone: this node takes over and says how old its state is.
	if log := r.observe(active, true, at(2)); len(log) != 1 || r.Stale != at(0) || r.Since != at(2) || r.Both {
		t.Errorf("%v %+v", log, r)
	}
	// The partner answers again, first with a different state.
	r.PartnerActive = false
	if r.observe(active, false, at(3)); r.Stale.IsZero() {
		t.Error("the warning ended before the states were equal")
	}
	r.Synced = at(4)
	if r.observe(active, false, at(4)); !r.Stale.IsZero() {
		t.Error("the warning stays")
	}
	r.PartnerActive = true
	if log := r.observe(active, false, at(5)); len(log) != 0 || r.Both {
		t.Errorf("both active by an old report: %v", log)
	}
	r.Contact = at(5)
	if log := r.observe(active, false, at(5)); len(log) != 1 || !r.Both {
		t.Errorf("both active: %v", log)
	}
	if r.observe(view{}, false, at(6)); r.Both || r.Active || !r.Since.IsZero() {
		t.Errorf("%+v", r)
	}
	// A planned change of the roles is no stale state.
	r = &record{Shared: addresses, Since: now, Synced: now}
	if r.observe(active, false, at(1)); !r.Stale.IsZero() {
		t.Error("stale after a planned change")
	}
}

func TestDivided(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	list := func(states ...string) (out []netcfg.Share) {
		for _, s := range states {
			out = append(out, netcfg.Share{Address: netcfg.Addresses{V4: netip.MustParsePrefix("198.51.100.1/24")}, State: s})
		}
		return out
	}
	part := viewOf(list("MASTER", "BACKUP"))
	for name, c := range map[string]struct {
		v      view
		change func(*record)
		want   bool
	}{
		"second node":       {part, func(*record) {}, true},
		"first node":        {part, func(r *record) { r.First = true }, false},
		"partner preferred": {part, func(r *record) { r.First, r.Prefer = true, preferPartner }, true},
		"preferred":         {part, func(r *record) { r.Prefer = preferLocal }, false},
		"partner passive":   {part, func(r *record) { r.PartnerActive = false }, false},
		"partner held":      {part, func(r *record) { r.PartnerHeld = true }, false},
		"partner silent":    {part, func(r *record) { r.Contact = now.Add(-3 * time.Minute) }, false},
		"all addresses":     {viewOf(list("MASTER", "MASTER")), func(*record) {}, false},
		"none":              {viewOf(list("BACKUP", "BACKUP")), func(*record) {}, false},
		"card without link": {viewOf(list("MASTER", "INIT")), func(*record) {}, false},
	} {
		r := &record{PartnerActive: true, Contact: now}
		if c.change(r); r.divided(c.v, now) != c.want {
			t.Errorf("%s: want %v", name, c.want)
		}
	}
	// Parts of the addresses are no broken network between the nodes.
	r := &record{Shared: []string{"198.51.100.1"}, Active: true, Since: now, PartnerActive: true, Contact: now.Add(time.Minute)}
	if r.observe(part, false, now.Add(time.Minute)); r.Both {
		t.Error("parts reported as two masters")
	}
}

func TestStarted(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	r := &record{Phase: phasePaired, Shared: []string{"198.51.100.1"}, Active: true, Both: true, PartnerActive: true,
		Prefer: preferLocal, Ready: now, Result: resultSame, Contact: now}
	r.started(now)
	if s := r.status("gate1", now); !s.ReadOnly() || r.release(false, now, now) || r.returns(now) {
		t.Errorf("%+v", r)
	}
	if got := outcome(r.Result); got != "not compared yet" {
		t.Error(got)
	}
}

func TestRelease(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	alone := record{Held: true, Active: true, Since: now, Error: "no connection"}
	for wait, want := range map[time.Duration]bool{time.Minute: false, 2 * time.Minute: true} {
		if alone.release(true, now, now.Add(wait)) != want {
			t.Errorf("master without its partner after %s: want %v", wait, want)
		}
	}
	if alone.Active = false; alone.release(true, now, now.Add(time.Hour)) {
		t.Error("released without serving the addresses")
	}
	r := record{Held: true, Result: resultSame, PartnerHeld: true}
	if r.release(false, now, now) {
		t.Error("the passive node goes first")
	}
	r.PartnerHeld = false
	if !r.release(false, now, now) {
		t.Error("still held")
	}
	r.Active, r.PartnerHeld = true, true
	if !r.release(false, now, now) {
		t.Error("the active node waits for the passive one")
	}
	r.Result = resultConflict
	if r.release(false, now, now) {
		t.Error("released in a conflict")
	}
}

// memory is a group kept in a variable.
func memory(v *string, token string) group {
	return group{
		read: func() (any, error) {
			if *v == "" {
				return nil, errors.New("not readable")
			}
			return *v, nil
		},
		apply: func(s setting) (string, error) {
			if s.Dry {
				return "", nil
			}
			return token, json.Unmarshal(s.Value, v)
		},
	}
}

func TestSettingsReachThePartner(t *testing.T) {
	mineTime, mineAccess, theirTime, theirAccess := "a", "b", "x", "y"
	mine := groups{GroupTime: memory(&mineTime, ""), GroupAccess: memory(&mineAccess, "")}
	theirs := groups{GroupTime: memory(&theirTime, ""), GroupAccess: memory(&theirAccess, "token")}
	var open []string
	confirmed := ""
	s := server{
		apply:   func(s setting) (string, error) { return theirs.receive(s, open) },
		confirm: func(token string) error { confirmed = token; return nil },
	}
	partner := remote{call: func(q request) (answer, error) {
		data, _ := json.Marshal(q)
		a, err := s.handle(Serve, strings.NewReader(string(data)))
		if err != nil {
			a.Error = err.Error()
		}
		return a, nil
	}}
	left := []string{GroupAccess, GroupTime}
	done := func(name, digest string) error {
		if digest != mine.digests(name)[name] {
			t.Errorf("digest of %s", name)
		}
		left = without(left, name)
		return nil
	}
	if err := mine.push(left, false, 0, partner, done); err != nil {
		t.Fatal(err)
	}
	if theirTime != "a" || theirAccess != "b" || confirmed != "token" || len(left) != 0 {
		t.Errorf("%s %s %q %v", theirTime, theirAccess, confirmed, left)
	}
	// Both nodes changed the group: nothing is replaced without a decision.
	mineTime, theirTime, open, left = "c", "d", []string{GroupTime}, []string{GroupTime}
	if err := mine.push(left, false, 0, partner, done); err == nil || theirTime != "d" || len(left) != 1 {
		t.Errorf("%v %s %v", err, theirTime, left)
	}
	if err := mine.push(left, true, 0, partner, done); err != nil || theirTime != "c" {
		t.Errorf("%v %s", err, theirTime)
	}
	// Without a connection only one group is tried.
	tries := 0
	gone := remote{call: func(request) (answer, error) { tries++; return answer{}, errUnreachable }}
	if err := mine.push([]string{GroupAccess, GroupTime}, false, 0, gone, done); !errors.Is(err, errUnreachable) || tries != 1 {
		t.Errorf("%v after %d attempts", err, tries)
	}
	if _, err := theirs.receive(setting{Name: "other"}, nil); err == nil {
		t.Error("unknown group accepted")
	}
	// The one-time key of a code does not reach the settings.
	if _, err := s.handle(Pairing, strings.NewReader(`{"op":"apply","setting":{"name":"time"}}`)); err == nil {
		t.Error("settings accepted with the one-time key")
	}
}

func TestDifferences(t *testing.T) {
	a := status{Groups: map[string]string{"a": "1", "b": "1", "c": "1", "d": "", "e": "1"}, Open: []string{"b"}}
	b := status{Groups: map[string]string{"a": "1", "b": "2", "c": "2", "d": "2"}}
	different, unreadable := differences(a, b)
	if !slices.Equal(different, []string{"c"}) || !slices.Equal(unreadable, []string{"d", "e"}) {
		t.Errorf("%v %v", different, unreadable)
	}
}

func TestRoutingChanges(t *testing.T) {
	now := routingOf(gatectl.State{
		Gateways: []gatectl.Gateway{{Address: "192.0.2.254"}, {Rdomain: 1, Address: "198.51.100.254"}},
		Routes: []gatectl.Route{{Destination: "10.1.0.0/16", Gateway: "192.0.2.9", Interface: "em0"},
			{Destination: "10.2.0.0/16", Gateway: "192.0.2.9"}, {Destination: "10.3.0.0/16", Gateway: "192.0.2.9"}},
	})
	if len(now.changes(now)) != 0 {
		t.Error("changes without a difference")
	}
	next := routing{Gateways: []gateway{{0, "192.0.2.253"}}, Routes: []route{{0, "10.1.0.0/16", "192.0.2.9"}, {0, "10.2.0.0/16", "192.0.2.8"}, {0, "10.4.0.0/16", "192.0.2.9"}}}
	var kinds []string
	for _, c := range now.changes(next) {
		kinds = append(kinds, c.Kind+" "+c.Destination+c.Gateway)
	}
	want := []string{"gateway ", "gateway 192.0.2.253", "route-delete 10.3.0.0/16", "route-set 10.2.0.0/16192.0.2.8", "route-add 10.4.0.0/16192.0.2.9"}
	if !slices.Equal(kinds, want) {
		t.Errorf("%q", kinds)
	}
}

func TestPreferredMasterReturns(t *testing.T) {
	now := time.Now()
	ready := func() *record {
		return &record{Prefer: preferLocal, Shared: []string{"192.0.2.1"}, Result: resultSame, Contact: now, Wait: DefaultWait}
	}
	r := ready()
	if r.returns(now) || r.Ready.IsZero() {
		t.Error("returns without a wait")
	}
	r.Contact = r.due()
	if r.returns(r.due().Add(-time.Second)) || !r.returns(r.due()) {
		t.Error("does not return in time")
	}
	r = ready()
	r.Wait = 0
	if !r.returns(now) {
		t.Error("waits without a time to wait")
	}
	// Each of these starts the wait again.
	for name, change := range map[string]func(*record){
		"no preference":      func(r *record) { r.Prefer = "" },
		"partner preferred":  func(r *record) { r.Prefer = preferPartner },
		"chosen partner":     func(r *record) { r.Stay = true },
		"just started":       func(r *record) { r.Held = true },
		"master already":     func(r *record) { r.Active = true },
		"nothing shared":     func(r *record) { r.Shared = nil },
		"conflict":           func(r *record) { r.Result = resultConflict },
		"different versions": func(r *record) { r.Result = resultVersion },
		"error":              func(r *record) { r.Error = "x" },
		"settings open":      func(r *record) { r.Open = []string{GroupDNS} },
		"partner silent":     func(r *record) { r.Contact = now.Add(-3 * time.Minute) },
	} {
		r := ready()
		r.Ready = now.Add(-time.Hour)
		if change(r); r.returns(now) || !r.Ready.IsZero() {
			t.Errorf("returns: %s", name)
		}
	}
	// A clock set back does not shorten or prolong the wait.
	r = ready()
	r.Ready = now.Add(time.Hour)
	if r.returns(now) || !r.Ready.Equal(now) {
		t.Error("clock set back")
	}
}

func TestSideOf(t *testing.T) {
	r := record{Partner: "gate2"}
	for name, want := range map[string]string{"gate1": preferLocal, "GATE2": preferPartner, "gate3": "", "": ""} {
		if got, err := r.sideOf("gate1", name); got != want || (err == nil) != (want != "") {
			t.Errorf("%q: %q %v", name, got, err)
		}
	}
	if _, err := r.sideOf("gate2", "gate2"); err == nil {
		t.Error("ambiguous name accepted")
	}
	for _, side := range []string{preferLocal, preferPartner} {
		if otherSide(side) == side || otherSide(otherSide(side)) != side {
			t.Errorf("other side of %s", side)
		}
	}
	r.met(status{Host: "gate9"})
	if r.Prefer = preferPartner; r.preferred("gate1") != "gate9" {
		t.Error("new host name of the partner not followed")
	}
	if r.met(status{Host: "bad\nname"}); r.Partner != "gate9" {
		t.Error("invalid host name accepted")
	}
}

func TestRolesOnRequest(t *testing.T) {
	var log []string
	s := server{ready: func() error { log = append(log, "ready"); return nil },
		yield:  func(force bool) error { log = append(log, fmt.Sprint("yield ", force)); return nil },
		prefer: func(side string, wait int) error { log = append(log, fmt.Sprint(side, wait)); return nil }}
	for _, q := range []string{`{"op":"ready"}`, `{"op":"yield","force":true}`, `{"op":"prefer","prefer":"local","wait":3}`} {
		if _, err := s.handle(Serve, strings.NewReader(q)); err != nil {
			t.Error(err)
		}
		if _, err := s.handle(Pairing, strings.NewReader(q)); err == nil {
			t.Errorf("the one-time key allows %s", q)
		}
	}
	if !slices.Equal(log, []string{"ready", "yield true", "local3"}) {
		t.Error(log)
	}
}
