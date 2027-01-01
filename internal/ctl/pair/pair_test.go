package pair

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/fromix-de/gateos/internal/sshclient"
	"github.com/fromix-de/libgate/gatectl"
	"github.com/fromix-de/libgate/pairstate"
)

func TestCode(t *testing.T) {
	code := newCode()
	if len(code) != codeLength+2 || code == newCode() {
		t.Fatalf("code %q", code)
	}
	plain, err := parseCode(strings.ToLower(" " + strings.ReplaceAll(code, "-", " ")))
	if err != nil || plain != strings.ReplaceAll(code, "-", "") {
		t.Errorf("%q: %q %v", code, plain, err)
	}
	for _, bad := range []string{"", "ABCD-EFGH-JKL", "ABCD-EFGH-JKLMN", "ABCD-EFGH-JKL0", "ABCD-EFGH-JKLI", "ABCD_EFGH_JKLM"} {
		if _, err := parseCode(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestBothNodesDeriveTheSameSecrets(t *testing.T) {
	first, err := derive("ABCD-EFGH-JKLM")
	if err != nil {
		t.Fatal(err)
	}
	second, _ := derive("abcdefghjklm")
	other, _ := derive("ABCD-EFGH-JKLN")
	line, err := publicKey(first.login)
	if err != nil {
		t.Fatal(err)
	}
	host, err := parseKey(line)
	if err != nil {
		t.Fatal(err)
	}
	if !first.login.Equal(second.login) || first.login.Equal(other.login) {
		t.Error("one-time keys")
	}
	proof := proveWith(first.proof, host)
	if !second.proven(host, proof) {
		t.Error("proof refused")
	}
	strange, _ := publicKey(other.login)
	if key, _ := parseKey(strange); second.proven(key, proof) || other.proven(host, proof) || second.proven(host, nil) {
		t.Error("wrong proof accepted")
	}
	if _, err = privateKey(first.login); err != nil {
		t.Error(err)
	}
}

func testKey(t *testing.T) string {
	t.Helper()
	s, err := derive("ABCD-EFGH-JKLM")
	if err != nil {
		t.Fatal(err)
	}
	line, err := publicKey(s.login)
	if err != nil {
		t.Fatal(err)
	}
	return line
}

func TestParseKey(t *testing.T) {
	key := testKey(t)
	if got, err := parseKey(key + " somebody\n"); err != nil || sshclient.KeyLine(got) != key {
		t.Errorf("%v", err)
	}
	for _, bad := range []string{"", "ssh-ed25519 AAAA", `command="/bin/sh" ` + key, key + "\n" + key, strings.Replace(key, "ssh-ed25519", "ssh-rsa", 1)} {
		if _, err := parseKey(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestAuthorizedKey(t *testing.T) {
	until := time.Date(2027, 1, 2, 3, 4, 5, 0, time.FixedZone("", 3600))
	got := authorizedKey("KEY", "192.0.2.2", Pairing, until)
	want := "# Written by gatectl.\n" + `restrict,from="192.0.2.2",command="/usr/bin/doas -n /usr/local/sbin/gatectl _pairing",expiry-time="20270102020405Z" KEY` + "\n"
	if got != want {
		t.Errorf("got %s", got)
	}
	if got = authorizedKey("KEY", "192.0.2.2", Serve, time.Time{}); strings.Contains(got, "expiry") || !strings.Contains(got, "gatectl _pair\"") {
		t.Errorf("got %s", got)
	}
}

func TestRecordedKey(t *testing.T) {
	key := testKey(t)
	if got, err := recordedKey([]byte("192.0.2.1 "+key+"\n"), "192.0.2.1"); err != nil || sshclient.KeyLine(got) != key {
		t.Errorf("%v", err)
	}
	for _, bad := range []string{"", "192.0.2.9 " + key, "192.0.2.1 " + key + "\n192.0.2.1 " + key} {
		if _, err := recordedKey([]byte(bad), "192.0.2.1"); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func testState() gatectl.State {
	return gatectl.State{
		Interfaces: []gatectl.Interface{
			{Name: "em0", Mode: "static", Address: "192.0.2.1/24", Roles: []string{"MGMT"}},
			{Name: "vlan20", Mode: "static", Address: "198.51.100.1/24", Rdomain: 1, Roles: []string{"INT", "EXT"}},
			{Name: "em3", Mode: gatectl.ModeUnused},
		},
		Gateways: []gatectl.Gateway{{Address: "192.0.2.254"}, {Rdomain: 1, Address: "198.51.100.254"}},
	}
}

func TestCards(t *testing.T) {
	own, err := cards(testState())
	if err != nil || strings.Join(names(own), " ") != "mgmt svc" || own[1].vlan != "20" || own[1].gateway != "198.51.100.254" {
		t.Fatalf("%+v %v", own, err)
	}
	node, err := partnerCards(own, []string{"mgmt=192.0.2.2", "ext=198.51.100.2", "int=198.51.100.2"})
	if err != nil || managementOf(node) != "192.0.2.2" || node[1].address.String() != "198.51.100.2/24" || managementOf(own) != "192.0.2.1" {
		t.Fatalf("%+v %v", node, err)
	}
	for _, bad := range []string{
		"mgmt=192.0.2.2", "mgmt=192.0.2.2 int=198.51.100.2 ext=198.51.100.3", "mgmt=192.0.2.2 svc=198.51.100.2",
		"mgmt=192.0.2.1 int=198.51.100.2", "mgmt=192.0.2.254 int=198.51.100.2", "mgmt=192.0.2.255 int=198.51.100.2",
		"mgmt=192.0.2.0 int=198.51.100.2", "mgmt=203.0.113.2 int=198.51.100.2", "mgmt=::1 int=198.51.100.2", "mgmt int=198.51.100.2",
	} {
		if _, err = partnerCards(own, strings.Fields(bad)); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
	s := testState()
	s.Interfaces[0].Mode = "dhcp"
	if _, err = cards(s); err == nil {
		t.Error("dhcp accepted")
	}
	if got := offered(s); !reflect.DeepEqual(got, []string{"mgmt", "svc=198.51.100.1"}) {
		t.Errorf("offered %q", got)
	}
	for have, ok := range map[string]bool{
		"mgmt svc": true, "svc=198.51.100.2 mgmt=192.0.2.2": true,
		"mgmt=192.0.2.3 svc": false, "mgmt": false, "mgmt int ext": false, "mgmt svc int": false,
	} {
		if err = matchCards(node, strings.Fields(have)); (err == nil) != ok {
			t.Errorf("%s: %v", have, err)
		}
	}
}

// A card with IPv6 needs an address of each protocol; a link-local gateway
// follows the card of the node.
func TestIPv6Cards(t *testing.T) {
	s := testState()
	s.Interfaces[1].Address6 = "fd00:0:0:20::1/64"
	s.Gateways = append(s.Gateways, gatectl.Gateway{Rdomain: 1, Address: "fe80::1%vlan20", IPv6: true})
	own, err := cards(s)
	if err != nil || own[1].gateway != "198.51.100.254" || own[1].gateway6 != "fe80::1%vlan20" {
		t.Fatalf("%+v %v", own, err)
	}
	if got := offered(s); !reflect.DeepEqual(got, []string{"mgmt=192.0.2.1", "svc=198.51.100.1", "svc=fd00:0:0:20::1"}) {
		t.Errorf("offered %q", got)
	}
	node, err := partnerCards(own, []string{"mgmt=192.0.2.2", "int=198.51.100.2", "ext=fd00:0:0:20::2"})
	if err != nil || node[1].address6.String() != "fd00:0:0:20::2/64" {
		t.Fatalf("%+v %v", node, err)
	}
	for have, ok := range map[string]bool{
		"mgmt svc": true, "mgmt svc=198.51.100.2 svc=fd00:0:0:20::2": true, "mgmt svc=198.51.100.2 svc=fd00:0:0:20::3": false,
	} {
		if err = matchCards(node, strings.Fields(have)); (err == nil) != ok {
			t.Errorf("%s: %v", have, err)
		}
	}
	for _, bad := range []string{"int=fd00:0:0:20::1", "int=fd00:0:0:21::2", "int=fd00:0:0:20::", "mgmt=fd00:0:0:20::2", "int=fe80::2", ""} {
		if _, err = partnerCards(own, append([]string{"mgmt=192.0.2.2", "int=198.51.100.2"}, strings.Fields(bad)...)); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	text, err := values{host: "gate2", cards: node}.systemConf()
	conf := parseConf(text)
	if err != nil || conf["NET_SVC_IP6_1"] != "fd00:0:0:20::2" || conf["NET_SVC_PREFIX6"] != "64" || conf["NET_SVC_GW6"] != "fe80::1" || strings.Contains(text, "NET_MGMT_IP6_1") {
		t.Errorf("%v\n%s", err, text)
	}

	sent := routingOf(s).withZones(s, true)
	other := testState()
	other.Interfaces[1].Name = "em7"
	changes := routingOf(other).changes(sent.withZones(other, false))
	if len(changes) != 1 || changes[0].Gateway != "fe80::1%em7" {
		t.Errorf("%+v", changes)
	}
	changes = sent.withZones(s, false).changes(routingOf(other))
	if len(changes) != 1 || changes[0].Destination != gatectl.DefaultRoute6 || changes[0].Gateway != "" {
		t.Errorf("%+v", changes)
	}
}

func TestSystemConf(t *testing.T) {
	own, err := cards(testState())
	if err != nil {
		t.Fatal(err)
	}
	v := values{host: "gate2", domain: "example.org", dns: []string{"192.0.2.53"}, serviceDNS: []string{"198.51.100.53"},
		ntp: []string{"192.0.2.123"}, zone: "Europe/Berlin", admin: "admin", hash: "$2b$12$x", clientsName: "PATCHGATE_ACL", extensions: "patchgate",
		management: []string{"192.0.2.0/24", "203.0.113.7"}, clientACL: []string{"198.51.100.0/24"}, cards: own}
	text, err := v.systemConf()
	conf := parseConf(text)
	if err != nil || conf["HOSTNAME_1"] != "gate2" || conf["CARDS"] != "mgmt svc" ||
		conf["NET_SVC_VLAN"] != "20" || conf["NET_SVC_IP_1"] != "198.51.100.1" || conf["NET_MGMT_PREFIX"] != "24" ||
		conf["MGMT_ACL"] != "192.0.2.0/24, 203.0.113.7" || conf["ADMIN_HASH"] != "$2b$12$x" {
		t.Errorf("%v\n%s", err, text)
	}
	v.proxy = "host:1'; reboot"
	if _, err = v.systemConf(); err == nil {
		t.Error("quote accepted")
	}
	node := withInterfaces("LANGUAGE='de'\nNET_MGMT_IF='em9'\n", testState())
	if node != "LANGUAGE='de'\nNET_MGMT_IF='em0'\n" {
		t.Errorf("node.conf %q", node)
	}
}

func TestOrder(t *testing.T) {
	o, err := parseOrder("LINK='em3'\nADDRESS=''\nCODE='ABCD-EFGH-JKLM'\n")
	if err != nil || o != (order{"em3", linkFirst, "ABCD-EFGH-JKLM"}) {
		t.Errorf("%+v %v", o, err)
	}
	o, err = parseOrder("LINK=''\nADDRESS='192.0.2.1'\nCODE='x'\n")
	if err != nil || o != (order{"", "192.0.2.1", "x"}) {
		t.Errorf("%+v %v", o, err)
	}
	for _, bad := range []string{"", "LINK='-x'", "LINK='em3'\nADDRESS='192.0.2.1'", "ADDRESS='-oProxyCommand=x'"} {
		if _, err = parseOrder(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// node is a product with its service: a request is answered at once.
type testNode struct {
	product
	t       *testing.T
	refuse  error
	reloads int
}

func newNode(t *testing.T, content string) *testNode {
	t.Helper()
	base := t.TempDir()
	n := &testNode{t: t, data: base, exchange: "pair", secretDir: filepath.Join(base, "ssl"),
		secrets: []string{"proxy-ca.pem", "csr/ca.key"}, uid: os.Getuid(), gid: os.Getgid(), secretUID: os.Getuid(), secretGID: os.Getgid(), wait: 5 * time.Second, poll: time.Millisecond}
	n.reload = func() error { n.reloads++; return nil }
	if err := n.create(); err != nil {
		t.Fatal(err)
	}
	n.change(content)
	return n
}

func (n *testNode) file(name string) string { return filepath.Join(n.data, n.exchange, name) }

func (n *testNode) store(d pairstate.Document) {
	n.t.Helper()
	data, err := d.Encode()
	if err == nil {
		err = os.WriteFile(n.file(pairstate.StateFile), data, 0600)
	}
	if err != nil {
		n.t.Fatal(err)
	}
}

// change is a change by an administrator.
func (n *testNode) change(content string) {
	n.t.Helper()
	encoded, err := json.Marshal(json.RawMessage(content)) // as a product encodes it, < becomes \u003c
	if err != nil {
		n.t.Fatal(err)
	}
	d := pairstate.Document{Schema: pairstate.Schema, Product: "test", Version: "1", Content: encoded}
	previous := ""
	if old, err := n.State(); err == nil {
		previous, d.Ancestors = old.Checksum, append([]string{old.Checksum}, old.Ancestors...)
	}
	sum := sha256.Sum256([]byte(previous + "\n" + string(encoded)))
	d.Checksum = hex.EncodeToString(sum[:])
	n.store(d)
}

func (n *testNode) content() string {
	n.t.Helper()
	d, err := n.State()
	if err != nil {
		n.t.Fatal(err)
	}
	return string(d.Content)
}

// replaceable lets Windows replace the read-only private files; OpenBSD does.
func (n *testNode) replaceable() {
	for _, name := range n.secrets {
		_ = os.Chmod(filepath.Join(n.secretDir, name), 0600)
	}
}

// Adopt lets the service answer while the product waits.
func (n *testNode) Adopt(a adoption) error {
	n.replaceable()
	done := make(chan struct{})
	defer func() { <-done }()
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		defer close(done)
		for a.State != nil {
			select {
			case <-stop:
				return
			case <-time.After(time.Millisecond):
			}
			data, err := os.ReadFile(n.file(pairstate.RequestFile))
			if err != nil {
				continue
			}
			var r pairstate.Request
			result := pairstate.Result{Checksum: a.State.State.Checksum}
			if err = json.Unmarshal(data, &r); err == nil {
				err = n.refuse
			}
			if err != nil {
				result.Error = err.Error()
			} else {
				n.store(r.State)
				result.Adopted = true
			}
			answer, _ := json.Marshal(result)
			os.Remove(n.file(pairstate.RequestFile))
			os.WriteFile(n.file("answer"), answer, 0600)
			os.Rename(n.file("answer"), n.file(pairstate.ResultFile))
			return
		}
	}()
	return n.product.Adopt(a)
}

// connect returns the partner as the other node sees it, through the
// messages of the protocol.
func connect(from, to *testNode) remote {
	s := server{local: to, contact: func(status, status) error { return nil }}
	return remote{mine: from.Status, call: func(q request) (answer, error) {
		data, err := json.Marshal(q)
		if err != nil {
			return answer{}, err
		}
		var out bytes.Buffer
		if err = s.serve(Serve, bytes.NewReader(data), &out); err != nil {
			return answer{}, err
		}
		var a answer
		return a, json.Unmarshal(out.Bytes(), &a)
	}}
}

func TestSynchronize(t *testing.T) {
	first, second := newNode(t, `{"rules":"a<b"}`), newNode(t, `{"rules":"none"}`)
	ca := []secret{{"csr/ca.key", []byte("key")}, {"proxy-ca.pem", []byte("ca")}}
	if err := first.writeSecrets(ca); err != nil {
		t.Fatal(err)
	}
	base := ""
	compare := func(prefer, want, adopted string) {
		t.Helper()
		c, err := synchronize(second, connect(second, first), base, prefer)
		if err != nil || c.result != want || c.adopted != adopted {
			t.Fatalf("%+v %v, want %s adopted by %q", c, err, want, adopted)
		}
		if want == resultSame {
			base = c.status.Secrets
			if first.content() != second.content() {
				t.Fatalf("%s and %s", first.content(), second.content())
			}
		}
	}
	// Two systems without a common state: a decision is needed.
	compare("", resultConflict, "")
	compare(preferPartner, resultSame, preferLocal)
	if files, err := second.Secrets(); err != nil || digest(files) != digest(ca) || second.reloads != 1 {
		t.Errorf("secrets %v %v, %d reloads", files, err, second.reloads)
	}
	compare("", resultSame, "")
	first.change(`{"rules":"two"}`)
	first.change(`{"rules":"three"}`)
	compare("", resultSame, preferLocal)
	second.change(`{"rules":"four"}`)
	compare("", resultSame, preferPartner)
	// Only the private files changed, on this side.
	second.replaceable()
	if err := second.writeSecrets(ca[:1]); err != nil {
		t.Fatal(err)
	}
	compare("", resultSame, preferPartner)
	if _, err := os.Stat(filepath.Join(first.secretDir, "proxy-ca.pem")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("file of the partner still present: %v", err)
	}
	// Both sides changed.
	first.change(`{"rules":"five"}`)
	second.change(`{"rules":"six"}`)
	compare("", resultConflict, "")
	compare(preferLocal, resultSame, preferPartner)
	if first.content() != `{"rules":"six"}` {
		t.Error(first.content())
	}
}

func TestSynchronizeRefusals(t *testing.T) {
	first, second := newNode(t, `1`), newNode(t, `1`)
	if err := first.writeSecrets([]secret{{"proxy-ca.pem", []byte("new")}}); err != nil {
		t.Fatal(err)
	}
	first.change(`2`)
	second.refuse = errors.New("squid does not start")
	base := digest(nil)
	if _, err := synchronize(second, connect(second, first), base, ""); err == nil || !strings.Contains(err.Error(), "squid does not start") {
		t.Errorf("%v", err)
	}
	if files, err := second.Secrets(); err != nil || len(files) != 0 || second.content() != `1` {
		t.Errorf("not taken back: %v %v %s", files, err, second.content())
	}
	d, _ := second.State()
	d.Version = "2"
	second.store(d)
	if c, err := synchronize(second, connect(second, first), base, preferLocal); err != nil || c.result != resultVersion || c.adopted != "" {
		t.Errorf("%+v %v", c, err)
	}
}

func TestSecretsAreLimitedToTheirFiles(t *testing.T) {
	n := newNode(t, `1`)
	for _, name := range []string{"../passwd", "/etc/passwd", "csr/../../x", "other", ""} {
		if err := n.writeSecrets([]secret{{name, []byte("x")}}); err == nil {
			t.Errorf("%q written", name)
		}
	}
}

func TestServerAllowsOnlyItsOperations(t *testing.T) {
	n := newNode(t, `1`)
	s := server{local: n, offer: func() ([]byte, error) { return []byte("proof"), nil },
		join:    func(joinRequest) (*welcome, error) { return &welcome{Name: "first"}, nil },
		contact: func(status, status) error { return nil }, leave: func() error { return nil }}
	for _, test := range []struct {
		argument, request string
		ok                bool
	}{
		{Pairing, `{"op":"offer"}`, true}, {Pairing, `{"op":"join","join":{}}`, true}, {Pairing, `{"op":"join"}`, false},
		{Pairing, `{"op":"state"}`, false}, {Pairing, `{"op":"adopt","adopt":{}}`, false}, {Pairing, `{"op":"leave"}`, false},
		{Serve, `{"op":"state"}`, true}, {Serve, `{"op":"offer"}`, false}, {Serve, `{"op":"join","join":{}}`, false},
		{Serve, `{"op":"status"}`, false}, {Serve, `{"op":"adopt"}`, false}, {Serve, `{"op":""}`, false}, {Serve, `x`, false},
		{"", `{"op":"state"}`, false},
	} {
		var out bytes.Buffer
		if err := s.serve(test.argument, strings.NewReader(test.request), &out); err != nil {
			t.Fatal(err)
		}
		var a answer
		if err := json.Unmarshal(out.Bytes(), &a); err != nil || (a.Error == "") != test.ok {
			t.Errorf("%s %s: %s %v", test.argument, test.request, out.String(), err)
		}
	}
	if got := sshclient.Printable("a\x1b[2Jb\n"); got != "a [2Jb" {
		t.Errorf("%q", got)
	}
}

type terminal struct {
	io.Reader
	io.Writer
}

func TestAttend(t *testing.T) {
	var tried []string
	var out bytes.Buffer
	answers := []error{errUnreachable, errDenied, errDenied, nil}
	exchange := func(code string) error {
		tried = append(tried, code)
		err := answers[0]
		answers = answers[1:]
		return err
	}
	pauses := 0
	in := strings.NewReader("\nwrong\nABCD-EFGH-JKLN\n")
	err := attend(terminal{in, &out}, order{address: "192.0.2.1", code: "ABCD-EFGH-JKLM"}, exchange, func(time.Duration) { pauses++ })
	want := []string{"ABCD-EFGH-JKLM", "ABCD-EFGH-JKLM", "ABCD-EFGH-JKLM", "ABCD-EFGH-JKLN"}
	if err != nil || pauses != 1 || !reflect.DeepEqual(tried, want) {
		t.Errorf("%v, %d pauses, %q\n%s", err, pauses, tried, out.String())
	}
	// Without a console the start of the system goes on.
	calls := 0
	err = attend(terminal{strings.NewReader(""), io.Discard}, order{}, func(string) error { calls++; return errUnreachable }, func(time.Duration) {})
	if err == nil || calls != attempts {
		t.Errorf("%v after %d attempts", err, calls)
	}
}

func TestRecord(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	r := &record{Phase: phaseWaiting, First: true, Partner: "gate2", Address: "192.0.2.2", Expires: now.Add(time.Hour), Proof: []byte("x"), Node: []string{"mgmt=192.0.2.2"}}
	if !r.open(now) || r.open(now.Add(time.Hour)) {
		t.Error("validity of the code")
	}
	if got := report(r, "gate1", now.Add(2*time.Hour)); got[3][1] != "the code has expired" {
		t.Errorf("%v", got)
	}
	r.joined("host", "public")
	if r.open(now) || r.Proof != nil || r.Node != nil {
		t.Errorf("code still open: %+v", r)
	}
	a := newNode(t, `1`)
	mine, err := a.Status()
	if err != nil {
		t.Fatal(err)
	}
	r.contacted(mine, mine, now)
	if r.Phase != phasePaired || r.Synced != now || r.State != mine.Head.Checksum {
		t.Errorf("%+v", r)
	}
	a.change(`2`)
	newer, _ := a.Status()
	r.contacted(newer, mine, now.Add(time.Minute))
	if r.Result != string(pairstate.LocalNewer) || r.Synced != now || describe(r, "") != "this node is newer" {
		t.Errorf("%+v", r)
	}
	r.Contact = now
	for age, want := range map[time.Duration]string{time.Minute: outcome(r.Result), time.Hour: "no contact to the partner"} {
		if got := report(r, "gate1", now.Add(age)); got[3][1] != want {
			t.Errorf("after %s: %q", age, got[3][1])
		}
	}
	if got := report(nil, "gate1", now); len(got) != 1 {
		t.Errorf("%v", got)
	}
}

func TestSSHProblem(t *testing.T) {
	warning := "@@@@\n@ WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED! @\n@@@@\nHost key verification failed.\n"
	if got := sshProblem(warning); !strings.HasPrefix(got, "another host key") || strings.Contains(got, "@") {
		t.Errorf("changed host key: %q", got)
	}
	if got := sshProblem("Connection refused\n"); got != "Connection refused" {
		t.Errorf("other problem: %q", got)
	}
}
