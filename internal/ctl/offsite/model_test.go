package offsite

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"path"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fromix-de/gateos/internal/sshclient"
	"github.com/fromix-de/gateos/internal/sysbackup"
	"github.com/fromix-de/libgate/gatectl"
	"golang.org/x/crypto/ssh"
)

func hostKey(t *testing.T) string {
	t.Helper()
	public, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ssh.NewPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	return sshclient.KeyLine(key)
}

func complete(t *testing.T) Stored {
	t.Helper()
	r, err := sysbackup.NewRecipient([]byte("korrekt pferd batterie"))
	if err != nil {
		t.Fatal(err)
	}
	s := defaults()
	s.Enabled, s.Host, s.User, s.Directory, s.HostKey, s.Recipient = true, "Backup.example.org", "gate", "/srv/gate/", hostKey(t)+" root@backup", &r
	return s
}

func TestCheck(t *testing.T) {
	s := complete(t)
	if err := s.check(); err != nil || s.Host != "backup.example.org" || s.Directory != "/srv/gate" || strings.Contains(s.HostKey, "root") {
		t.Fatalf("%+v, %v", s.Offsite, err)
	}
	o := s.public()
	if !o.HasPassphrase || !strings.HasPrefix(o.Fingerprint, "SHA256:") {
		t.Errorf("%+v", o)
	}
	if off := defaults(); off.check() != nil {
		t.Error("the initial state is refused")
	}
	small, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	weak, err := ssh.NewPublicKey(&small.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*Stored){
		"option as host":      func(s *Stored) { s.Host = "-oProxyCommand=id" },
		"token as host":       func(s *Stored) { s.Host = "%h.example.org" },
		"no host":             func(s *Stored) { s.Host = "" },
		"option as user":      func(s *Stored) { s.User = "-l" },
		"user with line":      func(s *Stored) { s.User = "a\nProxyCommand id" },
		"user with blank":     func(s *Stored) { s.User = "a b" },
		"command in dir":      func(s *Stored) { s.Directory = "x\n!id" },
		"quote in dir":        func(s *Stored) { s.Directory = `a"b` },
		"option as dir":       func(s *Stored) { s.Directory = "-x" },
		"parent dir":          func(s *Stored) { s.Directory = "a/../../b" },
		"port":                func(s *Stored) { s.Port = 0 },
		"hour":                func(s *Stored) { s.Hour = 24 },
		"keep":                func(s *Stored) { s.Keep = -1 },
		"two host keys":       func(s *Stored) { s.HostKey += "\n" + hostKey(t) },
		"host key and option": func(s *Stored) { s.HostKey = `command="id" ` + hostKey(t) },
		"weak host key":       func(s *Stored) { s.HostKey = sshclient.KeyLine(weak) },
		"no passphrase":       func(s *Stored) { s.Recipient = nil },
		"damaged recipient":   func(s *Stored) { s.Recipient.Public = s.Recipient.Public[1:] },
	} {
		s := complete(t)
		change(&s)
		if s.check() == nil {
			t.Errorf("%s accepted", name)
		}
	}
	s = complete(t)
	if s.HostKey = ""; s.check() != errNoHostKey {
		t.Error("missing host key")
	}
	if s.Host = ""; s.check() != errNoServer {
		t.Error("missing server")
	}
	// What the partner gets holds no passphrase and no secret of this node.
	data, err := json.Marshal(complete(t))
	if err != nil || strings.Contains(string(data), "passphrase") || strings.Contains(string(data), "public_key") {
		t.Errorf("%s, %v", data, err)
	}
}

func TestParseServer(t *testing.T) {
	for text, want := range map[string]string{"a@b.example": "a b.example 22", "a@192.0.2.1:2222": "a 192.0.2.1 2222", "a@[2001:db8::1]:23": "a 2001:db8::1 23"} {
		user, host, port, err := ParseServer(text)
		if got := strings.Join([]string{user, host, string(rune('0'+port/10%10)) + string(rune('0'+port%10))}, " "); err != nil || !strings.HasPrefix(want, user+" "+host+" ") || !strings.HasSuffix(want, got[len(got)-2:]) {
			t.Errorf("%s: %s, %v", text, got, err)
		}
	}
	for _, bad := range []string{"", "host", "a@b:x"} {
		if _, _, _, err := ParseServer(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// TestOwn: the server decides on its listing, so only exact names of this
// system become part of a command, and the new backup is never deleted.
func TestOwn(t *testing.T) {
	const name = "gateos-gate1-20261231-020000.gbk"
	listing := "sftp> ls -1\ngateos-gate1-20261230-020000.gbk\r\ngateos-gate1-20261229-020000.gbk\n/srv/gateos-gate1-20261228-020000.gbk\n" + name +
		"\ngateos-gate10-20261230-020000.gbk\ngateos-gate1-x-20261230-020000.gbk\ngateos-gate1-20261230-020000.gbk; rm *\n!id\n.gateos-gate1-20261227-020000.gbk.partial\n"
	for file, want := range map[string]bool{"gateos-gate1-20261230-020000.gbk": true, "gateos-gate1-2-20261230-020000.gbk": false, "gateos-gate10-20261230-020000.gbk": false} {
		if got, err := path.Match(ownPattern(name), file); err != nil || got != want {
			t.Errorf("%s matches: %v, %v", file, got, err)
		}
	}
	stored := own(name, listing)
	want := []string{"gateos-gate1-20261228-020000.gbk", "gateos-gate1-20261229-020000.gbk", "gateos-gate1-20261230-020000.gbk", name}
	if !slices.Equal(stored, want) {
		t.Fatalf("%q", stored)
	}
	if got := surplus(stored, name, 2); !slices.Equal(got, want[:2]) {
		t.Errorf("surplus %q", got)
	}
	if surplus(stored, name, 0) != nil || surplus(stored, name, 4) != nil {
		t.Error("backups deleted that stay")
	}
	// A server that invents later backups does not get rid of the new one.
	if got := surplus(append(slices.Clone(stored), "gateos-gate1-20990101-000000.gbk"), name, 1); slices.Contains(got, name) {
		t.Errorf("the new backup is deleted: %q", got)
	}
}

func TestSizeOf(t *testing.T) {
	const name = "gateos-gate1-20261231-020000.gbk"
	listing := "sftp> ls -ln " + name + "\n-rw-------    1 1000     1000      1234567 Dec 31 02:00 " + name + "\n"
	if n, err := sizeOf(listing, name); err != nil || n != 1234567 {
		t.Errorf("%d, %v", n, err)
	}
	if _, err := sizeOf("sftp> ls -ln "+name+"\n", name); err == nil {
		t.Error("missing file accepted")
	}
}

func TestDue(t *testing.T) {
	at := func(day, hour, minute int) time.Time { return time.Date(2026, 12, day, hour, minute, 0, 0, time.Local) }
	since := at(1, 12, 0)
	r := func(success, started time.Time, attempts int) run {
		return run{OffsiteRun: gatectl.OffsiteRun{Success: success, Started: started}, Since: since, Attempts: attempts}
	}
	for name, c := range map[string]struct {
		run  run
		now  time.Time
		want bool
	}{
		"just switched on":      {r(time.Time{}, time.Time{}, 0), at(1, 13, 0), false},
		"first night":           {r(time.Time{}, time.Time{}, 0), at(2, 2, 20), true},
		"before the hour":       {r(at(2, 2, 20), at(2, 2, 20), 1), at(3, 1, 59), false},
		"next night":            {r(at(2, 2, 20), at(2, 2, 20), 1), at(3, 2, 20), true},
		"done":                  {r(at(3, 2, 20), at(3, 2, 20), 1), at(3, 3, 20), false},
		"failed once":           {r(at(2, 2, 20), at(3, 2, 20), 1), at(3, 3, 20), true},
		"failed three times":    {r(at(2, 2, 20), at(3, 4, 20), 3), at(3, 5, 20), false},
		"night after failures":  {r(at(2, 2, 20), at(3, 4, 20), 3), at(4, 2, 20), true},
		"switched off at night": {r(at(2, 2, 20), at(2, 2, 20), 1), at(3, 9, 0), true},
	} {
		if got := c.run.due(c.now, 2); got != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

func TestProblem(t *testing.T) {
	now := time.Now()
	on := gatectl.Offsite{Enabled: true, Host: "backup.example.org"}
	for name, c := range map[string]struct {
		run  run
		o    gatectl.Offsite
		want string
	}{
		"off":       {run{OffsiteRun: gatectl.OffsiteRun{State: gatectl.RunFailed}}, gatectl.Offsite{}, ""},
		"new":       {run{Since: now}, on, ""},
		"good":      {run{OffsiteRun: gatectl.OffsiteRun{State: gatectl.RunDone, Success: now.Add(-25 * time.Hour)}}, on, ""},
		"failed":    {run{OffsiteRun: gatectl.OffsiteRun{State: gatectl.RunFailed, Error: gatectl.Plain("no route"), Success: now}}, on, "failed: no route"},
		"overdue":   {run{OffsiteRun: gatectl.OffsiteRun{State: gatectl.RunDone, Success: now.Add(-60 * time.Hour)}}, on, "is from"},
		"never ran": {run{Since: now.Add(-60 * time.Hour)}, on, "is from"},
	} {
		got := c.run.problem(c.o, now).String()
		if (c.want == "") != (got == "") || !strings.Contains(got, c.want) {
			t.Errorf("%s: %q", name, got)
		}
	}
}

func TestRefused(t *testing.T) {
	exit := errors.New("exit status 255")
	for output, want := range map[string]string{
		"@@@ WARNING @@@\nHost key verification failed.\nConnection closed":            errOtherHostKey.Error(),
		"Unable to negotiate with 192.0.2.1 port 22: no matching host key type found.": errOtherHostKey.Error(),
		"gate@192.0.2.1: Permission denied (publickey).\nConnection closed":            errRejected.Error(),
		"dest open \"gateos-a.gbk.partial\": Permission denied":                        "dest open \"gateos-a.gbk.partial\": Permission denied",
		"": "exit status 255",
	} {
		if got := refused(output, exit).Error(); got != want {
			t.Errorf("%q: %q", output, got)
		}
	}
}
