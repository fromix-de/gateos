package console

import (
	"encoding/binary"
	"encoding/json"
	"io"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestAsk(t *testing.T) {
	for in, ok := range map[string]bool{"y\n": true, "YES\n": true, "\n": false, "n\n": false, "y": false, "": false, "yess\n": false} {
		if err := ask(strings.NewReader(in), io.Discard, "Apply?"); (err == nil) != ok {
			t.Errorf("%q: %v", in, err)
		}
	}
}

func TestPrint(t *testing.T) {
	table := Section{Name: "interfaces", Columns: []string{"INTERFACE", "ROLES"}}
	table.Add("vio0", []string{"mgmt", "int"})
	table.Add("vio10", []string(nil))
	record := Section{Name: "system", Title: "THE SYSTEM", Record: true}
	record.Add("host name", "gate\n1")
	record.Add("reboot", true)
	var b strings.Builder
	if err := Print(&b, false, table, record); err != nil {
		t.Fatal(err)
	}
	want := "INTERFACES:\nINTERFACE  ROLES\nvio0       mgmt,int\nvio10      -\n\nTHE SYSTEM:\nhost name:  gate 1\nreboot:     yes\n"
	if b.String() != want {
		t.Errorf("got\n%s", b.String())
	}
	b.Reset()
	if err := Print(&b, false, record); err != nil || strings.Contains(b.String(), "SYSTEM") {
		t.Errorf("a single section has a heading: %v\n%s", err, b.String())
	}
	b.Reset()
	if err := Print(&b, true, table, record); err != nil {
		t.Fatal(err)
	}
	var got struct {
		Interfaces []struct {
			Interface string
			Roles     []string
		}
		System struct {
			Host   string `json:"host_name"`
			Reboot bool
		}
	}
	if err := json.Unmarshal([]byte(b.String()), &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Interfaces) != 2 || len(got.Interfaces[0].Roles) != 2 || got.Interfaces[1].Roles == nil || !got.System.Reboot || got.System.Host != "gate\n1" {
		t.Errorf("got %+v", got)
	}
}

func entry(line, name, host string, at time.Time) []byte {
	b := make([]byte, recordSize)
	copy(b, line)
	copy(b[lineSize:], name)
	copy(b[lineSize+nameSize:], host)
	binary.LittleEndian.PutUint64(b[recordSize-8:], uint64(at.Unix()))
	return b
}

func TestCheck(t *testing.T) {
	active := time.Unix(1000, 500)
	var utmp []byte
	utmp = append(utmp, entry("ttyp0", "admin", "192.0.2.7", time.Unix(900, 0))...)
	utmp = append(utmp, entry("ttyp1", "admin", "192.0.2.8", time.Unix(1001, 0))...)
	utmp = append(utmp, entry("ttyp2", "", "192.0.2.9", time.Unix(1002, 0))...)
	utmp = append(utmp, entry("ttyp3", "admin", "", time.Unix(1002, 0))...)
	utmp = append(utmp, entry("ttyp4", "admin", "192.0.2.8", time.Unix(1000, 0))...)
	utmp = append(utmp, 1, 2, 3)
	if remote, err := check(utmp, "ttyp1", active); err != nil || remote != "192.0.2.8" {
		t.Errorf("new session: %q %v", remote, err)
	}
	for _, line := range []string{"ttyC0", "tty00", "console"} {
		if remote, err := check(utmp, line, active); err != nil || remote != "" {
			t.Errorf("%s: %q %v", line, remote, err)
		}
	}
	for _, line := range []string{"ttyp0", "ttyp2", "ttyp3", "ttyp4", "ttyp5"} {
		if _, err := check(utmp, line, active); err == nil {
			t.Errorf("%s may confirm", line)
		}
	}
}

func TestFlags(t *testing.T) {
	for in, want := range map[string]struct {
		given map[byte]string
		rest  string
	}{
		"-T0 a b":     {map[byte]string{'T': "0"}, "a b"},
		"-T 0 a b":    {map[byte]string{'T': "0"}, "a b"},
		"-jn a -T0":   {map[byte]string{'j': "", 'n': ""}, "a -T0"},
		"-j -n a":     {map[byte]string{'j': "", 'n': ""}, "a"},
		"-nT12 a":     {map[byte]string{'n': "", 'T': "12"}, "a"},
		"-n -- -file": {map[byte]string{'n': ""}, "-file"},
		"a":           {map[byte]string{}, "a"},
		"- a":         {map[byte]string{}, "- a"},
	} {
		given, rest, ok := Flags(strings.Fields(in), "jnT:")
		if !ok || !maps.Equal(given, want.given) || !slices.Equal(rest, strings.Fields(want.rest)) {
			t.Errorf("%q: %v %q %v", in, given, rest, ok)
		}
	}
	for _, in := range []string{"-x a", "-T", "-nT", "-j: a", "-jx", "--json"} {
		if _, _, ok := Flags(strings.Fields(in), "jnT:"); ok {
			t.Errorf("%q accepted", in)
		}
	}
}

func TestDetail(t *testing.T) {
	var b strings.Builder
	Fdetail(&b, "file", "/etc/mygate", "+ 192.0.2.1")
	if want := "file:          /etc/mygate\n               + 192.0.2.1\n"; b.String() != want {
		t.Errorf("got\n%s", b.String())
	}
}
