package dns

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fromix-de/gateos/internal/change"
)

const sample = `# Local note
server:
    interface: 127.0.0.1
    access-control: 127.0.0.0/8 allow
    do-ip6: no
    hide-identity: yes
    hide-version: yes
    module-config: "iterator"
    pidfile: "/var/run/unbound.1.pid"

remote-control:
    control-enable: no
forward-zone:
    name: "."
    # forward-addr: 192.0.2.1
    forward-addr: 192.0.2.1  # Keep 192.0.2.1 in the comment
    forward-addr: 192.0.2.10
`

func TestRejectCustomProfiles(t *testing.T) {
	for _, text := range []string{
		"", profileOf(1, false), sample + "forward-addr: 2001:db8::53", sample + "include: other.conf", sample + "forward-zone:", sample + "forward-addr: 192.0.2.1",
		sample + "forward-host: resolver.example", sample + "forward-addr: 192.0.2.4@853", sample + "forward-addr: 192.0.2.4#resolver.example",
		strings.Replace(sample, "unbound.1", "unbound.0", 1), strings.Replace(sample, `name: "."`, `name: "internal."`, 1),
		strings.Replace(sample, "iterator", "validator iterator", 1),
	} {
		if _, err := parseProfile(text); err == nil {
			t.Errorf("accepted custom profile %q", text)
		}
	}
}

func TestStaticSources(t *testing.T) {
	dir := t.TempDir()
	conf := filepath.Join(dir, "service")
	local := filepath.Join(dir, "resolv")
	put := func(path, text string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
	}
	put(conf, sample)
	put(local, "nameserver 127.0.0.1\nlookup file bind\n")
	settings := map[string]string{"unbound_1 flags": "-c " + service, "unbound_1 status": "on", "unbound_1 rtable": "1", "squid rtable": "1", "resolvd status": "off"}
	read := func() (change.Snapshot, error) {
		return inspect(conf, local, []string{"squid"}, func(n, f string) (string, error) {
			v, ok := settings[n+" "+f]
			if !ok {
				return "", errors.New("missing")
			}
			return v, nil
		})
	}
	base, err := read()
	if err != nil {
		t.Fatal(err)
	}
	for key, value := range settings {
		settings[key] = "unexpected"
		if _, err := read(); err == nil {
			t.Error(key)
		}
		settings[key] = value
	}
	put(local, "nameserver 127.0.0.1\nlookup file bind\n# local edit\n")
	if edited, err := read(); err != nil || edited.Revision == base.Revision {
		t.Error("changed resolv.conf keeps the revision", err)
	}
	put(local, "nameserver 127.0.0.1\nlookup file bind\nnameserver 192.0.2.4\n")
	if _, err := read(); err == nil {
		t.Fatal("additional DNS source accepted")
	}
}
