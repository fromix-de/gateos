package backup

import (
	"bytes"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/fromix-de/gateos/internal/sysbackup"
)

func TestCardRoles(t *testing.T) {
	carp := map[string]string{"carp1": "rdomain 1\nvhid 10 carpdev em1 advskew 0 pass x\ninet 192.0.2.10/24\nup\n"}
	installed := []string{"MGMT_IF=em0\n", "INT_IF=em0\nEXT_IF=em0\n"}
	for name, c := range map[string]struct {
		current string
		want    map[string]string
	}{
		"moved":              {"MGMT_IF=em0\nINT_IF=em1\nEXT_IF=em1\n", map[string]string{"em0": "MGMT", "em1": "INT EXT"}},
		"no roles file":      {"", map[string]string{"em0": "MGMT INT EXT"}},
		"software interface": {"MGMT_IF=em0\nINT_IF=vlan10\nEXT_IF=em0\n", map[string]string{"em0": "MGMT INT EXT"}},
		"shared addresses":   {"MGMT_IF=em0\nINT_IF=carp1\nEXT_IF=em2\n", map[string]string{"em0": "MGMT", "em1": "INT", "em2": "EXT"}},
	} {
		if got := cardRoles(c.current, installed, carp); !maps.Equal(got, c.want) {
			t.Errorf("%s: %v", name, got)
		}
	}
}

func TestRestoreKeepsDeviceFiles(t *testing.T) {
	var changes []sysbackup.Change
	for _, p := range []string{"/etc/fstab", "/etc/fstab.local", "/etc/firmware", "/etc/firmware/amd/x", "/etc/pf.conf"} {
		changes = append(changes, sysbackup.Change{Path: p})
	}
	kept, left := withoutDevice(changes)
	if len(kept) != 2 || kept[0].Path != "/etc/fstab.local" || kept[1].Path != "/etc/pf.conf" {
		t.Fatal(kept)
	}
	if len(left) != 2 || left[0] != "/etc/fstab" || left[1] != "/etc/firmware" {
		t.Fatal(left)
	}
}

// With -k the keys of the backup are left out and those of the target system
// found for removal; everything else stays.
func TestIdentity(t *testing.T) {
	identity := []string{"/etc/ssh/ssh_host_ed25519_key", "/etc/ssh/ssh_host_ed25519_key.pub", "/var/db/patchgate/webui.crt", "/var/db/patchgate/webui.key"}
	other := []string{"/etc/ssh/sshd_config", "/var/db/patchgate/patchgate.db"}
	root := t.TempDir()
	for _, p := range append(slices.Clone(identity), other...) {
		file := filepath.Join(root, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(file), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	found, err := identityFiles(root)
	if err != nil {
		t.Fatal(err)
	}
	for i, f := range found {
		rel, _ := filepath.Rel(root, f)
		found[i] = "/" + filepath.ToSlash(rel)
	}
	slices.Sort(found)
	if !slices.Equal(found, identity) {
		t.Errorf("found %v", found)
	}
	var kept []string
	for _, c := range withoutIdentity(asChanges(append(slices.Clone(identity), other...))) {
		kept = append(kept, c.Path)
	}
	if !slices.Equal(kept, other) {
		t.Errorf("kept %v", kept)
	}
}

// A restore names the access of SNMP it brings back.
func TestAccessReviewSNMP(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "etc"), 0700); err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{"snmpd.conf": "listen on any\n", "rc.conf.local": "snmpd_flags=\n"} {
		if err := os.WriteFile(filepath.Join(dir, "etc", name), []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
	}
	var out bytes.Buffer
	if err := accessReview(&out, dir, sysbackup.Manifest{}); err != nil || !strings.Contains(out.String(), "snmp") {
		t.Errorf("%v\n%s", err, out.String())
	}
}

func TestCardWithoutRoleIsNamed(t *testing.T) {
	m := sysbackup.Manifest{Release: "8.0", Machine: "amd64", Interfaces: []sysbackup.Interface{
		{Name: "vio0", Role: "mgmt"}, {Name: "em0"}, {Name: "em1"}, {Name: "aggr0"}, {Name: "vlan77"}}}
	cur := system{Release: "8.0", Machine: "amd64", Interfaces: []sysbackup.Interface{{Name: "vio0"}, {Name: "ix1"}}}
	blocking, warnings := compatibility(m, cur, map[string]string{"em1": "ix1"})
	if len(blocking) != 0 || len(warnings) != 1 || !strings.Contains(warnings[0], "em0=new") {
		t.Fatal(blocking, warnings)
	}
}
