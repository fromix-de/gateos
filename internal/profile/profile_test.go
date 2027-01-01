package profile

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

func TestProfiles(t *testing.T) {
	known := regexp.MustCompile(`(?m)^\| (.+) \| .+ \|$`)
	doc, err := os.ReadFile("../../profiles/README.md")
	if err != nil {
		t.Fatal(err)
	}
	var names strings.Builder
	for _, m := range known.FindAllStringSubmatch(string(doc), -1) {
		names.WriteString(m[1])
	}
	if !slices.Contains(Names(), Base) || !slices.Contains(Products(), "patchgate") || slices.Contains(Products(), Base) {
		t.Fatalf("profiles %v", Names())
	}
	for _, name := range Names() {
		p, err := Find(name)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if p.Title() == "" || p.Rules == "" {
			t.Errorf("%s: title or rules are missing", name)
		}
		for key := range p.conf {
			if !strings.Contains(names.String(), "`"+key+"`") {
				t.Errorf("%s: %s is not documented", name, key)
			}
		}
		if key := p.ClientsKey(); (key != "") != p.HasProduct() || key != "" && !strings.Contains(p.Rules, key) {
			t.Errorf("%s: the rules do not match the client sources %q", name, key)
		}
		for _, s := range p.DomainServices() {
			if !slices.Contains(p.Services(), s) {
				t.Errorf("%s: %s is not in SERVICES", name, s)
			}
		}
		if (p.SecretDir() == "") != (len(p.Secrets()) == 0) || (p.SecretDir() == "") != (p.SecretUser() == "") {
			t.Errorf("%s: the private files are incomplete", name)
		}
	}
	if _, err := Find("../x"); err == nil {
		t.Error("unknown profile accepted")
	}
}

func TestInstalled(t *testing.T) {
	dir := t.TempDir()
	if _, err := installedIn(dir); err == nil {
		t.Error("system without a profile accepted")
	}
	if err := os.Mkdir(filepath.Join(dir, Base), 0700); err != nil {
		t.Fatal(err)
	}
	if p, err := installedIn(dir); err != nil || p.HasProduct() || p.Services() != nil {
		t.Errorf("%v %v", p, err)
	}
	if err := os.Mkdir(filepath.Join(dir, "patchgate"), 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := installedIn(dir); err == nil {
		t.Error("two profiles accepted")
	}
}

func TestParse(t *testing.T) {
	for _, bad := range []string{"A=b", "A='b' ; rm", "A='$(id)", "export A='b'"} {
		if _, err := parse(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
