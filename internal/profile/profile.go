// Package profile describes the product of the system. The descriptions are
// part of gatectl (profiles/<name> of the repository, see its README.md); the
// system only says which of them applies. A system without a product has the
// profile Base.
package profile

import (
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/fromix-de/gateos"
	"github.com/fromix-de/libgate/gatectl"
)

// Base is the profile of a system without a product.
const Base = "gateos"

// installedDir holds a directory with the name of the profile.
const installedDir = "/etc/gateos/extensions"

// Profile is the description of a product.
type Profile struct {
	Name  string
	Rules string // template of PFFile
	conf  map[string]string
}

var confLine = regexp.MustCompile(`^([A-Za-z_]+)='([^']*)'$`)

func parse(text string) (map[string]string, error) {
	out := map[string]string{}
	for i, line := range strings.Split(text, "\n") {
		if line = strings.TrimSpace(line); line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		m := confLine.FindStringSubmatch(line)
		if m == nil {
			return nil, gatectl.Errorf("line %d is not NAME='value'", i+1)
		}
		out[m[1]] = m[2]
	}
	return out, nil
}

// Find returns the profile with the name.
func Find(name string) (Profile, error) {
	if !slices.Contains(Names(), name) {
		return Profile{}, gatectl.Errorf("unknown product %q", name)
	}
	dir := path.Join("profiles", name)
	conf, err := fs.ReadFile(gateos.Profiles, path.Join(dir, "extension.conf"))
	if err != nil {
		return Profile{}, err
	}
	p := Profile{Name: name}
	if p.conf, err = parse(string(conf)); err != nil {
		return Profile{}, gatectl.Errorf("profile %s: %w", name, err)
	}
	rules, err := fs.ReadFile(gateos.Profiles, path.Join(dir, "templates", p.PFFile()))
	p.Rules = string(rules)
	return p, err
}

// Names returns the names of all profiles.
var Names = sync.OnceValue(func() []string {
	entries, _ := fs.ReadDir(gateos.Profiles, "profiles") // embedded
	var out []string
	for _, e := range entries {
		out = append(out, e.Name())
	}
	return out
})

// Products returns the names of the profiles with a product.
func Products() []string {
	return slices.DeleteFunc(slices.Clone(Names()), func(n string) bool { return n == Base })
}

// Installed returns the profile of this system.
var Installed = sync.OnceValues(func() (Profile, error) { return installedIn(installedDir) })

func installedIn(dir string) (Profile, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return Profile{}, gatectl.Errorf("the profile of the system is missing: %w", err)
	}
	var names []string
	for _, e := range entries {
		if e.IsDir() {
			names = append(names, e.Name())
		}
	}
	if len(names) != 1 {
		return Profile{}, gatectl.Errorf("%s has to contain exactly one profile", dir)
	}
	return Find(names[0])
}

// HasProduct reports whether the profile has a product.
func (p Profile) HasProduct() bool { return p.Name != Base }

// Title is the name shown to people.
func (p Profile) Title() string { return p.conf["TITLE"] }

// PFFile is the packet filter file of the profile.
func (p Profile) PFFile() string { return "/etc/pf.d/" + p.Name + ".conf" }

// PFTemplate is the installed template of PFFile.
func (p Profile) PFTemplate() string {
	return filepath.Join(installedDir, p.Name, "templates", p.PFFile())
}

// Include is the line of /etc/pf.conf with PFFile.
func (p Profile) Include() string { return `include "` + p.PFFile() + `"` }

// ClientsName is the name of the client sources in system.conf, "" without.
func (p Profile) ClientsName() string {
	if p.conf["ACL_ROLE"] == "" {
		return ""
	}
	return strings.ToUpper(p.Name) + "_ACL"
}

// ClientsKey is the placeholder of the client sources, "" without.
func (p Profile) ClientsKey() string {
	if n := p.ClientsName(); n != "" {
		return "@" + n + "@"
	}
	return ""
}

// ClientsPort is the port shown to the clients.
func (p Profile) ClientsPort() string { return p.conf["ACL_PORT"] }

// Account is the user and the group of the product.
func (p Profile) Account() string { return "_" + p.Name }

// Program is the program of the product.
func (p Profile) Program() string { return "/usr/local/bin/" + p.Name }

// Data is the data directory of the product.
func (p Profile) Data() string { return "/var/db/" + p.Name }

// Config is the configuration of the product, which belongs to root.
func (p Profile) Config() string { return "/etc/" + p.Name + "/config.yaml" }

// Settings are the settings the product writes itself.
func (p Profile) Settings() string { return "/etc/" + p.Name + "/settings/settings.yaml" }

// Services are all services of the product, itself first.
func (p Profile) Services() []string {
	if !p.HasProduct() {
		return nil
	}
	return append([]string{p.Name}, p.fields("SERVICES")...)
}

// DomainServices run in the routing domain of the clients.
func (p Profile) DomainServices() []string { return p.fields("DOMAIN_SERVICES") }

// ListenFile is the Squid file with the address of the clients, "" without.
func (p Profile) ListenFile() string { return p.conf["LISTEN_FILE"] }

// ListenSection is the section of Config with the same address.
func (p Profile) ListenSection() string { return p.conf["LISTEN_SECTION"] }

// Inventory are the patterns of files for the system documentation.
func (p Profile) Inventory() []string { return p.fields("INVENTORY") }

// UpdateEnv is the environment of install.sh during an update.
func (p Profile) UpdateEnv() []string { return p.fields("UPDATE_ENV") }

// SecretDir holds the private files both nodes of a pair need.
func (p Profile) SecretDir() string { return p.conf["PAIR_SECRET_DIR"] }

// SecretUser reads them.
func (p Profile) SecretUser() string { return p.conf["PAIR_SECRET_USER"] }

// Secrets are their names in SecretDir.
func (p Profile) Secrets() []string { return p.fields("PAIR_SECRETS") }

// Reload returns the arguments and the input of Program after they changed.
func (p Profile) Reload() (args []string, input string) {
	return p.fields("PAIR_RELOAD"), p.conf["PAIR_RELOAD_INPUT"]
}

func (p Profile) fields(name string) []string { return strings.Fields(p.conf[name]) }
