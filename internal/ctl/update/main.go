// Package update implements gatectl update. It shows and installs system, package and product
// updates of a gateOS appliance. Origin is checked with signify(1): by
// syspatch and pkg_add for OpenBSD, with the FROMIX key for products.
package update

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/fromix-de/gateos/internal/profile"
	"github.com/fromix-de/libgate/gatectl"
)

// Usage lists the forms of gatectl update.
const Usage = "[-j] update check\n       gatectl [-n] update system\n       gatectl [-n] update product archive.tar.gz SHA256.sig\n       gatectl update rollback"

// keyGeneration is part of the key name, so a key can be rotated.
const keyGeneration = "1"

// system is gateOS itself: gatectl, its manual page and the templates. It
// has no service, and its version is that of gatectl.
const system = profile.Base

// products that may be updated, by the name of their release archive.
var products = func() map[string]string {
	out := map[string]string{system + "-openbsd-amd64.tar.gz": system}
	for _, name := range profile.Products() {
		out[name+"-openbsd-amd64.tar.gz"] = name
	}
	return out
}()

// checkProductName accepts the products above. The name becomes part of the
// path of a program that runs as root.
func checkProductName(name string) error {
	for _, p := range products {
		if p == name {
			return nil
		}
	}
	return gatectl.Errorf("unknown product %q", name)
}

// checkRequest checks a request of the web interface. Without a release
// directory it may leave out the product.
func checkRequest(req gatectl.UpdateRequest) error {
	if req.Product == "" && req.URL == "" && req.Kind != gatectl.UpdateProduct {
		return nil
	}
	return checkProductName(req.Product)
}

// release identifies a product archive and its public key.
type release struct {
	product, archive, key string
}

func parseRelease(archive string) (release, error) {
	base := filepath.Base(archive)
	p, ok := products[base]
	if !ok {
		return release{}, gatectl.Errorf("unknown archive %q, expected <product>-openbsd-amd64.tar.gz", base)
	}
	return release{p, base, "/etc/signify/fromix-" + p + "-" + keyGeneration + ".pub"}, nil
}

// added returns the lines of after that are not in before.
func added(before, after string) []string {
	old := map[string]bool{}
	for l := range strings.SplitSeq(before, "\n") {
		old[strings.TrimSpace(l)] = true
	}
	var out []string
	for l := range strings.SplitSeq(after, "\n") {
		if l = strings.TrimSpace(l); l != "" && !old[l] {
			out = append(out, l)
		}
	}
	return out
}

var versionText = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$`)

// bundleVersion reads the VERSION file of an unpacked bundle.
func bundleVersion(dir string) (string, error) {
	data, err := os.ReadFile(filepath.Join(dir, "VERSION"))
	if err != nil {
		return "", gatectl.Errorf("the archive contains no version")
	}
	v := strings.TrimSpace(string(data))
	if !versionText.MatchString(v) {
		return "", gatectl.Errorf("invalid version in the archive")
	}
	return v, nil
}

// checkLayout accepts exactly one top-level directory named after the
// archive, as written by the product build.
func checkLayout(dir, archive string) (string, error) {
	want := strings.TrimSuffix(archive, ".tar.gz")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", err
	}
	if len(entries) != 1 || entries[0].Name() != want || !entries[0].IsDir() {
		return "", gatectl.Errorf("the archive must contain exactly the directory %s", want)
	}
	bundle := filepath.Join(dir, want)
	program := strings.TrimSuffix(want, "-openbsd-amd64")
	if program == system {
		program = "system/usr/local/sbin/gatectl"
	}
	for _, f := range []string{"install.sh", program} {
		info, err := os.Lstat(filepath.Join(bundle, f))
		if err != nil || !info.Mode().IsRegular() {
			return "", gatectl.Errorf("incomplete archive: %s is missing", f)
		}
	}
	return bundle, nil
}
