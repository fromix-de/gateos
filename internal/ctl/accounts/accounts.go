// Package accounts manages personal OpenBSD accounts for gatectl. A kind of
// account is marked by a group: gatectl only creates, changes and removes
// accounts that are members of the marker group and never touches other
// accounts. Administrators of gateOS are members of gateadmin and wheel;
// a later product (adminGate) can use the same implementation with its own
// group and login shell.
package accounts

import (
	"bufio"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"io"
	"regexp"
	"slices"
	"strings"

	"github.com/fromix-de/libgate/gatectl"
)

// Kind describes one kind of managed account.
type Kind struct {
	Group   string   // marker group, created by the installer
	Groups  []string // further groups
	Shell   string
	Class   string // login class
	Comment string // GECOS field of new accounts
}

// Admin is the kind of the personal administrator accounts of gateOS.
var Admin = Kind{Group: "gateadmin", Groups: []string{"wheel"}, Shell: "/bin/ksh", Class: "staff", Comment: "gateOS-Administrator"}

var (
	namePattern = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,30}$`)
	hashPattern = regexp.MustCompile(`^\$2[ab]\$(0[4-9]|[12][0-9]|3[01])\$[./A-Za-z0-9]{53}$`)
	keyPattern  = regexp.MustCompile(`^(ssh-ed25519|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com|ecdsa-sha2-nistp(256|384|521)|ssh-rsa) [A-Za-z0-9+/]{40,}={0,3}( [ -~]{0,100})?$`)
)

// reserved names are never managed, even when listed in the marker group.
var reserved = map[string]bool{"root": true, "daemon": true, "operator": true, "bin": true, "build": true,
	"sshd": true, "www": true, "nobody": true, "toor": true}

// ValidName checks a login name for a managed account.
func ValidName(name string) error {
	if !namePattern.MatchString(name) || reserved[name] || strings.HasPrefix(name, "_") {
		return gatectl.Errorf("%q is not a valid account name (a-z, 0-9, _ and -, first a letter, at most 31 characters)", name)
	}
	return nil
}

// ValidHash checks a bcrypt hash as written by libgate and OpenBSD.
func ValidHash(hash string) error {
	if !hashPattern.MatchString(hash) {
		return gatectl.Errorf("the password hash is not in bcrypt format")
	}
	return nil
}

// withHash returns the text of master.passwd(5) with another password hash of
// an account.
func withHash(text, name, hash string) (string, error) {
	lines := strings.Split(text, "\n")
	i := slices.IndexFunc(lines, func(l string) bool { return strings.HasPrefix(l, name+":") })
	if i < 0 {
		return "", gatectl.Errorf("account %s does not exist", name)
	}
	fields := strings.Split(lines[i], ":")
	if len(fields) != 10 {
		return "", gatectl.Errorf("the entry of account %s is damaged", name)
	}
	fields[1] = hash
	lines[i] = strings.Join(fields, ":")
	return strings.Join(lines, "\n"), nil
}

// NormalizeKey checks the form of an OpenSSH public key line: type, key and
// an optional printable comment, without options such as from= or command=.
// The key itself is checked by ssh-keygen before it is written.
func NormalizeKey(line string) (string, error) {
	line = strings.Join(strings.Fields(line), " ")
	if !keyPattern.MatchString(line) {
		return "", gatectl.Errorf("not a supported public SSH key (Ed25519, ECDSA, FIDO2 or RSA, without options)")
	}
	return line, nil
}

// members returns the members of a group from group(5) text.
func members(r io.Reader, group string) ([]string, bool) {
	s := bufio.NewScanner(r)
	for s.Scan() {
		f := strings.Split(s.Text(), ":")
		if len(f) == 4 && f[0] == group {
			if f[3] == "" {
				return nil, true
			}
			return strings.Split(f[3], ","), true
		}
	}
	return nil, false
}

// authorizedKeys renders authorized_keys(5) from validated keys.
func authorizedKeys(keys []string) string {
	var b strings.Builder
	b.WriteString("# Written by gatectl from the keys stored in the web interface; changes are overwritten.\n")
	for _, k := range keys {
		b.WriteString(k)
		b.WriteByte('\n')
	}
	return b.String()
}

// PublicKeys reads the lines of authorized_keys(5) or a public host key.
// Options in front of a key are named, because they restrict its use.
func PublicKeys(text string) []gatectl.Key {
	var out []gatectl.Key
	for l := range strings.SplitSeq(text, "\n") {
		if strings.HasPrefix(strings.TrimSpace(l), "#") {
			continue
		}
		f := strings.Fields(l)
		for i := 1; i < len(f); i++ {
			blob, err := base64.StdEncoding.DecodeString(f[i])
			if err != nil || !hasType(blob, f[i-1]) {
				continue
			}
			sum := sha256.Sum256(blob)
			name := strings.Join(f[i+1:], " ")
			if i > 1 {
				name = strings.TrimSpace(name + " [" + strings.Join(f[:i-1], " ") + "]")
			}
			out = append(out, gatectl.Key{Name: name, Type: f[i-1], Fingerprint: "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])})
			break
		}
	}
	return out
}

// hasType reports whether a key starts with its own type name.
func hasType(blob []byte, name string) bool {
	if len(blob) < 4 {
		return false
	}
	n := binary.BigEndian.Uint32(blob)
	return uint64(n) == uint64(len(name)) && len(blob) >= 4+len(name) && string(blob[4:4+len(name)]) == name
}

// changes names what a synchronisation did, with the fingerprints of the
// keys, for the log.
func changes(created, password bool, old, next string) string {
	var out []string
	if created {
		out = append(out, "created")
	} else if password {
		out = append(out, "password changed")
	}
	had, has := PublicKeys(old), PublicKeys(next)
	missing := func(from, in []gatectl.Key, verb string) {
		for _, k := range from {
			if !slices.ContainsFunc(in, func(o gatectl.Key) bool { return o.Fingerprint == k.Fingerprint }) {
				out = append(out, "key "+verb+" "+k.Fingerprint)
			}
		}
	}
	missing(has, had, "added")
	missing(had, has, "removed")
	if len(out) == 0 {
		return "unchanged"
	}
	return strings.Join(out, ", ")
}
