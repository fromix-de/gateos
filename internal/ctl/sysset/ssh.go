package sysset

import (
	"regexp"
	"slices"
	"strings"

	"github.com/fromix-de/gateos/internal/ctl/accounts"
	"github.com/fromix-de/libgate/gatectl"
)

// sshMark precedes the lines at the start of sshd_config(5) that switch the
// login with a password off. The first value of a keyword applies.
const sshMark = "# gatectl: login only with a key"

var sshLines = []string{sshMark, "PasswordAuthentication no", "KbdInteractiveAuthentication no"}

// withKeyOnly adds or removes the lines of gatectl.
func withKeyOnly(conf string, on bool) string {
	list := lines(conf)
	for i, l := range list {
		if l == sshMark {
			end := i + 1
			for end < len(list) && slices.Contains(sshLines[1:], list[end]) {
				end++
			}
			list = slices.Delete(list, i, end)
			break
		}
	}
	if on {
		list = append(slices.Clone(sshLines), list...)
	}
	return join(list)
}

// keyOnly reports whether the settings that sshd -T prints allow no
// password. The case of the keywords differs between versions of sshd.
func keyOnly(effective string) bool {
	list := lines(strings.ToLower(effective))
	return slices.Contains(list, "passwordauthentication no") && slices.Contains(list, "kbdinteractiveauthentication no")
}

var keyLogin = regexp.MustCompile(`(?m) sshd(?:-session|-auth)?\[[0-9]+\]: Accepted publickey for (\S+) from \S+ port [0-9]+ ssh2: \S+ (SHA256:\S+)$`)

// keyProven reports whether the log shows a login of an administrator with
// a key that is still valid.
func keyProven(log string, admins []gatectl.Account) bool {
	for _, m := range keyLogin.FindAllStringSubmatch(log, -1) {
		for _, a := range admins {
			if a.Name == m[1] && slices.ContainsFunc(accounts.PublicKeys(strings.Join(a.Keys, "\n")), func(k gatectl.Key) bool { return k.Fingerprint == m[2] }) {
				return true
			}
		}
	}
	return false
}
