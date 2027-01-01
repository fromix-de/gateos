// Package offsite keeps the settings of the nightly full backup on another
// system and transfers the files with sftp(1). The backup is encrypted for a
// public key made from a passphrase, which this system does not keep. The
// server has a recorded host key and lets this system in with its own key.
package offsite

import (
	"cmp"
	"crypto/rsa"
	"fmt"
	"github.com/fromix-de/gateos/internal/sshclient"
	"net"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/fromix-de/gateos/internal/sysbackup"
	"github.com/fromix-de/libgate/gatectl"
	"github.com/fromix-de/libgate/validate"
	"golang.org/x/crypto/ssh"
)

const (
	defaultHour = 2
	defaultKeep = 14
	maxKeep     = 3650
	minRSA      = 3000 // bits

	// attempts are the tries of one night, an hour apart.
	attempts = 3
	// overdue is the age of the last stored backup that is an alarm even
	// without a failed run, for example because cron does not run.
	overdue = 50 * time.Hour
	// alias stands for the server in the file with its host key.
	alias = "offsite"
)

// Stored are the settings as they are kept, and sent to the other node of a
// pair. The recipient is no secret that opens a backup, but whoever has it
// can make one.
type Stored struct {
	gatectl.Offsite
	Recipient *sysbackup.Recipient `json:"recipient,omitempty"`
}

func defaults() Stored {
	return Stored{Offsite: gatectl.Offsite{Port: gatectl.SSHPort, Hour: defaultHour, Keep: defaultKeep}}
}

// public returns the settings for a page or the console.
func (s Stored) public() *gatectl.Offsite {
	o := s.Offsite
	o.HasPassphrase = s.Recipient != nil
	if key, err := parseHostKey(o.HostKey); err == nil {
		o.Fingerprint = ssh.FingerprintSHA256(key)
	}
	return &o
}

var (
	userPattern = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._+-]{0,63}$`)
	// Names in a directory need no quotes in the commands of sftp(1).
	directoryPattern = regexp.MustCompile(`^/?[A-Za-z0-9._][A-Za-z0-9._/-]{0,199}$`)
)

var (
	errNoServer     = gatectl.Errorf("no server for the backup is set up")
	errNoHostKey    = gatectl.Errorf("the host key of the server is missing")
	errOtherHostKey = gatectl.Errorf("the server shows another host key than the recorded one")
	errRejected     = gatectl.Errorf("the server refuses the login, is the key of this system entered there?")
	errNoPassphrase = gatectl.Errorf("the passphrase of the backups is missing")
)

// check validates the settings and brings them into their usual form. Only
// settings that are switched on have to be complete.
func (s *Stored) check() error {
	if s.Host == "" && s.User == "" && !s.Enabled {
		s.Directory, s.HostKey = "", ""
	} else {
		if s.Host == "" {
			return errNoServer
		}
		host, err := validate.HostOrIPv6(s.Host)
		if err != nil {
			return gatectl.Errorf("invalid name %q, give a fully qualified name or an IP address", s.Host)
		}
		s.Host = host
		if !userPattern.MatchString(s.User) {
			return gatectl.Errorf("invalid user %q", s.User)
		}
	}
	if s.Port < 1 || s.Port > 65535 {
		return gatectl.Errorf("invalid port %d", s.Port)
	}
	if s.Directory != "" {
		if !directoryPattern.MatchString(s.Directory) || slices.Contains(strings.Split(s.Directory, "/"), "..") {
			return gatectl.Errorf("invalid directory %q (letters, digits and . _ - /)", s.Directory)
		}
		s.Directory = path.Clean(s.Directory)
	}
	if s.HostKey != "" {
		key, err := parseHostKey(s.HostKey)
		if err != nil {
			return err
		}
		s.HostKey = sshclient.KeyLine(key)
	}
	if s.Hour < 0 || s.Hour > 23 {
		return gatectl.Errorf("invalid hour %d", s.Hour)
	}
	if s.Keep < 0 || s.Keep > maxKeep {
		return gatectl.Errorf("the number of backups to keep must be between 0 and %d", maxKeep)
	}
	if s.Host != "" && s.HostKey == "" {
		return errNoHostKey
	}
	if s.Recipient != nil {
		if err := s.Recipient.Check(); err != nil {
			return err
		}
	} else if s.Enabled {
		return errNoPassphrase
	}
	return nil
}

// parseHostKey reads a public key as ssh-keyscan(1) or a file of the server
// shows it, without the name of the host.
func parseHostKey(text string) (ssh.PublicKey, error) {
	key, _, options, rest, err := ssh.ParseAuthorizedKey([]byte(text))
	if err != nil || len(options) > 0 || len(strings.TrimSpace(string(rest))) > 0 {
		return nil, gatectl.Errorf("invalid host key, expected its type and the key, for example ssh-ed25519 AAAA...")
	}
	if !slices.Contains(keyTypes, key.Type()) {
		return nil, gatectl.Errorf("host keys of the type %s are not supported", key.Type())
	}
	if c, ok := key.(ssh.CryptoPublicKey); ok {
		if r, ok := c.CryptoPublicKey().(*rsa.PublicKey); ok && r.N.BitLen() < minRSA {
			return nil, gatectl.Errorf("the RSA host key has only %d bits", r.N.BitLen())
		}
	}
	return key, nil
}

// keyTypes are the host keys that are accepted, the preferred one first.
var keyTypes = []string{ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521, ssh.KeyAlgoRSA}

// algorithms returns the signatures for a type of a host key; RSA only
// without SHA-1.
func algorithms(keyType string) []string {
	if keyType == ssh.KeyAlgoRSA {
		return []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256}
	}
	return []string{keyType}
}

// target names the server for messages.
func target(o gatectl.Offsite) string {
	text := "sftp://" + o.User + "@" + net.JoinHostPort(o.Host, strconv.Itoa(o.Port))
	if o.Directory != "" {
		text += "/" + strings.TrimPrefix(o.Directory, "/")
	}
	return text
}

// Describe returns the settings in one line for the console and the log.
func Describe(o gatectl.Offsite) string {
	if o.Host == "" {
		return "off"
	}
	keep := "all kept"
	if o.Keep > 0 {
		keep = fmt.Sprintf("%d kept", o.Keep)
	}
	return fmt.Sprintf("%s, %s, from %02d:00, %s", map[bool]string{true: "on", false: "off"}[o.Enabled], target(o), o.Hour, keep)
}

// ParseServer reads "user@host[:port]".
func ParseServer(text string) (user, host string, port int, err error) {
	user, server, ok := strings.Cut(text, "@")
	host, number, e := validate.SplitServer(server, strconv.Itoa(gatectl.SSHPort))
	port, n := strconv.Atoi(number)
	if !ok || e != nil || n != nil {
		return "", "", 0, gatectl.Errorf("invalid server %q, expected user@host[:port]", text)
	}
	return user, host, port, nil
}

// FileName is the name of a backup, which tells the system and the time.
func FileName(host string, at time.Time) (string, error) {
	host, _, _ = strings.Cut(strings.ToLower(host), ".")
	name := fmt.Sprintf("gateos-%s-%s.gbk", host, at.UTC().Format("20060102-150405"))
	if gatectl.BackupOf(name) == "" {
		return "", gatectl.Errorf("invalid file name %q", name)
	}
	return name, nil
}

// refused names the reason for which sftp(1) failed.
func refused(output string, err error) error {
	switch {
	case sshclient.OtherHostKey(output):
		return errOtherHostKey
	case strings.Contains(output, "Permission denied ("):
		return errRejected
	}
	text := sshclient.Printable(output)
	if text == "" {
		return err
	}
	return gatectl.Errorf("%s", text)
}

// ownPattern matches the backups of the system that made file in a command of
// sftp(1), but not those of a system whose name only begins the same.
func ownPattern(file string) string {
	digits := func(n int) string { return strings.Repeat("[0-9]", n) }
	return gatectl.BackupOf(file) + digits(8) + "-" + digits(6) + ".gbk"
}

// own returns the backups of the system that made file, the oldest first,
// from what sftp(1) lists. The server decides on this text: only exact names
// count.
func own(file, listing string) []string {
	system := gatectl.BackupOf(file)
	var out []string
	for line := range strings.SplitSeq(listing, "\n") {
		name := path.Base(strings.TrimSpace(line))
		if of := gatectl.BackupOf(name); of != "" && of == system {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// surplus returns the backups to delete. The new one stays whatever the
// server lists.
func surplus(stored []string, file string, keep int) []string {
	if keep == 0 || len(stored) <= keep {
		return nil
	}
	return slices.DeleteFunc(slices.Clone(stored[:len(stored)-keep]), func(name string) bool { return name == file })
}

// sizeOf reads the size of a file from "ls -ln" of sftp(1).
func sizeOf(listing, name string) (int64, error) {
	for line := range strings.SplitSeq(listing, "\n") {
		f := strings.Fields(line)
		if len(f) >= 9 && strings.HasPrefix(f[0], "-") && path.Base(f[len(f)-1]) == name {
			return strconv.ParseInt(f[4], 10, 64)
		}
	}
	return 0, gatectl.Errorf("the server does not list the transferred file")
}

// Commands of sftp(1). A line that begins with "-" may fail.
func batch(o gatectl.Offsite, lines ...string) string {
	if o.Directory != "" {
		lines = append([]string{"cd " + o.Directory}, lines...)
	}
	return strings.Join(lines, "\n") + "\n"
}

func partial(name string) string { return "." + name + ".partial" }

// run is what is kept about the transfers.
type run struct {
	gatectl.OffsiteRun
	Since    time.Time `json:"since"`    // switched on
	Attempts int       `json:"attempts"` // since the last slot
}

// slot is the last time the backup was planned for.
func slot(now time.Time, hour int) time.Time {
	at := time.Date(now.Year(), now.Month(), now.Day(), hour, 0, 0, 0, now.Location())
	if at.After(now) {
		at = time.Date(now.Year(), now.Month(), now.Day()-1, hour, 0, 0, 0, now.Location())
	}
	return at
}

// due reports whether a backup has to be made. cron(8) asks every hour, so a
// failed one is repeated in the next hours of the same night.
func (r run) due(now time.Time, hour int) bool {
	planned := slot(now, hour)
	return planned.After(r.Since) && r.Success.Before(planned) && (r.Started.Before(planned) || r.Attempts < attempts)
}

// problem is the alarm of an enabled backup, empty without one.
func (r run) problem(o gatectl.Offsite, now time.Time) gatectl.Text {
	switch last := cmp.Or(r.Success, r.Since); {
	case !o.Enabled:
		return gatectl.Text{}
	case r.State == gatectl.RunFailed:
		return gatectl.Textf("the backup on %s failed: %s", o.Host, r.Error)
	case !last.IsZero() && now.Sub(last) > overdue:
		return gatectl.Textf("the last backup on %s is from %s", o.Host, last.Local().Format("2006-01-02 15:04"))
	}
	return gatectl.Text{}
}
