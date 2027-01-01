package offsite

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/fromix-de/gateos/internal/change"
	"github.com/fromix-de/gateos/internal/command"
	"github.com/fromix-de/gateos/internal/ctl/syslog"
	"github.com/fromix-de/gateos/internal/sshclient"
	"github.com/fromix-de/gateos/internal/sysbackup"
	"github.com/fromix-de/libgate/gatectl"
	"golang.org/x/crypto/ssh"
)

const (
	confFile  = "/etc/gateos/offsite.json"
	keyFile   = "/etc/gateos/offsite_key"
	stateFile = change.Dir + "/offsite.json"

	// Dir holds a backup until it is transferred.
	Dir = change.Dir + "/offsite"

	scanLimit     = 10 * time.Second
	shortLimit    = 40 * time.Second
	transferLimit = 6 * time.Hour

	maxListing = 1 << 20 // what the server may answer
)

// EnsureKey creates the key with which this system logs in to the server.
// Its public part is shown before anything is set up.
func EnsureKey() error {
	if _, err := os.Lstat(keyFile); !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	block, err := ssh.MarshalPrivateKey(private, "")
	if err != nil {
		return err
	}
	key, err := ssh.NewPublicKey(public)
	if err != nil {
		return err
	}
	if err = change.WriteFile(keyFile+".pub", []byte(sshclient.KeyLine(key)+"\n"), 0644); err != nil {
		return err
	}
	return change.WriteFile(keyFile, pem.EncodeToMemory(block), 0600)
}

// Load reads the settings.
func Load() (Stored, error) {
	s := defaults()
	err := change.ReadJSON(confFile, &s)
	return s, err
}

func readRun() (run, error) {
	var r run
	err := change.ReadJSON(stateFile, &r)
	return r, err
}

// State returns the settings, the public key of this system and the last
// transfer.
func State() (*gatectl.Offsite, error) {
	s, err := Load()
	if err != nil {
		return nil, err
	}
	o := s.public()
	// The key is created at the end of the first start.
	switch public, err := os.ReadFile(keyFile + ".pub"); {
	case err == nil:
		// The name tells the administrator of the server whose key it is.
		name, _ := os.Hostname()
		o.PublicKey = strings.TrimSpace(string(public)) + " " + name
	case !errors.Is(err, fs.ErrNotExist):
		return nil, err
	}
	r, err := readRun()
	o.Last = &r.OffsiteRun
	return o, err
}

// lock serializes the changes until the file is closed.
func lock() (*os.File, error) {
	return change.LockFile(change.Dir+"/offsite.lock", 20*time.Second, gatectl.Errorf("another change of the backup is running"))
}

// Set changes the settings. A new passphrase only leaves its public key; an
// empty one keeps the present key. Without a host key it asks the server for
// its own and refuses, so that the administrator can compare it.
func Set(next gatectl.Offsite, dry bool) (gatectl.Text, error) {
	if os.Geteuid() != 0 {
		return gatectl.Text{}, gatectl.Errorf("only root may do this")
	}
	old, err := Load()
	if err != nil {
		return gatectl.Text{}, err
	}
	s := Stored{Offsite: next, Recipient: old.Recipient}
	pass := []byte(next.Passphrase)
	if len(pass) > 0 {
		if err = sysbackup.CheckPassphrase(pass); err != nil {
			return gatectl.Text{}, err
		}
		r, err := sysbackup.NewRecipient(pass)
		if err != nil {
			return gatectl.Text{}, err
		}
		s.Recipient = &r
	}
	if err = s.check(); errors.Is(err, errNoHostKey) {
		err = askHostKey(s.Offsite)
	}
	if err != nil || dry {
		return gatectl.Text{}, err
	}
	if err = Adopt(s); err != nil {
		return gatectl.Text{}, err
	}
	if !s.Enabled {
		return gatectl.Textf("the backup on another system is switched off"), nil
	}
	return gatectl.Textf("the backup on %s is switched on, daily from %02d:00", s.Host, s.Hour), nil
}

// Adopt stores checked settings, also those of the other node of a pair.
func Adopt(s Stored) error {
	defer change.Uninterrupted()()
	held, err := lock()
	if err != nil {
		return err
	}
	defer held.Close()
	if err = s.check(); err != nil {
		return err
	}
	// Only settings are kept, nothing that State adds.
	o := s.Offsite
	s.Offsite = gatectl.Offsite{Enabled: o.Enabled, Host: o.Host, Port: o.Port, User: o.User, Directory: o.Directory, HostKey: o.HostKey, Hour: o.Hour, Keep: o.Keep}
	old, err := Load()
	if err != nil {
		return err
	}
	if s.Enabled && !old.Enabled {
		r, err := readRun()
		if err != nil {
			return err
		}
		r.Since, r.Attempts = time.Now(), 0
		if r.State == gatectl.RunFailed {
			r.State, r.Error = "", gatectl.Text{}
		}
		if err = change.WriteJSON(stateFile, r); err != nil {
			return err
		}
	}
	if err = change.WriteJSON(confFile, s); err != nil {
		return err
	}
	syslog.Logf("backup on another system: %s", Describe(s.Offsite))
	return nil
}

var errScanned = errors.New("host key read")

// askHostKey returns the host key of the server as an error.
func askHostKey(o gatectl.Offsite) error {
	key, fingerprint, err := HostKey(o)
	if err != nil {
		return err
	}
	return gatectl.Errorf("the host key is missing. The server shows the one with the fingerprint %s. Compare it on the server, then enter: %s", fingerprint, key)
}

// HostKey asks the server for its host key, which nothing has proven yet.
func HostKey(o gatectl.Offsite) (key, fingerprint string, err error) {
	s := Stored{Offsite: o}
	s.HostKey = ""
	if err = s.check(); err != errNoHostKey {
		return "", "", err
	}
	o = s.Offsite
	var shown ssh.PublicKey
	var list []string
	for _, t := range keyTypes {
		list = append(list, algorithms(t)...)
	}
	conf := &ssh.ClientConfig{User: o.User, HostKeyAlgorithms: list, Timeout: scanLimit, HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
		shown = key
		return errScanned
	}}
	address := net.JoinHostPort(o.Host, strconv.Itoa(o.Port))
	conn, err := net.DialTimeout("tcp", address, scanLimit)
	if err == nil {
		defer conn.Close()
		if err = conn.SetDeadline(time.Now().Add(scanLimit)); err == nil {
			_, _, _, err = ssh.NewClientConn(conn, address, conf)
		}
	}
	if shown == nil {
		return "", "", gatectl.Errorf("the host key is missing and the server does not show one: %w", err)
	}
	return sshclient.KeyLine(shown), ssh.FingerprintSHA256(shown), nil
}

// sftp runs commands on the server and returns what they printed.
func sftp(o gatectl.Offsite, limit time.Duration, commands string) (string, error) {
	key, err := parseHostKey(o.HostKey)
	if err != nil {
		return "", err
	}
	work, err := os.MkdirTemp("", "gatectl-offsite-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(work)
	hosts := filepath.Join(work, "known_hosts")
	if err = os.WriteFile(hosts, []byte(alias+" "+sshclient.KeyLine(key)+"\n"), 0600); err != nil {
		return "", err
	}
	args := append(sshclient.Options(keyFile, hosts, strings.Join(algorithms(key.Type()), ","), false),
		"-o", "HostName="+o.Host, "-o", "Port="+strconv.Itoa(o.Port), "-o", "User="+o.User, "-o", "HostKeyAlias="+alias, "-b", "-", "--", alias)
	out, problem, err := command.Exchange(limit, []byte(commands), maxListing, "/usr/bin/sftp", args...)
	if err != nil {
		return "", refused(problem, err)
	}
	return string(out), nil
}

// configured returns settings with a server.
func configured() (Stored, error) {
	s, err := Load()
	if err == nil && s.Host == "" {
		err = errNoServer
	}
	if err == nil {
		err = s.check()
	}
	return s, err
}

// Test logs in to the server and writes and removes a small file.
func Test() (gatectl.Text, error) {
	s, err := configured()
	if err != nil {
		return gatectl.Text{}, err
	}
	return test(s)
}

func test(s Stored) (gatectl.Text, error) {
	name, err := ownName(time.Now())
	if err != nil {
		return gatectl.Text{}, err
	}
	probe := ".gateos-test-" + strings.TrimSuffix(name, ".gbk")
	out, err := sftp(s.Offsite, shortLimit, batch(s.Offsite, "put "+keyFile+".pub "+probe, "-rm "+probe, "-ls -1"))
	if err != nil {
		return gatectl.Text{}, err
	}
	return gatectl.Textf("the connection to %s works, backups of this system on the server: %d", s.Host, len(own(name, out))), nil
}

func ownName(at time.Time) (string, error) {
	host, err := os.Hostname()
	if err != nil {
		return "", err
	}
	return FileName(host, at)
}

// Due reports whether cron(8) has to make a backup now.
func Due() (bool, error) {
	s, err := Load()
	if err != nil || !s.Enabled {
		return false, err
	}
	r, err := readRun()
	return r.due(time.Now(), s.Hour), err
}

// Transfer makes a backup with create and stores it on the server. The
// connection is tested before, since create stops the product for a moment.
func Transfer(create func(file string, to sysbackup.Recipient) error) (err error) {
	s, err := configured()
	if err != nil {
		return err
	}
	if s.Recipient == nil {
		return errNoPassphrase
	}
	r, err := readRun()
	if err != nil {
		return err
	}
	now := time.Now()
	if r.Started.Before(slot(now, s.Hour)) {
		r.Attempts = 0
	}
	r.Attempts++
	r.State, r.Started, r.Finished, r.Error = gatectl.RunRunning, now, time.Time{}, gatectl.Text{}
	if err = change.WriteJSON(stateFile, r); err != nil {
		return err
	}
	stored := false
	defer func() {
		r.State, r.Finished = gatectl.RunDone, time.Now()
		if stored {
			r.Success = now
			syslog.Logf("backup %s stored on %s", r.File, s.Host)
		}
		if err != nil {
			r.State, r.Error = gatectl.RunFailed, gatectl.TextOf(err)
			syslog.Warnf("backup on %s failed: %v", s.Host, err)
		}
		// The settings may have been changed meanwhile.
		if current, e := readRun(); e == nil {
			r.Since = current.Since
		}
		err = errors.Join(err, change.WriteJSON(stateFile, r))
	}()
	if _, err = test(s); err != nil {
		return err
	}
	name, err := ownName(now)
	if err != nil {
		return err
	}
	if err = os.RemoveAll(Dir); err != nil { // left by an interrupted run
		return err
	}
	if err = os.Mkdir(Dir, 0700); err != nil {
		return err
	}
	defer os.RemoveAll(Dir)
	file := filepath.Join(Dir, name)
	if err = create(file, *s.Recipient); err != nil {
		return err
	}
	info, err := os.Stat(file)
	if err != nil {
		return err
	}
	out, err := sftp(s.Offsite, transferLimit, batch(s.Offsite, "-rm "+partial(ownPattern(name)), "put "+file+" "+partial(name), "rename "+partial(name)+" "+name, "ls -ln "+name))
	if err != nil {
		return err
	}
	if size, err := sizeOf(out, name); err != nil {
		return err
	} else if size != info.Size() {
		return gatectl.Errorf("the server has stored %d of %d bytes", size, info.Size())
	}
	r.File, r.Size, stored = name, info.Size(), true
	return prune(s, name)
}

// prune removes the backups of this system that are too many.
func prune(s Stored, name string) error {
	if s.Keep == 0 {
		return nil
	}
	out, err := sftp(s.Offsite, shortLimit, batch(s.Offsite, "ls -1"))
	if err == nil {
		var lines []string
		for _, old := range surplus(own(name, out), name, s.Keep) {
			lines = append(lines, "rm "+old)
		}
		if len(lines) > 0 {
			_, err = sftp(s.Offsite, 10*time.Minute, batch(s.Offsite, lines...))
		}
	}
	if err != nil {
		return gatectl.Errorf("the backup is stored, but earlier ones could not be deleted: %w", err)
	}
	return nil
}

// Problem returns what needs attention, empty without a problem.
func Problem(now time.Time) (gatectl.Text, error) {
	s, err := Load()
	if err != nil {
		return gatectl.Text{}, err
	}
	r, err := readRun()
	return r.problem(s.Offsite, now), err
}

// Broken marks a run that ended without a result.
func Broken() error {
	r, err := readRun()
	if err != nil || r.State != gatectl.RunRunning {
		return err
	}
	r.State, r.Error, r.Finished = gatectl.RunFailed, gatectl.Textf("ended unexpectedly, check the log"), time.Now()
	return change.WriteJSON(stateFile, r)
}
