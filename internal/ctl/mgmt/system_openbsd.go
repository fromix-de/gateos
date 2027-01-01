//go:build openbsd

package mgmt

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/fromix-de/gateos/internal/change"
	"github.com/fromix-de/gateos/internal/command"
	"github.com/fromix-de/gateos/internal/ctl/console"
	"github.com/fromix-de/gateos/internal/ctl/syslog"
	"github.com/fromix-de/gateos/internal/profile"
	"github.com/fromix-de/libgate/gatectl"
)

// A change of the management access is loaded by a detached worker, which
// does not depend on the session that started it. The files are written only
// after the confirmation from a permitted source; otherwise the worker loads
// the previous rules again. Until then the files stay as they are, so that a
// restart also takes the change back.

const (
	binary      = "/usr/local/sbin/gatectl"
	pendingDir  = "/etc/.gateos-management.pending"
	stateFile   = change.Dir + "/access-pending.json"
	answerFile  = change.Dir + "/access-pending.answer"
	logFile     = change.Dir + "/access.log"
	stagingTime = 30 * time.Second // checks and activation before the time to confirm
	cancelWord  = "cancel "        // before the token in answerFile
)

var errRoot = gatectl.Errorf("only root may do this")

// read returns the profile and both files.
func read() (profile.Profile, change.Snapshot, error) {
	p, err := profile.Installed()
	if err != nil {
		return p, change.Snapshot{}, err
	}
	s, err := change.Read(mainPF, p.PFFile())
	return p, s, err
}

// Access reads the allowed sources of the management access and the clients.
func Access() gatectl.Access {
	var a gatectl.Access
	p, base, err := read()
	if err != nil {
		a.Error = gatectl.TextOf(err)
		return a
	}
	values := map[string]string{}
	if _, _, err = match(p, base, values); err != nil {
		a.Error = gatectl.Textf("the rules differ from the template of gateOS, the sources can only be changed in the files: %w", err)
		return a
	}
	a.Interface, a.Revision = values["@MGMT_IF@"], base.Revision
	a.Sources = strings.Split(values[keyManagement], ", ")
	if key := p.ClientsKey(); key != "" {
		a.Clients = strings.Split(values[key], ", ")
		a.ClientsAddress, a.ClientsPort = serviceAddress(values["@INT_SERVICE@"], addressesOf), p.ClientsPort()
	}
	a.Pending = Pending()
	return a
}

func addressesOf(name string) ([]net.Addr, error) {
	i, err := net.InterfaceByName(name)
	if err != nil {
		return nil, err
	}
	return i.Addrs()
}

// SetClients replaces the client sources of the product. Its rule does not
// carry the management access, so the change needs no confirmation.
func SetClients(list, revision, actor string) error {
	if os.Geteuid() != 0 {
		return errRoot
	}
	if Pending() != nil {
		return errOpen
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	err := withSystem(false, func(s pfSystem) error {
		return s.apply(ctx, s.profile.ClientsKey(), list, revision, func(context.Context) error { return nil })
	})
	if err == nil {
		syslog.Logf("%s: client sources set to %s", actor, list)
	}
	return err
}

// SetSources replaces the list of sources of the management access. The
// change must be confirmed from one of them.
func SetSources(list, revision, actor string) (*gatectl.Pending, error) {
	next, err := SourceList(list)
	if err != nil {
		return nil, err
	}
	return start(next, next, revision, actor, gatectl.Textf("management access from %s", next))
}

// record is the change waiting for confirmation.
type record struct {
	gatectl.Pending
	Proof    string `json:"proof"` // sources that may confirm, "a, b"
	List     string `json:"list"`  // complete new list
	Revision string `json:"revision"`
}

var errOpen = gatectl.Errorf("a change of the management access is waiting for confirmation")

// Pending returns the change waiting for confirmation.
func Pending() *gatectl.Pending {
	if rec := readRecord(); rec != nil {
		return &rec.Pending
	}
	return nil
}

func readRecord() *record {
	var rec record
	if change.ReadJSON(stateFile, &rec) != nil || time.Now().After(rec.Deadline) {
		return nil
	}
	return &rec
}

func (r *record) write() error { return change.WriteJSON(stateFile, r) }

// start runs the worker and returns once the new rules are active.
func start(list, proof, revision, actor string, summary gatectl.Text) (*gatectl.Pending, error) {
	if os.Geteuid() != 0 {
		return nil, errRoot
	}
	// Until the rules are active, no other change may replace the record.
	held, err := change.LockFile(change.Dir+"/access.lock", 0, errOpen)
	if err != nil {
		return nil, err
	}
	defer held.Close()
	if Pending() != nil {
		return nil, errOpen
	}
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return nil, err
	}
	rec := &record{Token: hex.EncodeToString(raw[:]), Summary: summary,
		Deadline: time.Now().Add(stagingTime + gatectl.ConfirmWindow), Proof: proof, List: list, Revision: revision}
	_ = os.Remove(answerFile)
	if err := rec.write(); err != nil {
		return nil, err
	}
	ready, signal, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	defer ready.Close()
	log, err := os.OpenFile(logFile, os.O_CREATE|os.O_TRUNC|os.O_RDWR, 0600)
	if err != nil {
		signal.Close()
		return nil, err
	}
	defer log.Close()
	cmd := command.Detached(binary, "_access", rec.Token)
	cmd.ExtraFiles = []*os.File{signal}
	cmd.Stdout, cmd.Stderr = log, log
	err = cmd.Start()
	signal.Close()
	if err != nil {
		_ = os.Remove(stateFile)
		return nil, err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	var msg [1]byte
	if _, err = io.ReadFull(ready, msg[:]); err == nil && msg[0] == 1 {
		if p := Pending(); p != nil {
			syslog.Logf("%s: %s, to be confirmed until %s", actor, summary, p.Deadline.Format("15:04:05"))
			return p, nil
		}
	}
	<-done
	_ = os.Remove(stateFile)
	return nil, gatectl.Errorf("not activated: %w", reason())
}

// reason reads the error of the worker from its log; it is written as JSON,
// so that it can be translated.
func reason() gatectl.Text {
	var text gatectl.Text
	data, _ := os.ReadFile(logFile)
	if json.NewDecoder(bytes.NewReader(data)).Decode(&text) != nil {
		text = gatectl.Plain(strings.TrimSpace(string(data)))
	}
	return text
}

// Confirm keeps the new sources and returns once they are saved. The request
// must come from one of them: that proves the access through the new rules.
// An empty remote stands for the local console.
func Confirm(token, remote, actor string) error {
	rec := readRecord()
	if rec == nil || rec.Active.IsZero() || subtle.ConstantTimeCompare([]byte(token), []byte(rec.Token)) != 1 {
		return gatectl.Errorf("no such change is waiting for confirmation, or its time has run out")
	}
	if remote != "" && !contains(rec.Proof, remote) {
		return gatectl.Errorf("confirm from a new connection from %s; this request came from %s", rec.Proof, remote)
	}
	syslog.Logf("%s: %s confirmed", actor, rec.Summary)
	if err := change.WriteFile(answerFile, []byte(token), 0600); err != nil {
		return err
	}
	if !ended() {
		return gatectl.Errorf("the change is confirmed, but not saved yet, check %s", logFile)
	}
	// The worker writes the files only after its last checks.
	if a := Access(); !a.Error.IsZero() || strings.Join(a.Sources, ", ") != rec.List {
		return gatectl.Errorf("the change was not saved: %w", reason())
	}
	return nil
}

// ended waits until the worker has carried out an answer and removed its
// state file.
func ended() bool {
	for end := time.Now().Add(stagingTime); time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
		if _, err := os.Stat(stateFile); errors.Is(err, os.ErrNotExist) {
			return true
		}
	}
	return false
}

func contains(list, remote string) bool {
	addr, err := netip.ParseAddr(remote)
	if err != nil {
		return false
	}
	for item := range strings.SplitSeq(list, ", ") {
		if p, ok := network(item); ok && p.Contains(addr.Unmap()) {
			return true
		}
	}
	return false
}

// Rollback takes back an open or interrupted change at once. It reports
// whether there was one.
func Rollback(actor string) (gatectl.Text, bool, error) {
	if rec := readRecord(); rec != nil {
		syslog.Logf("%s: %s taken back before the deadline", actor, rec.Summary)
		if err := change.WriteFile(answerFile, []byte(cancelWord+rec.Token), 0600); err != nil {
			return gatectl.Text{}, true, err
		}
		if ended() {
			if _, err := os.Lstat(pendingDir); errors.Is(err, os.ErrNotExist) {
				return rec.Summary, true, nil
			}
		}
		return rec.Summary, true, gatectl.Errorf("the packet filter rules were not taken back, check %s", logFile)
	}
	if _, err := os.Lstat(pendingDir); errors.Is(err, os.ErrNotExist) {
		return gatectl.Text{}, false, nil
	}
	err := withSystem(true, func(s pfSystem) error { return s.recover() })
	if err == nil {
		syslog.Logf("%s: interrupted change of the packet filter sources taken back", actor)
	}
	return gatectl.Textf("interrupted change of the packet filter sources"), true, err
}

// Worker carries out the open change with the token; fd 3 reports the
// activation.
func Worker(token string) error {
	err := work(token)
	if err != nil {
		_ = json.NewEncoder(os.Stderr).Encode(gatectl.TextOf(err))
	}
	return err
}

func work(token string) error {
	rec := readRecord()
	signal := os.NewFile(3, "ready")
	if signal == nil || rec == nil || rec.Token != token {
		return gatectl.Errorf("only gatectl itself runs this command")
	}
	defer signal.Close()
	defer os.Remove(answerFile)
	defer os.Remove(stateFile)
	ctx, cancel := context.WithDeadline(context.Background(), rec.Deadline)
	defer cancel()
	err := withSystem(false, func(s pfSystem) error {
		return s.apply(ctx, keyManagement, rec.List, rec.Revision, func(ctx context.Context) error {
			// Only a session that begins after this moment proves the access.
			rec.Active = time.Now()
			rec.Deadline = rec.Active.Add(gatectl.ConfirmWindow)
			ctx, cancel := context.WithDeadline(ctx, rec.Deadline)
			defer cancel()
			if err := rec.write(); err != nil {
				return err
			}
			if _, err := signal.Write([]byte{1}); err != nil {
				return err
			}
			signal.Close()
			return answer(ctx, token)
		})
	})
	if err != nil {
		syslog.Logf("%s not kept: %v", rec.Summary, err)
		return err
	}
	syslog.Logf("%s saved", rec.Summary)
	return nil
}

// answer waits for the confirmation or the cancellation.
func answer(ctx context.Context, token string) error {
	tick := time.NewTicker(500 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return gatectl.Errorf("not confirmed in time")
		case <-tick.C:
			data, err := os.ReadFile(answerFile)
			switch {
			case err != nil:
			case subtle.ConstantTimeCompare(data, []byte(token)) == 1:
				return nil
			case string(data) == cancelWord+token:
				return gatectl.Errorf("taken back by the administrator")
			}
		}
	}
}

// withSystem locks the packet filter files, checks their owners and modes
// and runs a change of them.
func withSystem(recovery bool, run func(pfSystem) error) error {
	held, err := change.LockRules(0)
	if err != nil {
		return err
	}
	defer held.Close()
	// Its way back needs the packet filter files at the deadline.
	if _, err = os.Lstat(NetPending); !recovery && !os.IsNotExist(err) {
		return gatectl.Errorf("a network change is waiting for confirmation, confirm it first or wait until its time has run out")
	}
	p, err := profile.Installed()
	if err != nil {
		return err
	}
	webPF := p.PFFile()
	files := pfFiles{pendingDir, mainPF, webPF, p.Include()}
	paths := []string{"/etc", "/etc/pf.d", mainPF, webPF}
	if recovery {
		paths = append(paths, pendingDir)
		// An interruption while staging leaves an incomplete directory. The
		// system files are untouched until the plan is written.
		if _, err = os.Lstat(filepath.Join(pendingDir, "pending")); errors.Is(err, os.ErrNotExist) {
			return os.RemoveAll(pendingDir)
		}
		paths = append(paths, filepath.Join(pendingDir, "original"), filepath.Join(pendingDir, "candidate"))
	}
	for _, path := range paths {
		info, e := os.Lstat(path)
		if e != nil {
			return e
		}
		st := info.Sys().(*syscall.Stat_t)
		if st.Uid != 0 || st.Gid != 0 || info.Mode().Perm()&0022 != 0 || info.Mode()&os.ModeSymlink != 0 {
			return gatectl.Errorf("unsafe owner or mode of %s", path)
		}
		if path == mainPF || path == webPF {
			if !info.Mode().IsRegular() || st.Flags != 0 || (!recovery && st.Nlink != 1) || info.Mode() != 0600 && info.Mode() != 0644 {
				return gatectl.Errorf("%s has local file attributes, check it manually", path)
			}
		} else if !info.IsDir() {
			return gatectl.Errorf("%s is not a directory", path)
		}
	}
	return run(pfSystem{pfFiles: files, profile: p, validate: validatePF(p), load: loadPF, verify: verifyLive})
}

// Check checks a new list for the clients or the management access with
// pfctl(8) without writing anything.
func Check(clients bool, list, revision string) error {
	if os.Geteuid() != 0 {
		return errRoot
	}
	p, base, err := read()
	if err != nil {
		return err
	}
	if revision != base.Revision {
		return gatectl.Errorf("the packet filter files have changed since they were shown")
	}
	key := keyManagement
	if clients {
		key = p.ClientsKey()
	}
	next, err := propose(p, base, key, list)
	if err != nil {
		return err
	}
	dir, err := os.MkdirTemp("", "gatectl-access-")
	if err != nil {
		return err
	}
	return errors.Join(change.StagePair(dir, base, next, validatePF(p)), os.RemoveAll(dir))
}

// Boot takes back a change that a restart interrupted. The worker of an
// open one is gone, and the files were not written before its confirmation.
func Boot() error {
	for _, path := range []string{stateFile, answerFile} {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	_, _, err := Rollback("boot")
	return err
}

// UpdateTemplates lets the packet filter files follow the templates of this
// version of gatectl. A file with local changes stays; the new version is
// written next to it.
func UpdateTemplates(out io.Writer) error {
	if os.Geteuid() != 0 {
		return errRoot
	}
	if Pending() != nil {
		return errOpen
	}
	p, base, err := read()
	if err != nil {
		return err
	}
	webPF := p.PFFile()
	old := change.Snapshot{}
	for path, text := range map[string]*string{"/etc/gateos/templates" + mainPF: &old.Primary, p.PFTemplate(): &old.Related} {
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		*text = string(data)
	}
	next, local := migrate(p, base, old)
	reason := map[string]string{}
	for path, own := range local {
		reason[path] = "it has local changes"
		if !own {
			reason[path] = "it belongs to a file with local changes"
		}
	}
	for path, text := range map[string]string{mainPF: next.Primary, webPF: next.Related} {
		proposal := path + ".gateos-new"
		if reason[path] == "" {
			if err = os.Remove(proposal); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			continue
		}
		if err = change.WriteFile(proposal, []byte(text), 0600); err != nil {
			return err
		}
		console.Fdetail(out, "kept", path+", "+reason[path], "new version: "+proposal)
	}
	if len(local) > 0 || next.Primary == base.Primary && next.Related == base.Related {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	err = withSystem(false, func(s pfSystem) error {
		return s.replace(ctx, base.Revision, func(change.Snapshot) (change.Snapshot, error) { return next, nil },
			func(context.Context) error { return nil })
	})
	if err == nil {
		syslog.Logf("packet filter files follow the new templates of gateOS")
		console.Fdetail(out, "updated", mainPF, webPF)
	}
	return err
}
