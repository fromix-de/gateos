package console

import (
	"bytes"
	"encoding/binary"
	"strings"
	"time"

	"github.com/fromix-de/libgate/gatectl"
)

// Session is the login session of a terminal.
type Session struct {
	Line   string // "ttyp0"
	Remote string // address of the client, "" on the local console
	Begin  time.Time
}

// recordSize is the size of struct utmp of OpenBSD: line, name, host and
// the time of the login.
const (
	lineSize   = 8
	nameSize   = 32
	hostSize   = 256
	recordSize = lineSize + nameSize + hostSize + 8
)

// sessionOf finds the login on a terminal in utmp(5). A terminal without a
// login, for example one of tmux(1), has no session.
func sessionOf(utmp []byte, line string) (Session, bool) {
	text := func(b []byte) string { return string(bytes.TrimRight(b, "\x00")) }
	for ; len(utmp) >= recordSize; utmp = utmp[recordSize:] {
		if text(utmp[:lineSize]) != line || text(utmp[lineSize:lineSize+nameSize]) == "" {
			continue
		}
		host := text(utmp[lineSize+nameSize : lineSize+nameSize+hostSize])
		begin := time.Unix(int64(binary.LittleEndian.Uint64(utmp[recordSize-8:])), 0)
		return Session{Line: line, Remote: host, Begin: begin}, true
	}
	return Session{}, false
}

// local reports whether a terminal is a console of the machine, which does
// not depend on the network: wscons(4), a serial port or /dev/console.
func local(line string) bool {
	return line == "console" || strings.HasPrefix(line, "ttyC") || strings.HasPrefix(line, "tty0")
}

// check returns the remote address of a session that may confirm a change
// that is active since the given time: one that began later, or the local
// console.
func check(utmp []byte, line string, active time.Time) (string, error) {
	if local(line) {
		return "", nil
	}
	if active.IsZero() {
		return "", gatectl.Errorf("the change is not active yet")
	}
	s, ok := sessionOf(utmp, line)
	if !ok {
		return "", gatectl.Errorf("open a new SSH session with a terminal and confirm there; this one cannot prove the access")
	}
	// utmp counts whole seconds.
	if s.Begin.Before(active.Truncate(time.Second).Add(time.Second)) {
		return "", gatectl.Errorf("open a new SSH session and confirm there; this one began before the change")
	}
	if s.Remote == "" {
		return "", gatectl.Errorf("open a new SSH session with a terminal and confirm there; this one cannot prove the access")
	}
	return s.Remote, nil
}
