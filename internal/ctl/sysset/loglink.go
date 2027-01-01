package sysset

import (
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/fromix-de/libgate/gatectl"
)

// logStart is how long syslogd may take after its start to report a server
// that does not answer.
const logStart = 2 * time.Minute

// minHandshake is the least number of reads and writes of a finished TLS
// handshake: ClientHello, two reads for each of two records of the server and
// the answer. A server that accepts the connection without speaking TLS
// leaves syslogd at two; it waits then without a message.
const minHandshake = 6

// logSocket is a connection of syslogd to the log host.
type logSocket struct {
	local     string // address:port
	transfers int    // reads and writes
}

// logSockets returns the connections of syslogd to host:port in the output
// of fstat -s. For a name every address counts.
func logSockets(fstat, host string, port int) []logSocket {
	var out []logSocket
	for _, line := range lines(fstat) {
		left, right, ok := strings.Cut(line, " --> ")
		if !ok || !strings.Contains(left, " internet stream tcp ") && !strings.Contains(left, " internet6 stream tcp ") {
			continue
		}
		f, r := strings.Fields(left), strings.Fields(right)
		if len(r) != 3 {
			continue
		}
		n, err := strconv.Atoi(r[1])
		at, p, err2 := net.SplitHostPort(r[0])
		if err == nil && err2 == nil && p == strconv.Itoa(port) && (at == host || !isAddress(host)) {
			out = append(out, logSocket{f[len(f)-1], n})
		}
	}
	return out
}

// established returns the connections that netstat(1) shows as complete.
func established(netstat string, sockets []logSocket) []logSocket {
	var out []logSocket
	for _, line := range lines(netstat) {
		f := strings.Fields(line)
		if len(f) != 6 || f[5] != "ESTABLISHED" {
			continue
		}
		at, port, ok := cutLast(f[3], ".")
		i := slices.IndexFunc(sockets, func(s logSocket) bool { return s.local == net.JoinHostPort(at, port) })
		if ok && i >= 0 {
			out = append(out, sockets[i])
		}
	}
	return out
}

func isAddress(s string) bool {
	_, err := netip.ParseAddr(s)
	return err == nil
}

func cutLast(s, sep string) (before, after string, ok bool) {
	i := strings.LastIndex(s, sep)
	if i < 0 {
		return s, "", false
	}
	return s[:i], s[i+len(sep):], true
}

// logFailure reads from the messages of syslogd in /var/log/messages when it
// was started last and what it reported since about the log host target.
func logFailure(messages, target string, now time.Time) (started time.Time, reason string) {
	for _, line := range lines(messages) {
		head, text, ok := strings.Cut(line, "]: ")
		if !ok || !strings.Contains(head, " syslogd[") {
			continue
		}
		if text == "start" {
			reason, started = "", time.Time{}
			if len(head) > 15 {
				if at, err := time.ParseInLocation("2006 Jan _2 15:04:05", fmt.Sprint(now.Year(), " ", head[:15]), now.Location()); err == nil {
					started = at
				}
			}
			continue
		}
		before, after, ok := strings.Cut(text, `"`+target+`"`)
		if !ok {
			continue
		}
		reason = strings.TrimPrefix(strings.TrimLeft(after, ": "), "connection error: ")
		if reason == "" {
			reason = strings.TrimSpace(before)
		}
	}
	return started, reason
}

// logTargetName is the target as syslog.conf(5) and syslogd name it.
func logTargetName(host string, port int, proto string) string {
	version := "4"
	if a, err := netip.ParseAddr(host); err == nil && a.Is6() {
		version = "6"
	}
	return "@" + proto + version + "://" + net.JoinHostPort(host, strconv.Itoa(port))
}

// logState judges a target without a complete connection; silent is set when
// the server accepted it but has not finished the TLS handshake.
func logState(messages, target string, silent bool, now time.Time) *gatectl.LogLink {
	started, reason := logFailure(messages, target, now)
	if silent {
		reason = ""
	}
	age := now.Sub(started)
	if reason == "" && age >= 0 && age < logStart {
		return &gatectl.LogLink{State: gatectl.LogWaiting}
	}
	detail := gatectl.Plain(reason)
	if silent {
		detail = gatectl.Textf("TLS handshake not completed: the server accepts the connection but does not answer with TLS")
	}
	return &gatectl.LogLink{State: gatectl.LogFailed, Detail: detail}
}
