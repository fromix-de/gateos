package sysset

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fromix-de/libgate/gatectl"
)

const fstatOut = `USER     CMD          PID   FD MOUNT        INUM  MODE         R/W    SZ|DV    XFERS   KBYTES
_syslogd syslogd    13855    3* internet stream tcp 0xffff800000e585c0 192.0.2.1:20614 --> 192.0.2.9:6514	      18        3
_syslogd syslogd    13855    4* internet dgram udp *:514
_syslogd syslogd    13855    5* internet stream tcp 0xffff800000e585c1 192.0.2.1:20615 --> 192.0.2.8:514	       2        0
`

func TestLogSockets(t *testing.T) {
	if got := logSockets(fstatOut, "192.0.2.9", 6514); !slices.Equal(got, []logSocket{{"192.0.2.1:20614", 18}}) {
		t.Error(got)
	}
	if got := logSockets(fstatOut, "log.example.org", 514); !slices.Equal(got, []logSocket{{"192.0.2.1:20615", 2}}) {
		t.Error(got)
	}
	if got := logSockets(fstatOut, "192.0.2.7", 6514); got != nil {
		t.Error(got)
	}
	netstat := "Active Internet connections (including servers)\n" +
		"tcp          0      0  192.0.2.1.20614        192.0.2.9.6514         ESTABLISHED\n" +
		"tcp          0      0  192.0.2.1.20615        192.0.2.8.514          SYN_SENT\n" +
		"tcp6         0      0  2001:db8::1.28757      2001:db8::5.6514       ESTABLISHED\n"
	if got := established(netstat, []logSocket{{"192.0.2.1:20614", 18}, {"192.0.2.1:20615", 2}}); !slices.Equal(got, []logSocket{{"192.0.2.1:20614", 18}}) {
		t.Error(got)
	}
}

// TestLogSocketsIPv6: a loghost with an IPv6 address counts as connected.
func TestLogSocketsIPv6(t *testing.T) {
	const fstat = "_syslogd syslogd    13855    3* internet6 stream tcp 0xffff800000e585c0 [2001:db8::1]:28757 --> [2001:db8::5]:6514	      18        3\n"
	want := []logSocket{{"[2001:db8::1]:28757", 18}}
	got := logSockets(fstat, "2001:db8::5", 6514)
	if !slices.Equal(got, want) {
		t.Fatal(got)
	}
	netstat := "tcp6         0      0  2001:db8::1.28757      2001:db8::5.6514       ESTABLISHED\n"
	if got = established(netstat, got); !slices.Equal(got, want) {
		t.Error(got)
	}
	if got = established(strings.Replace(netstat, "ESTABLISHED", "SYN_SENT", 1), want); got != nil {
		t.Error(got)
	}
}

func TestLogState(t *testing.T) {
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	target := logTargetName("192.0.2.9", 6514, "tls")
	old := "Dec 23 09:00:00 gate syslogd[1]: start\n" +
		"Dec 23 09:00:01 gate syslogd[1]: loghost \"@tls4://192.0.2.9:6514\" connection error: certificate verification failed: unable to get local issuer certificate\n"
	for name, c := range map[string]struct {
		messages, state, detail string
	}{
		"reason":        {old, gatectl.LogFailed, "certificate verification failed: unable to get local issuer certificate"},
		"closed":        {old + "Dec 23 11:59:00 gate syslogd[1]: loghost \"@tls4://192.0.2.9:6514\" connection close\n", gatectl.LogFailed, "connection close"},
		"other target":  {"Dec 23 09:00:01 gate syslogd[1]: loghost \"@tls4://192.0.2.8:6514\" connection error: x\n", gatectl.LogFailed, ""},
		"just started":  {old + "Dec 23 11:59:30 gate syslogd[2]: start\n", gatectl.LogWaiting, ""},
		"started long":  {"Dec 23 09:00:00 gate syslogd[1]: start\n", gatectl.LogFailed, ""},
		"other program": {"Dec 23 11:59:59 gate su[1]: start\n", gatectl.LogFailed, ""},
		"refused by pf": {"Dec 23 09:00:00 gate syslogd[1]: connect \"@tls4://192.0.2.9:6514\": Permission denied\n", gatectl.LogFailed, "Permission denied"},
		"name":          {"Dec 23 09:00:00 gate syslogd[1]: bad hostname \"@tls4://192.0.2.9:6514\"\n", gatectl.LogFailed, "bad hostname"},
	} {
		if got := logState(c.messages, target, false, now); got.State != c.state || got.Detail.String() != c.detail {
			t.Errorf("%s: %+v", name, got)
		}
	}
	// A server without TLS: the last message does not name the cause.
	if got := logState(old, target, true, now); got.State != gatectl.LogFailed || !strings.Contains(got.Detail.String(), "TLS handshake") {
		t.Errorf("silent: %+v", got)
	}
	if got := logState("Dec 23 11:59:59 gate syslogd[1]: start\n", target, true, now); got.State != gatectl.LogWaiting {
		t.Errorf("handshake just begun: %+v", got)
	}
}
