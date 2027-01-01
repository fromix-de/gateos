// Package watch looks for states of the system that need attention: a full
// file system, a stopped service, an interface without a link. cron(8) runs
// it every minute. It writes the beginning and the end of an alarm to the
// system log; the web interface of the product asks for the alarms and sends
// e-mails. Without a running product the mail goes to root.
package watch

import (
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/fromix-de/libgate/alarm"
	"github.com/fromix-de/libgate/gatectl"
)

// Kinds of the events in the product.
const (
	system  = "system"
	logHost = "log_host"
)

const (
	// full is the use of a file system in percent that is an alarm.
	full = 90
	// clockDelay is how long the clock may be without a time server, for
	// example after the start.
	clockDelay = 30 * time.Minute
	// portDelay is how long a network card may be out of its link aggregation.
	portDelay = 2 * time.Minute
	// late is the age of the last run that is an alarm itself.
	late = 5 * time.Minute
)

// record is the state between two runs.
type record struct {
	Run  time.Time  `json:"run"`
	List alarm.List `json:"alarms"`
}

func found(kind, key string, delay time.Duration, text gatectl.Text) alarm.Alarm {
	detail, _ := json.Marshal(text) // a Text always has a JSON form
	return alarm.Alarm{Event: kind, Key: key, Detail: string(detail), Delay: delay}
}

// TextOf returns the text of an alarm.
func TextOf(a alarm.Alarm) gatectl.Text {
	var t gatectl.Text
	if json.Unmarshal([]byte(a.Detail), &t) != nil {
		return gatectl.Plain(a.Detail)
	}
	return t
}

// present lists the states that need attention.
func present(s gatectl.SystemInfo, interfaces []gatectl.Interface) []alarm.Alarm {
	var out []alarm.Alarm
	add := func(key string, delay time.Duration, text gatectl.Text) {
		out = append(out, found(system, key, delay, text))
	}
	for _, d := range s.Disks {
		if n, err := strconv.Atoi(strings.TrimSuffix(d.Capacity, "%")); err == nil && n >= full {
			add("disk "+d.Mount, 0, gatectl.Textf("file system %s is %s full", d.Mount, d.Capacity))
		}
	}
	for _, v := range s.Services {
		if !v.Running {
			add(serviceKey(v.Name), 0, gatectl.Textf("service %s is not running", v.Name))
		}
	}
	if s.Filter != nil && !s.Filter.Active() {
		add("pf", 0, gatectl.Textf("the packet filter is not active"))
	}
	if strings.Contains(s.NTPStatus, "unsynced") {
		add("clock", clockDelay, gatectl.Textf("the clock does not follow a time server"))
	}
	for _, i := range interfaces {
		if len(i.Roles) > 0 && i.Link != "" && i.Link != "active" {
			add("link "+i.Name, 0, gatectl.Textf("interface %s (%s) has no link: %s", i.Name, strings.Join(i.Roles, ", "), i.Link))
		}
		// The others carry the traffic, but nothing replaces them. After the
		// start LACP needs up to a minute with the switch.
		if len(i.PortsDown) > 0 {
			add("ports "+i.Name, portDelay, gatectl.Textf("link aggregation %s works without %s, check the cable and LACP on the switch", i.Name, strings.Join(i.PortsDown, ", ")))
		}
	}
	if l := s.LogLink; l != nil && l.State == gatectl.LogFailed {
		text := gatectl.Textf("log host %s is not connected", s.LogHost)
		if !l.Detail.IsZero() {
			text = gatectl.JoinText(": ", text, l.Detail)
		}
		out = append(out, found(logHost, "", 0, text))
	}
	return out
}

func serviceKey(name string) string { return "service " + name }

// failed is the alarm for a state that cannot be read.
func failed(reasons []gatectl.Text) alarm.Alarm {
	return found(system, "check", 10*time.Minute, gatectl.Textf("the system cannot be checked completely: %s", gatectl.JoinText("; ", reasons...)))
}

// alarms returns the alarms that lasted until the last run at the time now.
func (r record) alarms(now time.Time) []alarm.Item {
	if now.Sub(r.Run) > late {
		a := found(system, "watch", 0, gatectl.Textf("the watch of the system does not run; is cron running?"))
		return []alarm.Item{{Alarm: a, Since: r.Run, Last: now, Raised: true}}
	}
	return slices.DeleteFunc(r.List.Raised(), func(i alarm.Item) bool { return i.Last.Before(r.Run) })
}

// message is the mail to root.
func message(begun, ended []alarm.Item) (subject, body string) {
	subject = "problem"
	if len(begun) == 0 {
		subject = "problem solved"
	}
	var b strings.Builder
	for _, i := range begun {
		b.WriteString("- " + TextOf(i.Alarm).String() + "\n")
	}
	for _, i := range ended {
		b.WriteString("- solved: " + TextOf(i.Alarm).String() + "\n")
	}
	b.WriteString("\nSee \"gatectl show alarms\" and \"gatectl show system\".\n")
	return subject, b.String()
}
