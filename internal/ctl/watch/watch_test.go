package watch

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fromix-de/libgate/alarm"
	"github.com/fromix-de/libgate/gatectl"
)

func TestPresent(t *testing.T) {
	good := gatectl.SystemInfo{
		Disks:     []gatectl.Disk{{Mount: "/", Capacity: "89%"}},
		Services:  []gatectl.Service{{Name: "sshd", Running: true}},
		Filter:    &gatectl.Filter{Enabled: true, Rules: 3},
		NTPStatus: "4/4 peers valid, clock synced, stratum 3",
		LogHost:   "192.0.2.9", LogLink: &gatectl.LogLink{State: gatectl.LogWaiting},
	}
	cards := []gatectl.Interface{{Name: "em0", Roles: []string{"MGMT"}, Link: "active"}, {Name: "em1", Link: "no carrier"}, {Name: "vlan5", Roles: []string{"INT"}}}
	if list := present(good, cards); len(list) != 0 {
		t.Errorf("alarms of a good system: %+v", list)
	}
	bad := gatectl.SystemInfo{
		Disks:     []gatectl.Disk{{Mount: "/var", Capacity: "90%"}},
		Services:  []gatectl.Service{{Name: "squid"}},
		Filter:    &gatectl.Filter{Enabled: true},
		NTPStatus: "0/4 peers valid, clock unsynced",
		LogHost:   "192.0.2.9", LogLink: &gatectl.LogLink{State: gatectl.LogFailed, Detail: gatectl.Plain("refused")},
	}
	var keys, texts []string
	for _, a := range present(bad, []gatectl.Interface{{Name: "em0", Roles: []string{"MGMT"}, Link: "no carrier"}}) {
		keys, texts = append(keys, a.Event+":"+a.Key), append(texts, TextOf(a).In("de"))
	}
	if got := strings.Join(keys, ","); got != "system:disk /var,system:service squid,system:pf,system:clock,system:link em0,log_host:" {
		t.Errorf("keys %s", got)
	}
	if !slices.Contains(texts, "Dateisystem /var ist zu 90% belegt") || !strings.HasSuffix(texts[5], ": refused") {
		t.Errorf("texts %q", texts)
	}
}

func TestAlarms(t *testing.T) {
	now := time.Now()
	r := record{Run: now, List: alarm.List{
		{Alarm: alarm.Alarm{Key: "present"}, Last: now, Raised: true},
		{Alarm: alarm.Alarm{Key: "waiting"}, Last: now},
		{Alarm: alarm.Alarm{Key: "gone"}, Last: now.Add(-time.Minute), Raised: true}}}
	if list := r.alarms(now.Add(time.Minute)); len(list) != 1 || list[0].Key != "present" {
		t.Errorf("alarms %+v", list)
	}
	if list := r.alarms(now.Add(time.Hour)); len(list) != 1 || list[0].Key != "watch" {
		t.Errorf("without a run: %+v", list)
	}
}
