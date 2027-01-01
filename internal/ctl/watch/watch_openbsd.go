package watch

import (
	"context"
	"errors"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/fromix-de/gateos/internal/change"
	"github.com/fromix-de/gateos/internal/command"
	"github.com/fromix-de/gateos/internal/ctl/maintenance"
	"github.com/fromix-de/gateos/internal/ctl/netcfg"
	"github.com/fromix-de/gateos/internal/ctl/offsite"
	"github.com/fromix-de/gateos/internal/ctl/syslog"
	"github.com/fromix-de/gateos/internal/ctl/sysset"
	"github.com/fromix-de/gateos/internal/profile"
	"github.com/fromix-de/libgate/alarm"
	"github.com/fromix-de/libgate/gatectl"
)

const file = change.Dir + "/watch.json"

// Run checks the system once and reports what changed. During an update or
// a restore, which stop services, it does nothing.
func Run() error {
	if maintenance.Check() != nil {
		return nil
	}
	var r record
	if err := change.ReadJSON(file, &r); err != nil {
		// A damaged record only loses what was reported.
		syslog.Logf("%v", err)
		r = record{}
	}
	now := time.Now()
	info := sysset.Info(sysset.DetailWatch)
	state, err := netcfg.State()
	if err != nil {
		info.Errors = append(info.Errors, gatectl.TextOf(err))
	}
	list := present(info, state.Interfaces)
	if problem, err := offsite.Problem(now); err != nil {
		info.Errors = append(info.Errors, gatectl.TextOf(err))
	} else if !problem.IsZero() {
		list = append(list, found(system, "backup", 0, problem))
	}
	if len(info.Errors) > 0 {
		list = append(list, failed(info.Errors))
	}
	begun, ended := r.List.Update(list, len(info.Errors) == 0, now)
	r.Run = now
	if err = change.WriteJSON(file, r); err != nil {
		// The mail of the next runs would repeat itself.
		syslog.Warnf("%s: %v", file, err)
		return err
	}
	for _, i := range begun {
		syslog.Warnf("alarm: %s", TextOf(i.Alarm))
	}
	for _, i := range ended {
		syslog.Logf("alarm ended: %s", TextOf(i.Alarm))
	}
	if len(begun)+len(ended) == 0 {
		return nil
	}
	p, err := profile.Installed()
	if err == nil && p.HasProduct() && !slices.ContainsFunc(list, func(a alarm.Alarm) bool { return a.Event == system && a.Key == serviceKey(p.Name) }) &&
		!slices.ContainsFunc(ended, func(i alarm.Item) bool { return i.Event == system && i.Key == serviceKey(p.Name) }) {
		return nil // the product sends the e-mail
	}
	return errors.Join(err, mail(message(begun, ended)))
}

func mail(subject, body string) error {
	host, _ := os.Hostname()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	c := command.New(ctx, "/usr/bin/mail", "-s", host+": "+subject, "root")
	c.Stdin = strings.NewReader(body)
	out, err := c.CombinedOutput()
	if err != nil {
		syslog.Warnf("mail to root failed: %v %.200q", err, out)
	}
	return err
}

// Alarms returns the present alarms. Before the first run there are none.
func Alarms() ([]alarm.Item, error) {
	var r record
	if err := change.ReadJSON(file, &r); err != nil || r.Run.IsZero() || maintenance.Check() != nil {
		return nil, err
	}
	return r.alarms(time.Now()), nil
}
