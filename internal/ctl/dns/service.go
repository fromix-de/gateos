// Package dns reads and edits the DNS servers of the local resolvers: that of
// the system (routing domain 0) and that of the services (routing domain 1).
package dns

import (
	"context"
	"os/exec"
	"strings"
	"time"

	"github.com/fromix-de/gateos/internal/change"
	"github.com/fromix-de/gateos/internal/command"
	"github.com/fromix-de/gateos/internal/profile"
	"github.com/fromix-de/libgate/gatectl"
)

const (
	// ServiceFile configures the resolver of the services (routing domain 1).
	ServiceFile = "/var/unbound/etc/unbound.1.conf"
	service     = ServiceFile
	resolv      = "/etc/resolv.conf"
)

func readState() (change.Snapshot, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	p, err := profile.Installed()
	if err != nil {
		return change.Snapshot{}, err
	}
	return inspect(service, resolv, p.DomainServices(), func(name, field string) (string, error) {
		cmd := command.New(ctx, "/usr/sbin/rcctl", "get", name, field)
		output, err := cmd.Output()
		if field == "status" {
			if err == nil {
				return "on", nil
			}
			if exit, ok := err.(*exec.ExitError); ok && exit.ExitCode() == 1 && ctx.Err() == nil && len(exit.Stderr) == 0 {
				return "off", nil
			}
		}
		return strings.TrimSpace(string(output)), err
	})
}

func inspect(servicePath, resolvPath string, services []string, get func(string, string) (string, error)) (change.Snapshot, error) {
	base, err := change.Read(servicePath, resolvPath)
	if err != nil {
		return change.Snapshot{}, err
	}
	if err := localOnly(base.Related); err != nil {
		return change.Snapshot{}, err
	}
	checks := [][3]string{
		{"resolvd", "status", "off"},
		{"unbound_1", "status", "on"},
		{"unbound_1", "flags", "-c " + service},
		{"unbound_1", "rtable", "1"},
	}
	for _, name := range services {
		checks = append(checks, [3]string{name, "rtable", "1"})
	}
	for _, q := range checks {
		output, err := get(q[0], q[1])
		if err != nil || output != q[2] {
			return change.Snapshot{}, gatectl.Errorf("check rcctl get %s %s, expected %q", q[0], q[1], q[2])
		}
	}
	return base, nil
}

// Servers returns the forwarders of the service resolver in file order, for
// gatectl web.
func Servers() ([]string, error) {
	base, err := readState()
	if err != nil {
		return nil, err
	}
	servers, err := parseProfile(base.Primary)
	if err != nil {
		return nil, gatectl.Errorf("%s: %w", service, err)
	}
	list := make([]string, len(servers))
	for i, s := range servers {
		list[i] = s.address
	}
	return list, nil
}
