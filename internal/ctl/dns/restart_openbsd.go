//go:build openbsd

package dns

import (
	"time"

	"github.com/fromix-de/gateos/internal/command"
	"github.com/fromix-de/gateos/internal/ctl/outbound"
)

// Restart lets the packet filter allow the servers of the installed file and
// restarts the resolver, unbound_0 or unbound_1, with it.
func Restart(name string) error {
	if err := outbound.Sync(); err != nil {
		return err
	}
	for _, verb := range []string{"restart", "check"} {
		if _, err := command.Run(30*time.Second, "/usr/sbin/rcctl", verb, name); err != nil {
			return err
		}
	}
	return nil
}
