//go:build !openbsd

package watch

import (
	"github.com/fromix-de/libgate/alarm"
	"github.com/fromix-de/libgate/gatectl"
)

// Run is available on OpenBSD only.
func Run() error { return gatectl.Errorf("available on a gateOS system only") }

// Alarms is available on OpenBSD only.
func Alarms() ([]alarm.Item, error) { return nil, Run() }
