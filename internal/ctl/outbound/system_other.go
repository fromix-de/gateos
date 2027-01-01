//go:build !openbsd

package outbound

import "github.com/fromix-de/libgate/gatectl"

var errSystem = gatectl.Errorf("available on a gateOS system only")

// Sync is available on OpenBSD only.
func Sync() error { return errSystem }

// Reload is available on OpenBSD only.
func Reload() error { return errSystem }

// Set is available on OpenBSD only.
func Set(gatectl.Outbound, string) error { return errSystem }

// State is available on OpenBSD only.
func State() ([]gatectl.OutboundService, error) { return nil, errSystem }
