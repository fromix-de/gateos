//go:build !openbsd

package startup

import "github.com/fromix-de/libgate/gatectl"

// Install is available on OpenBSD only.
func Install() error { return gatectl.Errorf("available on a gateOS system only") }

// Watch is available on OpenBSD only.
func Watch() error { return Install() }
