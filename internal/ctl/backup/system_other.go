//go:build !openbsd

package backup

import "github.com/fromix-de/libgate/gatectl"

func systemCommand([]string, bool) error {
	return gatectl.Errorf("backups are created and restored on a gateOS system only; verify works on any system")
}

var errAppliance = gatectl.Errorf("a backup for download is available on a gateOS system only")

// WebState is available on OpenBSD only.
func WebState() gatectl.Backup { return gatectl.Backup{} }

// StartWeb is available on OpenBSD only.
func StartWeb([]byte) error { return errAppliance }

// DeleteExport is available on OpenBSD only.
func DeleteExport(string) error { return errAppliance }

// Offsite is available on OpenBSD only.
func Offsite(string) error { return errAppliance }

// StartOffsite is available on OpenBSD only.
func StartOffsite() error { return errAppliance }

// OffsiteState is known on OpenBSD only.
func OffsiteState() (*gatectl.Offsite, error) { return nil, errAppliance }

// Worker is available on OpenBSD only.
func Worker(string) error { return errAppliance }
