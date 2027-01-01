package netcfg

import "github.com/fromix-de/libgate/gatectl"

// Planned describes changes that were checked but not written.
type Planned struct {
	Summary gatectl.Text
	Confirm bool // the change needs a confirmation from a new session
	Files   []FileText
}

// FileText is a file before and after a change, "" for a missing one.
type FileText struct{ Path, Before, After string }
