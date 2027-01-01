//go:build !openbsd

package update

import (
	"github.com/fromix-de/gateos/internal/ctl/console"
	"github.com/fromix-de/libgate/gatectl"
)

var errOpenBSD = gatectl.Errorf("available on a gateOS system only")

// Run is available on OpenBSD only.
func Run([]string, bool, bool) error { return errOpenBSD }

// Worker is available on OpenBSD only.
func Worker() error { return errOpenBSD }

// Installed is available on OpenBSD only.
func Installed() []console.Section { return nil }

// Bill is available on OpenBSD only.
func Bill() (string, error) { return "", errOpenBSD }

// WebState is available on OpenBSD only.
func WebState() *gatectl.UpdateState { return &gatectl.UpdateState{} }

// PrepareImport is available on OpenBSD only.
func PrepareImport() error { return errOpenBSD }

// WebDiscard is available on OpenBSD only.
func WebDiscard() error { return errOpenBSD }

// WebCheck is available on OpenBSD only.
func WebCheck() (*gatectl.UpdateState, error) { return nil, errOpenBSD }

// WebSearch is available on OpenBSD only.
func WebSearch(gatectl.UpdateRequest) error { return errOpenBSD }

// WebFetch is available on OpenBSD only.
func WebFetch(gatectl.UpdateRequest) error { return errOpenBSD }

// WebTest is available on OpenBSD only.
func WebTest(gatectl.UpdateRequest) (gatectl.Text, error) { return gatectl.Text{}, errOpenBSD }

// WebStart is available on OpenBSD only.
func WebStart() error { return errOpenBSD }

// WebRestore is available on OpenBSD only.
func WebRestore() error { return errOpenBSD }

// WebLatest is available on OpenBSD only.
func WebLatest(gatectl.UpdateRequest) (*gatectl.UpdateLatest, error) { return nil, errOpenBSD }
