//go:build !openbsd

package console

import (
	"time"

	"github.com/fromix-de/libgate/gatectl"
)

// NewSession is available on OpenBSD only.
func NewSession(time.Time) (string, error) {
	return "", gatectl.Errorf("available on a gateOS system only")
}

// Local reports whether the command runs on the local console.
func Local() bool { return false }
