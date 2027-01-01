//go:build !openbsd

package offsite

import (
	"time"

	"github.com/fromix-de/libgate/gatectl"
)

var errOpenBSD = gatectl.Errorf("available on a gateOS system only")

// State is known on OpenBSD only.
func State() (*gatectl.Offsite, error) { return nil, errOpenBSD }

// Problem is known on OpenBSD only.
func Problem(time.Time) (gatectl.Text, error) { return gatectl.Text{}, errOpenBSD }

// HostKey is available on OpenBSD only.
func HostKey(gatectl.Offsite) (key, fingerprint string, err error) { return "", "", errOpenBSD }

// Test is available on OpenBSD only.
func Test() (gatectl.Text, error) { return gatectl.Text{}, errOpenBSD }
