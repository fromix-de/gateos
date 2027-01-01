//go:build !openbsd

package pair

import (
	"errors"
	"io"
	"time"

	"github.com/fromix-de/libgate/gatectl"
)

var errSystem = errors.New("available on a gateOS system only")

// Plan is available on OpenBSD only.
type Plan struct {
	Name, Address string
	Cards         []string
}

// PlanAdd is available on OpenBSD only.
func PlanAdd(string, string, []string) (*Plan, error) { return nil, errSystem }

// Add is available on OpenBSD only.
func Add(*Plan, string) (string, time.Time, error) { return "", time.Time{}, errSystem }

// CheckJoin is available on OpenBSD only.
func CheckJoin(string, string) (string, error) { return "", errSystem }

// Join is available on OpenBSD only.
func Join(string, string, string) error { return errSystem }

// Answer is available on OpenBSD only.
func Answer(string, io.Reader, io.Writer) error { return errSystem }

// Sync is available on OpenBSD only.
func Sync(string) error { return errSystem }

// Leave is available on OpenBSD only.
func Leave(string) (bool, error) { return false, errSystem }

// Section is available on OpenBSD only.
func Section() (Report, error) { return Report{}, errSystem }

// Boot is available on OpenBSD only.
func Boot() error { return errSystem }

// SharePlan is available on OpenBSD only.
type SharePlan struct {
	Lines   []string
	Confirm bool
}

// EnsureRules is available on OpenBSD only.
func EnsureRules() error { return errSystem }

// PlanShare is available on OpenBSD only.
func PlanShare(int, []string) (*SharePlan, error) { return nil, errSystem }

// Share is available on OpenBSD only.
func Share(*SharePlan, string) (*gatectl.Pending, error) { return nil, errSystem }

// PlanUnshare is available on OpenBSD only.
func PlanUnshare() (*SharePlan, error) { return nil, errSystem }

// Unshare is available on OpenBSD only.
func Unshare(*SharePlan, string) (*gatectl.Pending, error) { return nil, errSystem }

// SetAddress is available on OpenBSD only.
func SetAddress(string, string) error { return errSystem }

// Master is available on OpenBSD only.
func Master(string, bool, string) error { return errSystem }

// Prefer is available on OpenBSD only.
func Prefer(string, int, string) error { return errSystem }

// Changed is available on OpenBSD only; elsewhere it runs fn.
func Changed(_ []string, fn func() error) (bool, error) { return false, fn() }

// Start is available on OpenBSD only.
func Start() {}

// Present is available on OpenBSD only.
func Present() (bool, error) { return false, nil }
