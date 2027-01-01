//go:build !openbsd

package accounts

import "github.com/fromix-de/libgate/gatectl"

var errOpenBSD = gatectl.Errorf("accounts are managed on OpenBSD only")

// List is available on OpenBSD only.
func List(Kind) ([]gatectl.Account, error) { return nil, errOpenBSD }

// Sync is available on OpenBSD only.
func Sync(Kind, gatectl.Account) (string, error) { return "", errOpenBSD }
