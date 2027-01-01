//go:build !openbsd

package inventory

import "github.com/fromix-de/libgate/gatectl"

// Read is available on OpenBSD only.
func Read() gatectl.Inventory {
	return gatectl.Inventory{Errors: []gatectl.Text{gatectl.Textf("the inventory is available on OpenBSD only")}}
}

// Users is available on OpenBSD only.
func Users() ([]gatectl.LocalUser, error) {
	return nil, gatectl.Errorf("the inventory is available on OpenBSD only")
}
