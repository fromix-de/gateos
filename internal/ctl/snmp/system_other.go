//go:build !openbsd

package snmp

import "github.com/fromix-de/libgate/gatectl"

var errOpenBSD = gatectl.Errorf("available on a gateOS system only")

// State is available on OpenBSD only.
func State() (*gatectl.SNMP, error) { return nil, errOpenBSD }

// Stored is available on OpenBSD only.
func Stored() (gatectl.SNMP, error) { return gatectl.SNMP{}, errOpenBSD }

// Set is available on OpenBSD only.
func Set(gatectl.SNMP, bool) (gatectl.Text, error) { return gatectl.Text{}, errOpenBSD }

// Follow is available on OpenBSD only.
func Follow() error { return errOpenBSD }

// EnsureRules is available on OpenBSD only.
func EnsureRules() error { return errOpenBSD }
