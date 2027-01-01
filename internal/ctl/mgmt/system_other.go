//go:build !openbsd

package mgmt

import (
	"io"

	"github.com/fromix-de/libgate/gatectl"
)

var errOpenBSD = gatectl.Errorf("available on a gateOS system only")

func Access() gatectl.Access                              { return gatectl.Access{Error: gatectl.TextOf(errOpenBSD)} }
func Pending() *gatectl.Pending                           { return nil }
func SetClients(_, _, _ string) error                     { return errOpenBSD }
func Confirm(_, _, _ string) error                        { return errOpenBSD }
func Worker(string) error                                 { return errOpenBSD }
func Replace(_, _, _, _ string) (*gatectl.Pending, error) { return nil, errOpenBSD }
func SetSources(_, _, _ string) (*gatectl.Pending, error) { return nil, errOpenBSD }
func Rollback(string) (gatectl.Text, bool, error)         { return gatectl.Text{}, false, errOpenBSD }
func Check(bool, string, string) error                    { return errOpenBSD }
func Boot() error                                         { return errOpenBSD }

// UpdateTemplates is available on OpenBSD only.
func UpdateTemplates(io.Writer) error { return errOpenBSD }
