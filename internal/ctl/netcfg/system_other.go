//go:build !openbsd

package netcfg

import "github.com/fromix-de/libgate/gatectl"

var errOpenBSD = gatectl.Errorf("available on a gateOS system only")

func State() (gatectl.State, error)                      { return gatectl.State{}, errOpenBSD }
func Plan([]gatectl.NetChange, string) (*Planned, error) { return nil, errOpenBSD }
func Apply([]gatectl.NetChange, string, string) (*gatectl.Pending, gatectl.Text, error) {
	return nil, gatectl.Text{}, errOpenBSD
}
func Confirm(string, string) error { return errOpenBSD }
func Guard(string) error           { return errOpenBSD }
func Boot() error                  { return errOpenBSD }
func Rollback(string, string) (*gatectl.Pending, gatectl.Text, error) {
	return nil, gatectl.Text{}, errOpenBSD
}

func Shares() ([]Share, error)              { return nil, errOpenBSD }
func PlanSharing(Sharing) (*Planned, error) { return nil, errOpenBSD }
func SetSharing(Sharing, string) (*gatectl.Pending, gatectl.Text, error) {
	return nil, gatectl.Text{}, errOpenBSD
}
