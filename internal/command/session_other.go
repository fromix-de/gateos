//go:build !unix

package command

import "os/exec"

// Host-side builds only. The appliance runs OpenBSD.
func ownSession(*exec.Cmd) {}
