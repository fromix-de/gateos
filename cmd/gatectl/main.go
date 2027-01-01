// Command gatectl is the system command of gateOS. It shows and changes the
// native OpenBSD configuration in a checked way; see gatectl(8).
package main

import (
	"os"

	"github.com/fromix-de/gateos/internal/ctl/cli"
)

// version is the version of gateOS, set by the build.
var version = "dev"

func main() {
	cli.Version = version
	os.Exit(cli.Main(os.Args[1:]))
}
