//go:build !openbsd

package change

import "os"

// Host-side tests only. The appliance runs OpenBSD.
func identity(os.FileInfo) string { return "" }
