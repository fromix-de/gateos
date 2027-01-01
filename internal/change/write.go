package change

import (
	"os"

	"github.com/fromix-de/libgate/atomicfile"
)

// WriteFile replaces a native file, owned by root:wheel with the given mode.
func WriteFile(path string, data []byte, mode os.FileMode) error {
	return atomicfile.WriteOwned(path, data, mode, 0, 0)
}
