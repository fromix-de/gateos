package change

import (
	"context"
	"os"
	"path/filepath"
	"time"

	"github.com/fromix-de/gateos/internal/command"
	"github.com/fromix-de/libgate/gatectl"
)

// Check validates both the rollback source and the candidate. Only private
// copies are passed to the native checker. Preview rechecks the originals.
// StagePair writes and checks the original and the candidate in their own
// directories below root.
func StagePair(root string, base, next Snapshot, validate func(string, Snapshot) error) error {
	for _, item := range []struct {
		name  string
		state Snapshot
	}{{"original", base}, {"candidate", next}} {
		dir := filepath.Join(root, item.name)
		if err := os.Mkdir(dir, 0700); err != nil {
			return err
		}
		if err := validate(dir, item.state); err != nil {
			return gatectl.Errorf("%s: %w", item.name, err)
		}
	}
	return nil
}

// ValidateFile writes a fresh private copy. Callers supply fixed program
// paths and flags, never arguments obtained from an administrator.
func ValidateFile(dir, name, text, program string, flags ...string) error {
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(text), 0600); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := command.New(ctx, program, append(flags, path)...)
	cmd.Dir = dir
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return gatectl.Errorf("%s: timed out", program)
		}
		return gatectl.Errorf("%s: %w", program, err)
	}
	return nil
}
