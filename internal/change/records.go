package change

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"

	"github.com/fromix-de/libgate/gatectl"
)

// Dir holds the records, settings and locks of gatectl.
const Dir = "/var/db/gatectl"

// ReadJSON reads a record into v. A missing file leaves v as it is.
func ReadJSON(path string, v any) error {
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err == nil {
		err = json.Unmarshal(data, v)
	}
	if err != nil {
		return gatectl.Errorf("%s: %w", path, err)
	}
	return nil
}

// WriteJSON replaces a record, which only root may read.
func WriteJSON(path string, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return WriteFile(path, data, 0600)
}

// ReadOptional reads a text file that may be missing.
func ReadOptional(path string) (string, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	return string(data), err
}
