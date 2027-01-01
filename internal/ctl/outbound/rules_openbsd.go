package outbound

import (
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/fromix-de/gateos/internal/change"
)

// EnsureRules creates a file that the packet filter rules include.
func EnsureRules(path, template string) error {
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return change.WriteFile(path, []byte(template), 0644)
}

// Included reports whether the packet filter rules use a file.
func Included(path string) (bool, error) {
	pf, err := os.ReadFile(pfFile)
	return strings.Contains("\n"+string(pf), "\n"+includeOf(path)), err
}

// SetRules checks and replaces a file that the packet filter rules include
// and loads the rules.
func SetRules(path, text string) error {
	if now, _, err := change.ReadText(path); err != nil || now == text {
		return err
	}
	held, err := change.LockRules(change.RulesWait)
	if err != nil {
		return err
	}
	defer held.Close()
	now, _, err := change.ReadText(path)
	if err != nil {
		return err
	}
	if err = CheckRules(path, text); err != nil {
		return err
	}
	if err = change.WriteFile(path, []byte(text), 0644); err != nil {
		return err
	}
	if err = change.LoadRules(); err != nil {
		return errors.Join(err, change.WriteFile(path, []byte(now), 0644), change.LoadRules())
	}
	return nil
}

// CheckRules validates the rules with another text of an included file.
func CheckRules(path, text string) error {
	pf, err := os.ReadFile(pfFile)
	if err != nil {
		return err
	}
	work, err := os.MkdirTemp("", "gatectl-rules-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)
	staged := filepath.Join(work, filepath.Base(path))
	if err = os.WriteFile(staged, []byte(text), 0600); err != nil {
		return err
	}
	next := strings.Replace(string(pf), includeOf(path), includeOf(staged), 1)
	return change.ValidateFile(work, "pf.conf", next, "/sbin/pfctl", "-nf")
}

func includeOf(path string) string { return `include "` + path + `"` }
