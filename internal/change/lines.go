package change

import (
	"slices"
	"strings"
)

// WithLine adds a line, or removes it, and leaves the others as they are.
func WithLine(text, line string, present bool) string {
	var lines []string
	if text != "" {
		lines = strings.Split(strings.TrimSuffix(text, "\n"), "\n")
	}
	has := slices.Contains(lines, line)
	switch {
	case has == present:
		return text
	case present:
		lines = append(lines, line)
	default:
		lines = slices.DeleteFunc(lines, func(l string) bool { return l == line })
		if len(lines) == 0 {
			return ""
		}
	}
	return strings.Join(lines, "\n") + "\n"
}
