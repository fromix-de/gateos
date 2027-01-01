// Package startup keeps the line of /etc/rc.local that lets gatectl take
// back an unconfirmed change at the start of the system.
package startup

import "strings"

const (
	gatectlBin = "/usr/local/sbin/gatectl"
	bootLine   = gatectlBin + " boot"
)

// withBoot puts bootLine in place of all lines of rc.local that run gatectl,
// or at the end.
func withBoot(text string) string {
	var out []string
	done := false
	for line := range strings.SplitSeq(strings.TrimSuffix(text, "\n"), "\n") {
		if f := strings.Fields(line); len(f) > 0 && f[0] == gatectlBin {
			if !done {
				out = append(out, bootLine)
			}
			done = true
			continue
		}
		if text != "" {
			out = append(out, line)
		}
	}
	if !done {
		out = append(out, bootLine)
	}
	return strings.Join(out, "\n") + "\n"
}
