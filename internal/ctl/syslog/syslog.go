//go:build !windows && !plan9

// Package syslog writes the changes of gatectl to the system log.
package syslog

import (
	"fmt"
	"log/syslog"
)

// Logf writes one notice with the tag gatectl. A missing system log does
// not stop a change; the change itself reports its errors.
func Logf(format string, args ...any) { write((*syslog.Writer).Notice, format, args) }

// Warnf writes a warning, for a state that needs attention.
func Warnf(format string, args ...any) { write((*syslog.Writer).Warning, format, args) }

func write(level func(*syslog.Writer, string) error, format string, args []any) {
	if w, err := syslog.New(syslog.LOG_NOTICE|syslog.LOG_DAEMON, "gatectl"); err == nil {
		_ = level(w, fmt.Sprintf(format, args...))
		w.Close()
	}
}
