// Package syslog writes the changes of gatectl to the system log.
package syslog

// Logf does nothing on Windows, where gatectl changes nothing.
func Logf(string, ...any) {}

// Warnf does nothing on Windows.
func Warnf(string, ...any) {}
