//go:build !openbsd

package sysset

import "github.com/fromix-de/libgate/gatectl"

var errOpenBSD = gatectl.Errorf("available on a gateOS system only")

// Info is available on OpenBSD only.
func Info(string) gatectl.SystemInfo {
	return gatectl.SystemInfo{Errors: []gatectl.Text{gatectl.TextOf(errOpenBSD)}}
}

// Set is available on OpenBSD only.
func Set(gatectl.Setting, bool) (gatectl.Text, error) { return gatectl.Text{}, errOpenBSD }

// Mirror is known on OpenBSD only.
func Mirror() string { return "" }

// Proxy is known on OpenBSD only.
func Proxy() gatectl.UpdateProxy { return gatectl.UpdateProxy{} }

// Restart is available on OpenBSD only.
func Restart(string) (gatectl.Text, error) { return gatectl.Text{}, errOpenBSD }

// Power is available on OpenBSD only.
func Power(string) (gatectl.Text, error) { return gatectl.Text{}, errOpenBSD }

// Diagnose is available on OpenBSD only.
func Diagnose(gatectl.Diagnose) (string, error) { return "", errOpenBSD }
