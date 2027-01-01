// Package sshclient holds the options with which gatectl starts ssh(1) and
// sftp(1): no file of the user or the system changes them, the login takes
// one key, and the host key is the recorded one.
package sshclient

import (
	"slices"
	"strings"

	"golang.org/x/crypto/ssh"
)

// KeyLine is a public key as files and the command line hold it, without a
// comment.
func KeyLine(key ssh.PublicKey) string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
}

// Options returns the arguments before the destination. With learn the host
// key is recorded in knownHosts instead of compared. algorithms limits the
// types of the host key.
func Options(identity, knownHosts, algorithms string, learn bool) []string {
	check := "yes"
	if learn {
		check = "accept-new"
	}
	args := []string{"-F", "/dev/null", "-i", identity}
	for _, o := range []string{
		"BatchMode=yes", "IdentitiesOnly=yes", "IdentityAgent=none", "PreferredAuthentications=publickey",
		"HostKeyAlgorithms=" + algorithms, "StrictHostKeyChecking=" + check, "UpdateHostKeys=no", "HashKnownHosts=no",
		"UserKnownHostsFile=" + knownHosts, "GlobalKnownHostsFile=/dev/null", "ClearAllForwardings=yes",
		"ConnectTimeout=10", "ServerAliveInterval=15", "ServerAliveCountMax=4",
	} {
		args = append(args, "-o", o)
	}
	return args
}

// OtherHostKey tells from the output of ssh(1) or sftp(1) that the host key is
// not the recorded one.
func OtherHostKey(output string) bool {
	return strings.Contains(output, "Host key verification failed") || strings.Contains(output, "no matching host key type")
}

// Printable makes one short line of a message. Several errors have a line
// each; those with the same text count once.
func Printable(s string) string {
	var lines []string
	for line := range strings.Lines(s) {
		line = strings.TrimSpace(strings.Map(func(r rune) rune {
			if r < ' ' || r >= 0x7f && r < 0xa0 {
				return ' '
			}
			return r
		}, line))
		if line != "" && !slices.Contains(lines, line) {
			lines = append(lines, line)
		}
	}
	s = strings.Join(lines, "; ")
	return strings.ToValidUTF8(s[:min(len(s), 500)], "")
}
