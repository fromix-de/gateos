package sshclient

import (
	"slices"
	"strings"
	"testing"
)

func TestPrintable(t *testing.T) {
	for in, want := range map[string]string{
		"refused\nrefused\n":     "refused",
		"a\n\x1b[31mb\na":        "a; [31mb",
		strings.Repeat("ä", 300): strings.Repeat("ä", 250),
		"":                       "",
	} {
		if got := Printable(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

func TestOptions(t *testing.T) {
	o := Options("/key", "/hosts", "ssh-ed25519", false)
	for _, want := range []string{"StrictHostKeyChecking=yes", "BatchMode=yes", "IdentityAgent=none", "UserKnownHostsFile=/hosts", "GlobalKnownHostsFile=/dev/null", "HostKeyAlgorithms=ssh-ed25519"} {
		if !slices.Contains(o, want) {
			t.Errorf("%s is missing", want)
		}
	}
	if !slices.Contains(Options("/key", "/hosts", "ssh-ed25519", true), "StrictHostKeyChecking=accept-new") {
		t.Error("the host key is not learned")
	}
}
