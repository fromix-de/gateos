package netcfg

import (
	"testing"

	"github.com/fromix-de/libgate/gatectl"
)

// Taking back is offered once: a second time would activate the unwanted
// change again. Its text does not repeat the warnings of the activation.
func TestUndoIsFinal(t *testing.T) {
	r := &record{Summary: gatectl.Plain("DNS servers"), Warning: gatectl.Plain("No answer"), Mgmt: true,
		Files: []fileChange{{Path: "/etc/mygate", After: "192.0.2.1\n", AfterExists: true, Mode: 0644}}}
	if got := r.pending().Summary.String(); got != "DNS servers. No answer" {
		t.Errorf("open change: %q", got)
	}
	back := r.undo("admin")
	if got := back.report().String(); got != "taken back: DNS servers" {
		t.Errorf("summary: %q", got)
	}
	if r.final() || !back.final() || !back.Mgmt {
		t.Errorf("final: change %v, taken back %v, confirmation %v", r.final(), back.final(), back.Mgmt)
	}
	if fc := back.Files[0]; fc.AfterExists || !fc.BeforeExists || fc.Before != "192.0.2.1\n" {
		t.Errorf("file: %+v", fc)
	}
}
