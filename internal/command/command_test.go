package command

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// The test program itself is the program that runs.
func TestMain(m *testing.M) {
	if len(os.Args) == 3 && os.Args[1] == "helper" {
		os.Stdout.WriteString("out\n")
		os.Stderr.WriteString("problem\n")
		switch os.Args[2] {
		case "fail":
			os.Exit(3)
		case "wait":
			time.Sleep(time.Minute)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func TestRun(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if out, err := Output(time.Minute, self, "helper", "ok"); err != nil || out != "out" {
		t.Errorf("Output = %q, %v", out, err)
	}
	out, err := Run(time.Minute, self, "helper", "fail")
	if err == nil || !strings.Contains(out, "problem") || !strings.Contains(err.Error(), "problem") {
		t.Errorf("Run = %q, %v", out, err)
	}
	if _, err := Run(500*time.Millisecond, self, "helper", "wait"); err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Errorf("time limit: %v", err)
	}
	if _, err := Run(time.Minute, self+".missing"); err == nil {
		t.Error("missing program accepted")
	}
}

func TestExchange(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if out, problem, err := Exchange(time.Minute, nil, 4, self, "helper", "ok"); err != nil || string(out) != "out\n" || problem != "problem" {
		t.Errorf("Exchange = %q, %q, %v", out, problem, err)
	}
	if out, _, err := Exchange(time.Minute, nil, 3, self, "helper", "ok"); err == nil || len(out) != 0 {
		t.Errorf("output beyond the limit: %q, %v", out, err)
	}
	if _, _, err := Exchange(500*time.Millisecond, nil, 4, self, "helper", "wait"); err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Errorf("time limit: %v", err)
	}
}

func TestEnvironmentIsFixed(t *testing.T) {
	t.Setenv("LD_PRELOAD", "x")
	var cmd *exec.Cmd = New(context.Background(), "/bin/true")
	if len(cmd.Env) != len(Env) || strings.Contains(strings.Join(cmd.Env, " "), "LD_PRELOAD") || cmd.Dir != "/" {
		t.Errorf("environment %q, directory %q", cmd.Env, cmd.Dir)
	}
}

// brokenTerminal refuses every output like a terminal that was closed.
type brokenTerminal struct{ written int }

func (b *brokenTerminal) Write([]byte) (int, error) { b.written++; return 0, os.ErrClosed }

func TestTryWriter(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	gone := &brokenTerminal{}
	cmd := Detached(self, "helper", "ok")
	cmd.Stdout, cmd.Stderr = TryWriter{W: gone}, TryWriter{W: gone}
	if err := cmd.Run(); err != nil || gone.written == 0 {
		t.Errorf("Run = %v after %d writes", err, gone.written)
	}
}
