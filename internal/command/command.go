// Package command runs the programs of the system for gatectl, all in the
// same way: fixed environment, directory /, a time limit and a session of
// their own. The terminal signals its whole process group; in a session of
// its own a program ends its work even when the administrator presses Ctrl-C
// or the connection breaks.
package command

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/fromix-de/libgate/gatectl"
)

// Env is the environment of every program.
var Env = []string{"PATH=/bin:/sbin:/usr/bin:/usr/sbin:/usr/local/bin:/usr/local/sbin", "LC_ALL=C", "HOME=/root"}

// New prepares a program that ends with ctx. Callers supply absolute paths.
func New(ctx context.Context, name string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env, cmd.Dir, cmd.WaitDelay = Env, "/", time.Second
	ownSession(cmd)
	return cmd
}

// Detached prepares a program that outlives gatectl.
func Detached(name string, args ...string) *exec.Cmd {
	return New(context.Background(), name, args...)
}

// Run runs a program and returns everything it wrote, also with an error,
// which then contains this output.
func Run(limit time.Duration, name string, args ...string) (string, error) {
	return run(limit, (*exec.Cmd).CombinedOutput, name, args)
}

// Output runs a program and returns its standard output.
func Output(limit time.Duration, name string, args ...string) (string, error) {
	return run(limit, (*exec.Cmd).Output, name, args)
}

func run(limit time.Duration, collect func(*exec.Cmd) ([]byte, error), name string, args []string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	out, err := collect(New(ctx, name, args...))
	text := strings.TrimSpace(string(out))
	switch {
	case err == nil:
		return text, nil
	case ctx.Err() != nil:
		return text, gatectl.Errorf("%s: timed out", filepath.Base(name))
	case text == "":
		return text, gatectl.Errorf("%s: %w", filepath.Base(name), err)
	}
	return text, gatectl.Errorf("%s: %w %s", filepath.Base(name), err, text)
}

// LimitWriter passes at most Left bytes on and fails beyond.
type LimitWriter struct {
	W        io.Writer
	Left     int64
	Exceeded bool
}

func (l *LimitWriter) Write(p []byte) (int, error) {
	if int64(len(p)) > l.Left {
		l.Exceeded = true
		return 0, errors.New("the output is too large")
	}
	l.Left -= int64(len(p))
	return l.W.Write(p)
}

// TryWriter passes on what it can and never fails. A program that writes
// through it does not notice that the terminal is gone.
type TryWriter struct{ W io.Writer }

func (t TryWriter) Write(p []byte) (int, error) {
	_, _ = t.W.Write(p)
	return len(p), nil
}

// maxProblem limits what a program may write to its standard error output.
const maxProblem = 64 << 10

// Exchange gives a program its input and returns its standard output, at most
// limit bytes, and its error output. It is meant for programs that talk to
// another system, which could send without end.
func Exchange(wait time.Duration, in []byte, limit int64, name string, args ...string) ([]byte, string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), wait)
	defer cancel()
	var out, problem bytes.Buffer
	cmd := New(ctx, name, args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = bytes.NewReader(in), &LimitWriter{W: &out, Left: limit}, &LimitWriter{W: &problem, Left: maxProblem}
	err := cmd.Run()
	switch {
	case ctx.Err() != nil:
		return nil, "", gatectl.Errorf("%s: timed out", filepath.Base(name))
	case err != nil:
		err = gatectl.Errorf("%s: %w", filepath.Base(name), err)
	}
	return out.Bytes(), strings.TrimSpace(problem.String()), err
}
