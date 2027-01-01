// Package console holds what all commands of gatectl share on the terminal:
// tables, their JSON form, the question before a change and the proof that
// a confirmation comes from a new session.
package console

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"

	"golang.org/x/term"

	"github.com/fromix-de/libgate/gatectl"
)

// UsageError is a wrong command line; its text is the usage of the command.
type UsageError string

func (u UsageError) Error() string { return "usage: gatectl " + string(u) }

// ErrAborted: the operator did not agree.
var ErrAborted = gatectl.Errorf("aborted, nothing was changed")

// Ask shows a question and accepts only y or yes.
func Ask(question string) error { return ask(os.Stdin, os.Stdout, question) }

func ask(in io.Reader, out io.Writer, question string) error {
	fmt.Fprintf(out, "\n%s [y/N] ", question)
	line, err := bufio.NewReader(in).ReadString('\n')
	if err != nil {
		fmt.Fprintln(out)
		return ErrAborted
	}
	if a := strings.ToLower(strings.TrimSpace(line)); a != "y" && a != "yes" {
		return ErrAborted
	}
	return nil
}

// Secret reads a password from the terminal without echo.
func Secret(prompt string) (string, error) {
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		return "", gatectl.Errorf("a password can only be entered on a terminal")
	}
	fmt.Fprint(os.Stderr, prompt)
	secret, err := term.ReadPassword(fd)
	fmt.Fprintln(os.Stderr)
	return string(secret), err
}

// Detail prints a label and its lines in the layout all commands share when
// they describe a change or its result.
func Detail(label string, lines ...string) { Fdetail(os.Stdout, label, lines...) }

// Fdetail is Detail for another output.
func Fdetail(out io.Writer, label string, lines ...string) {
	label += ":"
	for _, line := range lines {
		fmt.Fprintf(out, "%-15s%s\n", label, line)
		label = ""
	}
}

// Actor names the operator in the system log.
func Actor() string {
	for _, key := range []string{"DOAS_USER", "LOGNAME"} {
		if name := os.Getenv(key); name != "" {
			return name + " (console)"
		}
	}
	return "console"
}

// Section is one part of an output: a table or, with Record set, the
// properties of one object. A cell is a string, a number, a bool or a list
// of strings. In JSON the lower case column names are the keys. Title is the
// heading beside other sections, by default the name.
type Section struct {
	Name    string
	Title   string
	Columns []string
	Rows    [][]any
	Record  bool
}

// Add appends a row; for a record the name of the property and its value.
func (s *Section) Add(cells ...any) { s.Rows = append(s.Rows, cells) }

func (s Section) heading() string {
	if s.Title == "" {
		return strings.ToUpper(s.Name) + ":"
	}
	return s.Title + ":"
}

func cell(v any) string {
	text := ""
	switch v := v.(type) {
	case nil:
	case []string:
		text = strings.Join(v, ",")
	case bool:
		text = map[bool]string{true: "yes", false: "no"}[v]
	default:
		text = fmt.Sprint(v)
	}
	if text = strings.Join(strings.Fields(text), " "); text == "" {
		return "-"
	}
	return text
}

func key(name string) string { return strings.ReplaceAll(strings.ToLower(name), " ", "_") }

func (s Section) data() any {
	object := func(names []string, row []any) map[string]any {
		m := map[string]any{}
		for i, name := range names {
			if list, ok := row[i].([]string); ok && list == nil {
				row[i] = []string{}
			}
			m[key(name)] = row[i]
		}
		return m
	}
	if s.Record {
		names, values := []string{}, []any{}
		for _, r := range s.Rows {
			names, values = append(names, r[0].(string)), append(values, r[1])
		}
		return object(names, values)
	}
	list := []any{}
	for _, r := range s.Rows {
		list = append(list, object(s.Columns, r))
	}
	return list
}

// Print writes sections as aligned columns, or as one JSON object with a
// key for each section. Several sections have headings like those of
// pfctl -s all; a single one is named by the command.
func Print(out io.Writer, asJSON bool, sections ...Section) error {
	if asJSON {
		all := map[string]any{}
		for _, s := range sections {
			all[key(s.Name)] = s.data()
		}
		e := json.NewEncoder(out)
		e.SetIndent("", "  ")
		return e.Encode(all)
	}
	for i, s := range sections {
		if i > 0 {
			fmt.Fprintln(out)
		}
		if len(sections) > 1 {
			fmt.Fprintln(out, s.heading())
		}
		w := tabwriter.NewWriter(out, 0, 8, 2, ' ', 0)
		if !s.Record {
			fmt.Fprintln(w, strings.Join(s.Columns, "\t"))
		}
		for _, r := range s.Rows {
			cells := make([]string, len(r))
			for j, v := range r {
				cells[j] = cell(v)
			}
			if s.Record {
				cells[0] += ":"
			}
			fmt.Fprintln(w, strings.Join(cells, "\t"))
		}
		if err := w.Flush(); err != nil {
			return err
		}
	}
	return nil
}
