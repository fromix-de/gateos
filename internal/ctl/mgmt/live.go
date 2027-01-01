package mgmt

import (
	"context"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/fromix-de/gateos/internal/change"
	"github.com/fromix-de/gateos/internal/command"
	"github.com/fromix-de/libgate/gatectl"
)

func loadPF(path string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := command.New(ctx, "/sbin/pfctl", "-f", path)
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

// Compare the filter rules and the tables of the sources, not global PF options or states.
// The embedded profile has one table followed immediately by the filter rules.
func verifyLive(path string, snapshot change.Snapshot) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return compareLive(path, snapshot, func(args ...string) (string, error) {
		cmd := command.New(ctx, "/sbin/pfctl", args...)
		out, err := cmd.Output()
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		if err != nil {
			return "", gatectl.Errorf("pfctl %s: %w", args[0], err)
		}
		return string(out), nil
	})
}

// sourceTable is a table with a list of sources in the rules: that of the
// management access and, for some products, that of the clients.
var sourceTable = regexp.MustCompile(`(?m)^table <([A-Z_]+)> const \{ (.+) \}$`)

// definitions are the tables and macros of the included files, which pfctl
// prints between the table of the management access and the first rule.
var definitions = regexp.MustCompile(`^(?:(?:table <\w+> |\w+ = ).*\n)*`)

func compareLive(path string, snapshot change.Snapshot, query func(...string) (string, error)) error {
	// Read from the table itself, so that rules of an earlier template can be
	// compared as well.
	tables := sourceTable.FindAllStringSubmatch(snapshot.Primary, -1)
	if len(tables) != 1 || tables[0][1] != "MGMT_HOSTS" {
		return gatectl.Errorf("unexpected number of rules with %s", keyManagement)
	}
	tables = append(tables, sourceTable.FindAllStringSubmatch(snapshot.Related, -1)...)
	for _, table := range tables {
		if !validField(keyManagement, table[2]) {
			return gatectl.Errorf("unexpected number of rules with %s", keyManagement)
		}
	}
	expected, err := query("-nvf", path)
	if err != nil {
		return err
	}
	_, rules, ok := strings.Cut(expected, "\ntable <MGMT_HOSTS> const {")
	_, rules, complete := strings.Cut(rules, "\n")
	rules = rules[len(definitions.FindString(rules)):]
	if !ok || !complete || !strings.HasPrefix(rules, "block ") || !strings.Contains(rules, "<MGMT_HOSTS>") {
		return gatectl.Errorf("unexpected output of pfctl, the rules cannot be compared")
	}
	active, err := query("-sr")
	if err != nil {
		return err
	}
	if active != rules {
		return gatectl.Errorf("the loaded rules differ from the checked copy")
	}
	for _, table := range tables {
		loaded, err := query("-t", table[1], "-T", "show")
		if err != nil {
			return err
		}
		if err = compareTable(table[1], table[2], loaded); err != nil {
			return err
		}
	}
	status, err := query("-si")
	if err != nil {
		return err
	}
	if !strings.HasPrefix(status, "Status: Enabled ") {
		return gatectl.Errorf("the packet filter is not verifiably enabled")
	}
	return nil
}

// compareTable compares a list of sources with the output of pfctl.
func compareTable(name, list, loaded string) error {
	// PF may reorder entries and omit /32 and /128 for individual hosts.
	remaining := map[string]bool{}
	for item := range strings.SplitSeq(list, ", ") {
		p, _ := network(item) // validated by validField
		remaining[p.String()] = true
	}
	for line := range strings.SplitSeq(strings.TrimSuffix(loaded, "\n"), "\n") {
		p, valid := network(strings.TrimSpace(line))
		if !valid || !remaining[p.String()] {
			return gatectl.Errorf("unexpected entry in the loaded table %s", name)
		}
		delete(remaining, p.String())
	}
	if len(remaining) != 0 {
		return gatectl.Errorf("entries are missing in the loaded table %s", name)
	}
	return nil
}
