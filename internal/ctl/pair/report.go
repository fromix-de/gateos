package pair

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/fromix-de/libgate/pairstate"
)

// Report is the pair as gatectl show prints it: names and values.
type Report [][2]string

// report describes the record.
func report(r *record, node string, now time.Time) Report {
	if r == nil {
		return Report{{"state", "not paired"}}
	}
	at := func(t time.Time) string {
		if t.IsZero() {
			return "never"
		}
		return t.Local().Format(time.DateTime)
	}
	over := r.Link
	if over == "" {
		over = "management network"
	}
	state := outcome(r.Result)
	silent := r.Phase == phasePaired && !r.Contact.IsZero() && now.Sub(r.Contact) > pairstate.Late
	switch {
	case silent:
		state = "no contact to the partner"
	case r.Phase == phaseWaiting:
		state = describe(r, "")
	case r.Error != "" && r.Result != resultConflict && r.Result != resultVersion:
		state = "not compared" // the error has a line of its own
	}
	out := Report{{"partner", r.Partner}, {"address", r.Address}, {"connection", over}, {"state", state}}
	if r.Phase == phaseWaiting {
		if !r.open(now) {
			out[3][1] = "the code has expired"
		}
		return append(out, [2]string{"code valid until", at(r.Expires)})
	}
	if len(r.Shared) > 0 {
		role := "backup"
		if r.Active {
			role = "master"
		}
		if !r.Since.IsZero() {
			role += " since " + at(r.Since)
		}
		out = append(out, [2]string{"shared addresses", strings.Join(r.Shared, ", ")}, [2]string{"role", role})
	}
	preferred := r.preferred(node)
	switch {
	case preferred == "":
		preferred = "none"
	case r.Wait == 0:
		preferred += ", returns as soon as the states are equal"
	case r.Wait == 1:
		preferred += ", returns after 1 minute of equal states"
	default:
		preferred += fmt.Sprintf(", returns after %d minutes of equal states", r.Wait)
	}
	out = append(out, [2]string{"preferred master", preferred})
	for _, x := range []struct {
		present bool
		text    string
	}{
		{r.Both, "both nodes are master, check the networks between them"},
		{!r.Stale.IsZero(), "took over with the state of " + at(r.Stale) + ", later changes of the partner are missing"},
		{r.Held, "held back since its start until the states are equal"},
		{r.Stay, "stays backup until its next start, or gatectl ha master " + node},
		{!r.Ready.IsZero(), "becomes the master at " + at(r.due()) + " if the nodes stay equal"},
		{len(r.Open) > 0, "settings not sent yet: " + strings.Join(r.Open, ", ")},
		{len(r.Different) > 0, "settings differ: " + strings.Join(r.Different, ", ") + ", see gatectl ha resolve"},
		{len(r.Unreadable) > 0, "settings not compared: " + strings.Join(r.Unreadable, ", ")},
	} {
		if x.present {
			out = append(out, [2]string{"notice", x.text})
		}
	}
	return append(out, [2]string{"last contact", at(r.Contact)}, [2]string{"last equal", at(r.Synced)}, [2]string{"error", r.Error})
}

// describe names the state of the pair; adopted is the side that received a
// newer state in this comparison.
func describe(r *record, adopted string) string {
	switch {
	case r.Phase == phaseWaiting:
		return "waiting for the second node"
	case r.Error != "":
		return "not compared: " + r.Error
	case adopted == preferLocal:
		return "equal, the newer state of the partner was adopted"
	case adopted == preferPartner:
		return "equal, the partner adopted the newer state of this node"
	}
	return outcome(r.Result)
}

// outcome names the result of the last comparison.
func outcome(result string) string {
	return map[string]string{
		"":                             "not compared yet",
		resultSame:                     "equal",
		resultConflict:                 "conflict, both nodes were changed",
		resultVersion:                  "different versions, not compared",
		string(pairstate.LocalNewer):   "this node is newer",
		string(pairstate.PartnerNewer): "the partner is newer",
	}[result]
}

const (
	attempts  = 30 // while the first node cannot be reached
	pauseTime = 10 * time.Second
)

// attend tries the code of the installation and asks for another one on the
// console until the exchange succeeds. An unreachable node is tried again
// for some minutes before the question.
func attend(terminal io.ReadWriter, o order, exchange func(code string) error, pause func(time.Duration)) error {
	in := bufio.NewReader(terminal)
	code := o.code
	fmt.Fprintf(terminal, "\nPairing with the first node at %s\n", o.address)
	for {
		var err error
		for i := range attempts {
			if err = exchange(code); err == nil {
				fmt.Fprintln(terminal, "Paired. The configuration is applied, then the system restarts.")
				return nil
			}
			if !errors.Is(err, errUnreachable) {
				break
			}
			if i == 0 {
				fmt.Fprintf(terminal, "%v\nTrying again for some minutes.\n", err)
			}
			pause(pauseTime)
		}
		fmt.Fprintf(terminal, "Pairing failed: %v\n", err)
		for {
			fmt.Fprint(terminal, "New code (Enter tries the previous one again): ")
			line, err := in.ReadString('\n')
			if err != nil {
				return fmt.Errorf("pairing not finished: %w", err)
			}
			if line = strings.TrimSpace(line); line == "" {
				break
			}
			if _, err = parseCode(line); err == nil {
				code = line
				break
			}
			fmt.Fprintln(terminal, err)
		}
	}
}

// errUnreachable: there was no connection to the partner.
var errUnreachable = errors.New("no connection")

// errDenied: the partner does not know the key.
var errDenied = errors.New("the first node refuses the code: it is wrong, used or expired, or the first node expects the connection over the link given with gatectl ha add -l")
