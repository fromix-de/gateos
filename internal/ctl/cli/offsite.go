package cli

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/fromix-de/gateos/internal/ctl/backup"
	"github.com/fromix-de/gateos/internal/ctl/console"
	"github.com/fromix-de/gateos/internal/ctl/offsite"
	"github.com/fromix-de/libgate/gatectl"
)

// parseOffsite changes one part of the settings of the nightly backup.
func parseOffsite(s gatectl.Offsite, args []string) (gatectl.Offsite, error) {
	wrong := console.UsageError(usageSet)
	what, values := args[0], args[1:]
	var err error
	switch {
	case (what == "on" || what == "off") && len(values) == 0:
		s.Enabled = what == "on"
	case what == "server" && (len(values) == 1 || len(values) == 2):
		host, port := s.Host, s.Port
		if s.User, s.Host, s.Port, err = offsite.ParseServer(values[0]); err != nil {
			return s, err
		}
		if s.Host != host || s.Port != port {
			s.HostKey = "" // it belonged to the other server
		}
		s.Directory = ""
		if len(values) == 2 {
			s.Directory = values[1]
		}
	case what == "hostkey" && len(values) == 2:
		s.HostKey = strings.Join(values, " ")
	case what == "passphrase" && len(values) == 0:
		var pass []byte
		if pass, err = backup.Passphrase(); err != nil {
			return s, err
		}
		s.Passphrase = string(pass)
	case (what == "hour" || what == "keep") && len(values) == 1:
		n, err := strconv.Atoi(values[0])
		if err != nil {
			return s, wrong
		}
		if what == "hour" {
			s.Hour = n
		} else {
			s.Keep = n
		}
	default:
		return s, wrong
	}
	return s, nil
}

// offsiteValue shows the part of the settings that changes.
func offsiteValue(s gatectl.Offsite, part string) string {
	switch part {
	case "hostkey":
		return or(s.HostKey, "none")
	case "passphrase":
		if s.Passphrase != "" {
			return "new"
		}
		return map[bool]string{true: "set", false: "none"}[s.HasPassphrase]
	}
	return offsite.Describe(s)
}

func offsiteSection(s gatectl.Offsite) console.Section {
	t := console.Section{Name: "backup", Title: "NIGHTLY BACKUP", Record: true}
	t.Add("backup", offsite.Describe(s))
	t.Add("host key", or(s.Fingerprint, "none"))
	t.Add("passphrase", offsiteValue(s, "passphrase"))
	t.Add("key of this system", or(s.PublicKey, "none"))
	last := *s.Last
	if last.Success.IsZero() {
		t.Add("last backup", "none")
	} else {
		t.Add("last backup", fmt.Sprintf("%s, %s, %d bytes", last.Success.Local().Format(time.DateTime), last.File, last.Size))
	}
	if slices.Contains([]string{gatectl.RunRunning, gatectl.RunFailed}, last.State) {
		t.Add("last run", strings.TrimSuffix(fmt.Sprintf("%s, %s: %s", last.Started.Local().Format(time.DateTime), last.State, last.Error), ": "))
	}
	return t
}
