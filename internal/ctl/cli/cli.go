// Package cli is the command line of gatectl: it reads the arguments,
// prints tables and asks before a change. The work is done by the same
// packages that serve the web interface.
package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/fromix-de/gateos/internal/ctl/backup"
	"github.com/fromix-de/gateos/internal/ctl/console"
	"github.com/fromix-de/gateos/internal/ctl/mgmt"
	"github.com/fromix-de/gateos/internal/ctl/netcfg"
	"github.com/fromix-de/gateos/internal/ctl/outbound"
	"github.com/fromix-de/gateos/internal/ctl/pair"
	"github.com/fromix-de/gateos/internal/ctl/snmp"
	"github.com/fromix-de/gateos/internal/ctl/startup"
	"github.com/fromix-de/gateos/internal/ctl/update"
	"github.com/fromix-de/gateos/internal/ctl/watch"
	"github.com/fromix-de/gateos/internal/ctl/web"
)

const usage = `[-jn] command [argument ...]
commands: show interface route dns access set confirm rollback
          backup update ha sync version, see gatectl(8)`

// Exit codes.
const (
	exitOK     = 0
	exitFailed = 1
	exitUsage  = 2
)

// options are the flags before the command.
type options struct {
	json bool // -j
	dry  bool // -n
}

type command struct {
	run       func(options, []string) error
	json, dry bool // flags the command knows
}

var commands map[string]command

func init() {
	commands = map[string]command{
		"show":      {run: show, json: true},
		"interface": {run: shared(change(parseInterface), pair.GroupDNS, pair.GroupRoutes), dry: true},
		"route":     {run: shared(change(parseRoute), pair.GroupRoutes), dry: true},
		"dns":       {run: shared(change(parseDNS), pair.GroupDNS), dry: true},
		"access":    {run: shared(access, pair.GroupAccess, pair.GroupClients), dry: true},
		"set":       {run: shared(set, pair.GroupTime, pair.GroupLog, pair.GroupSNMP, pair.GroupSSH, pair.GroupBackup, pair.GroupSource), dry: true},
		"confirm":   {run: none("confirm", confirm)},
		"rollback":  {run: shared(none("rollback", rollback), pair.GroupDNS, pair.GroupRoutes, pair.GroupAccess)},
		"backup":    {run: backups, dry: true},
		"update":    {run: func(o options, args []string) error { return update.Run(args, o.dry, o.json) }, json: true, dry: true},
		"ha":        {run: pairing, dry: true},
		"sync":      {run: none("sync", func() error { return errors.Join(outbound.Reload(), pair.EnsureRules(), snmp.EnsureRules()) })},
		"version":   {run: none("version", version)},
		"web":       {run: none("web", func() error { return web.Run(os.Stdin, os.Stdout) })},
		// Run by rc.local and by gatectl itself.
		"boot":     {run: none("boot", boot)},
		"_guard":   {run: worker(netcfg.Guard)},
		"_access":  {run: worker(mgmt.Worker)},
		"_backup":  {run: worker(backup.Worker)},
		"_offsite": {run: worker(backup.Offsite)},
		"_update":  {run: none("_update", update.Worker)},
		// Run by sshd for the other node of a pair, and by cron.
		pair.Pairing: {run: none(pair.Pairing, func() error { return pair.Answer(pair.Pairing, os.Stdin, os.Stdout) })},
		pair.Serve:   {run: none(pair.Serve, func() error { return pair.Answer(pair.Serve, os.Stdin, os.Stdout) })},
		pair.SyncJob: {run: none(pair.SyncJob, func() error {
			// The pair keeps and logs the problem; cron would mail it every minute.
			_ = pair.Sync("")
			return nil
		})},
		"_watch": {run: none("_watch", watch.Run)},
		// Run by the installer of the gateOS package.
		"_templates": {run: none("_templates", func() error { return mgmt.UpdateTemplates(os.Stdout) })},
		"_startup":   {run: none("_startup", startup.Install)},
	}
}

// Version is the version of gateOS, set by the build.
var Version = "dev"

func version() error {
	_, err := fmt.Println(Version)
	return err
}

// Main runs gatectl and returns its exit code.
func Main(args []string) int { return run(args, os.Stderr) }

func run(args []string, stderr io.Writer) int {
	pair.Version = Version // main has set it by now
	o, name, rest, err := parse(args)
	if err == nil {
		err = commands[name].run(o, rest)
	}
	var wrong console.UsageError
	switch {
	case err == nil:
		return exitOK
	case errors.As(err, &wrong):
		fmt.Fprintln(stderr, wrong)
		return exitUsage
	}
	fmt.Fprintln(stderr, "gatectl:", strings.TrimSpace(err.Error()))
	return exitFailed
}

func parse(args []string) (o options, name string, rest []string, err error) {
	wrong := console.UsageError(usage)
	given, args, ok := console.Flags(args, "jn")
	if !ok || len(args) == 0 {
		return o, "", nil, wrong
	}
	_, o.json = given['j']
	_, o.dry = given['n']
	name = args[0]
	c, ok := commands[name]
	if !ok || o.json && !c.json || o.dry && !c.dry {
		return o, "", nil, wrong
	}
	return o, name, args[1:], nil
}

// shared is a command that changes groups of settings both nodes of a pair
// have in common; the partner gets them afterwards.
func shared(run func(options, []string) error, names ...string) func(options, []string) error {
	return func(o options, args []string) error {
		// Only root can read the pair; for others the command itself says
		// what is wrong.
		if o.dry || os.Geteuid() != 0 {
			return run(o, args)
		}
		sending, err := pair.Changed(names, func() error { return run(o, args) })
		if err != nil || !sending {
			return err
		}
		if err = pair.Sync(""); err != nil {
			console.Detail("partner", "not reached or refused, repeated every minute", err.Error())
			return nil
		}
		console.Detail("partner", "see gatectl show ha")
		return nil
	}
}

// backups refuses to replace the configuration of a node of a pair: the
// partner would answer with the state from before the restore.
func backups(o options, args []string) error {
	if len(args) > 0 && args[0] == "restore" && !o.dry {
		if paired, err := pair.Present(); err != nil {
			return err
		} else if paired {
			return errors.New("this node belongs to a pair, end it first with gatectl ha leave")
		}
	}
	return backup.Run(args, o.dry)
}

// none is a command without arguments.
func none(name string, run func() error) func(options, []string) error {
	return func(_ options, args []string) error {
		if len(args) != 0 {
			return console.UsageError(name)
		}
		return run()
	}
}

// worker is a detached part of gatectl that takes one value.
func worker(run func(string) error) func(options, []string) error {
	return func(_ options, args []string) error {
		if len(args) != 1 {
			return console.UsageError(usage)
		}
		return run(args[0])
	}
}

// boot takes back what a restart interrupted, lets the packet filter allow
// the destinations of the services and the other node of a pair, and joins
// a new second node to its pair; /etc/rc.local runs it.
func boot() error {
	return errors.Join(netcfg.Boot(), mgmt.Boot(), outbound.Sync(), pair.Boot(), snmp.Follow(), startup.Watch())
}
