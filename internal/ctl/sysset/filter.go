package sysset

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/fromix-de/libgate/gatectl"
)

// special are the variables rcctl(8) lists as services although they have no
// rc.d(8) script (_special_svcs in rcctl). They have no process, so "ls
// started" never names them.
var special = map[string]bool{"accounting": true, "check_quotas": true, "ipsec": true, "library_aslr": true, "multicast": true, "pf": true}

// listEnabled prints the enabled services and settings like "rcctl ls on".
// rcctl evaluates all scripts of /etc/rc.d one after the other, which takes
// seconds; here rc.subr(8) reads both rc.conf files once and the rules of
// svc_get in rcctl(8) apply: a base service has a line in rc.conf(8), any
// other one is listed in pkg_scripts, and NO switches both off.
const listEnabled = `FUNCS_ONLY=1
. /etc/rc.d/rc.subr || exit 1
_rc_parse_conf || exit 1
base=" $(sed -n 's/^\([a-z0-9_]*\)_flags=.*/\1/p' /etc/rc.conf | tr '\n' ' ')" || exit 1
for name in accounting check_quotas ipsec library_aslr multicast pf; do
	eval "value=\${$name}"
	[[ $value == NO ]] || print -r -- "$name"
done
cd /etc/rc.d || exit 1
for name in *; do
	[[ $name == +([[:alnum:]_]) && ! -d $name ]] || continue
	[[ $base == *" $name "* || " $pkg_scripts " == *[[:blank:]]"$name"[[:blank:]]* ]] || continue
	eval "value=\${${name}_flags}"
	[[ $value == NO ]] || print -r -- "$name"
done`

// parseBoot reads kern.boottime: seconds since the epoch with sysctl -n, a
// date otherwise.
func parseBoot(text string) (time.Time, error) {
	if n, err := strconv.ParseInt(text, 10, 64); err == nil && n > 0 {
		return time.Unix(n, 0), nil
	}
	return time.ParseInLocation(time.ANSIC, text, time.Local)
}

// parseMemory reads the line "Memory:" of top(1) and the size of the main
// memory in bytes.
func parseMemory(line string, size int64) (*gatectl.Memory, error) {
	m := memoryLine.FindStringSubmatch(line)
	if m == nil || size <= 0 {
		return nil, gatectl.Errorf("the memory usage cannot be read")
	}
	kib := func(i int) int64 {
		n, _ := strconv.ParseInt(m[i], 10, 64)
		return n << map[string]int{"K": 0, "M": 10, "G": 20}[m[i+1]]
	}
	active := kib(1)
	return &gatectl.Memory{Size: human(size >> 10), Active: human(active), Free: human(kib(3)), Cache: human(kib(5)), Capacity: percent(active, size>>10)}, nil
}

var memoryLine = regexp.MustCompile(`Real: (\d+)([KMG])/\d+[KMG] act/tot +Free: (\d+)([KMG]) +Cache: (\d+)([KMG])`)

// parseSwap reads the output of swapctl -s -k; without swap space it
// returns nil.
func parseSwap(text string) *gatectl.Disk {
	m := swapLine.FindStringSubmatch(text)
	if m == nil {
		return nil
	}
	size, _ := strconv.ParseInt(m[1], 10, 64)
	used, _ := strconv.ParseInt(m[2], 10, 64)
	if size == 0 {
		return nil
	}
	return &gatectl.Disk{Size: human(size), Used: human(used), Capacity: percent(used, size)}
}

var swapLine = regexp.MustCompile(`total: (\d+) 1K-blocks allocated, (\d+) used`)

// percent rounds up as df(1) does: a used part is never shown as 0 %.
func percent(used, size int64) string {
	return strconv.FormatInt((used*100+size-1)/size, 10) + "%"
}

func human(kib int64) string {
	switch {
	case kib >= 1<<20:
		return fmt.Sprintf("%.1f GiB", float64(kib)/(1<<20))
	case kib >= 1<<10:
		return fmt.Sprintf("%.1f MiB", float64(kib)/(1<<10))
	}
	return fmt.Sprintf("%d KiB", kib)
}

// splitServices separates services from settings without a process. pf is in
// neither list, its state comes from the kernel.
func splitServices(names []string) (services, switches []string) {
	for _, n := range names {
		switch {
		case !special[n]:
			services = append(services, n)
		case n != "pf":
			switches = append(switches, n)
		}
	}
	return services, switches
}

// parseFilter reads the output of pfctl -s info and pfctl -s rules. An
// unknown output is an error, not an inactive packet filter.
func parseFilter(info, rules string) (*gatectl.Filter, error) {
	var f gatectl.Filter
	switch {
	case strings.HasPrefix(info, "Status: Enabled"):
		f.Enabled = true
	case !strings.HasPrefix(info, "Status: Disabled"):
		return nil, gatectl.Errorf("the state of the packet filter cannot be read")
	}
	for l := range strings.SplitSeq(rules, "\n") {
		if strings.TrimSpace(l) != "" {
			f.Rules++
		}
	}
	return &f, nil
}
