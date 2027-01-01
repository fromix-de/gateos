package update

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/fromix-de/libgate/gatectl"
)

// The checks of an update that need no OpenBSD: which kind the uploaded
// files are, which version may replace which, and the texts shown before
// the installation. All texts come from files whose signature was checked.

// Limits of the texts in a plan; gatectl answers in at most
// gatectl.MaxMessage bytes.
const (
	maxNotes     = 16 << 10
	maxItemNotes = 2 << 10
	maxItems     = 300
	notesFile    = "RELEASE-NOTES.md"
)

var (
	syspatchName = regexp.MustCompile(`^syspatch([0-9]{2})-([0-9]{3}_[A-Za-z0-9_-]+)\.tgz$`)
	errataName   = regexp.MustCompile(`^([0-9]{3}_[A-Za-z0-9_-]+)\.patch\.sig$`)
	packageName  = regexp.MustCompile(`^([a-z0-9][A-Za-z0-9_+.]*(?:-[A-Za-z_+][A-Za-z0-9_+.]*)*)-([0-9][A-Za-z0-9._+-]*)\.tgz$`)
	shaLine      = regexp.MustCompile(`^SHA256 \(([^)]+)\) = ([0-9a-f]{64})$`)
	semver       = regexp.MustCompile(`^v?([0-9]{1,6})\.([0-9]{1,6})\.([0-9]{1,6})$`)
	pkgDone      = regexp.MustCompile(`^\S+: ok$`) // any finished set, such as "[quirks-7.228]quirks-7.227->: ok"
	pkgSigned    = regexp.MustCompile(`^quirks-\S+ signed on \S+$`)
	patchID      = regexp.MustCompile(`^[0-9]{3}_[A-Za-z0-9_-]+$`)
)

// upload is the set of files of one upload, classified.
type upload struct {
	kind    string
	product string            // UpdateProduct: product name
	archive string            // UpdateProduct: archive name
	patches map[string]string // UpdateSystem: patch id -> file
	errata  map[string]string // UpdateSystem: patch id -> errata file
	release string            // UpdateSystem: release of the patches, "80"
	pkgs    map[string]string // UpdatePackages: stem -> file
}

// classify detects the kind of an upload from the file names. One upload
// holds one kind: a product release, the binary patches of OpenBSD or
// packages.
func classify(names []string) (upload, error) {
	if len(names) == 0 {
		return upload{}, gatectl.Errorf("no files uploaded")
	}
	u := upload{patches: map[string]string{}, errata: map[string]string{}, pkgs: map[string]string{}}
	var sig bool
	var other []string
	for _, n := range names {
		if !gatectl.ValidImport(n) {
			return upload{}, gatectl.Errorf("file name %q is not permitted", n)
		}
		if n == "SHA256.sig" {
			sig = true
			continue
		}
		if n == "SHA256" {
			// The unsigned list of the mirror or the release directory;
			// SHA256.sig holds the same list with its signature.
			continue
		}
		if p, ok := products[n]; ok {
			if u.archive != "" {
				return upload{}, gatectl.Errorf("more than one product archive")
			}
			u.product, u.archive = p, n
			continue
		}
		if m := syspatchName.FindStringSubmatch(n); m != nil {
			if u.release != "" && u.release != m[1] {
				return upload{}, gatectl.Errorf("system patches of different OpenBSD versions")
			}
			u.release, u.patches[m[2]] = m[1], n
			continue
		}
		if m := errataName.FindStringSubmatch(n); m != nil {
			u.errata[m[1]] = n
			continue
		}
		if m := packageName.FindStringSubmatch(n); m != nil {
			if _, dup := u.pkgs[m[1]]; dup {
				return upload{}, gatectl.Errorf("package %s was uploaded more than once", m[1])
			}
			u.pkgs[m[1]] = n
			continue
		}
		other = append(other, n)
	}
	if len(other) > 0 {
		sort.Strings(other)
		return upload{}, gatectl.Errorf("unknown files: %s", strings.Join(other, ", "))
	}
	kinds := 0
	for _, has := range []bool{u.archive != "", len(u.patches) > 0, len(u.pkgs) > 0} {
		if has {
			kinds++
		}
	}
	switch {
	case kinds > 1:
		return upload{}, gatectl.Errorf("upload product releases, system patches and packages separately")
	case u.archive != "":
		if !sig || len(u.errata) > 0 {
			return upload{}, gatectl.Errorf("expected exactly %s and SHA256.sig", u.archive)
		}
		u.kind = gatectl.UpdateProduct
	case len(u.patches) > 0:
		if !sig {
			return upload{}, gatectl.Errorf("SHA256.sig of the system patches is missing")
		}
		u.kind = gatectl.UpdateSystem
	case len(u.pkgs) > 0:
		if sig || len(u.errata) > 0 {
			return upload{}, gatectl.Errorf("packages carry their own signature; SHA256.sig and errata do not belong to them")
		}
		u.kind = gatectl.UpdatePackages
	default:
		return upload{}, gatectl.Errorf("no update recognised")
	}
	return u, nil
}

// newerVersion accepts a product version that replaces the installed one.
// A release carries a version x.y.z; an older or equal version is refused,
// so a signed but outdated release cannot be installed again. A
// development build without such a version may be replaced by a release.
func newerVersion(installed, release string) error {
	r := semver.FindStringSubmatch(release)
	if r == nil {
		return gatectl.Errorf("version %q of the release is not a release version", release)
	}
	i := semver.FindStringSubmatch(installed)
	if i == nil {
		return nil
	}
	for k := 1; k <= 3; k++ {
		a, _ := strconv.Atoi(r[k])
		b, _ := strconv.Atoi(i[k])
		if a != b {
			if a < b {
				return gatectl.Errorf("version %s is older than the installed version %s", release, installed)
			}
			return nil
		}
	}
	return gatectl.Errorf("version %s is already installed", installed)
}

// sha256List reads a checksum list in the format of sha256(1).
func sha256List(text string) map[string]string {
	list := map[string]string{}
	for l := range strings.SplitSeq(text, "\n") {
		if m := shaLine.FindStringSubmatch(strings.TrimSpace(l)); m != nil {
			list[m[1]] = m[2]
		}
	}
	return list
}

// missingPatches returns the patch ids of the release in the signed list
// that are not installed, in order.
func missingPatches(list map[string]string, release string, installed []string) []string {
	have := map[string]bool{}
	for _, id := range installed {
		have[strings.TrimSpace(id)] = true
	}
	var out []string
	for name := range list {
		if m := syspatchName.FindStringSubmatch(name); m != nil && m[1] == release && !have[m[2]] {
			out = append(out, m[2])
		}
	}
	sort.Strings(out)
	return out
}

// errataText takes the description from a verified errata patch: the
// lines before "Apply by doing".
func errataText(patch string) string {
	var b strings.Builder
	sc := bufio.NewScanner(strings.NewReader(patch))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		l := sc.Text()
		if strings.HasPrefix(strings.TrimSpace(l), "Apply by doing") || strings.HasPrefix(l, "Index: ") {
			break
		}
		b.WriteString(l)
		b.WriteByte('\n')
	}
	return clean(b.String(), maxItemNotes)
}

var (
	errataDate   = regexp.MustCompile(`(?m)^OpenBSD [0-9.]+ errata [0-9]{3}, ([A-Z][a-z]+ [0-9]{1,2}, [0-9]{4}):`)
	errataTarget = regexp.MustCompile(`(?m)^And then (?:rebuild and )?install (.+):$`)
	errataClass  = regexp.MustCompile(`<li id="p([0-9]{3}_[A-Za-z0-9_-]+)">\s*<strong>[0-9]{3}: (SECURITY|RELIABILITY) FIX:`)
)

const newKernel = "a new kernel"

// describePatch fills in what the verified text of an errata patch says:
// the description, the date, what is replaced and whether that is the
// kernel.
func describePatch(item *gatectl.UpdateItem, patch string) {
	item.Notes = errataText(patch)
	head, _, _ := strings.Cut(patch, "\nIndex: ")
	if m := errataDate.FindStringSubmatch(head); m != nil {
		if d, err := time.Parse("January 2, 2006", m[1]); err == nil {
			item.Date = d.Format(time.DateOnly)
		}
	}
	if m := errataTarget.FindStringSubmatch(head); m != nil {
		item.Kernel = m[1] == newKernel
		item.Summary = clean(strings.TrimPrefix(m[1], "a new "), 100)
	}
}

// errataClasses reads the class of each patch from the errata page of
// OpenBSD. The page is not signed; its text only informs.
func errataClasses(page string) map[string]string {
	classes := map[string]string{}
	for _, m := range errataClass.FindAllStringSubmatch(page, -1) {
		classes[m[1]] = map[string]string{"SECURITY": gatectl.ClassSecurity, "RELIABILITY": gatectl.ClassReliability}[m[2]]
	}
	return classes
}

var homepage = regexp.MustCompile(`^WWW: (https?://[A-Za-z0-9._~:/?#@!$&'()*+,;=%-]{1,300})$`)

// describePackage fills in what pkg_info -cd says about an installed
// package.
func describePackage(item *gatectl.UpdateItem, info string) {
	_, comment, _ := strings.Cut(info, "Comment:\n")
	comment, _, _ = strings.Cut(comment, "\n")
	item.Summary = clean(comment, 200)
	_, text, _ := strings.Cut(info, "Description:\n")
	var kept []string
	for l := range strings.SplitSeq(text, "\n") {
		if m := homepage.FindStringSubmatch(strings.TrimSpace(l)); m != nil {
			item.Homepage = m[1]
		} else if !strings.HasPrefix(l, "Maintainer: ") && !strings.HasPrefix(l, "WWW:") {
			kept = append(kept, l)
		}
	}
	item.Notes = clean(strings.Join(kept, "\n"), maxItemNotes)
}

// signedDate reads the date from the signature in the header of a package,
// "" without one. pkg_add checks the signature itself.
func signedDate(pkg io.Reader) string {
	// The signature is the comment of the gzip header. With its list of
	// checksums it is longer than package gzip accepts; the date comes first.
	head := make([]byte, 2<<10)
	n, _ := io.ReadFull(pkg, head)
	head = head[:n]
	if n < 10 || !bytes.HasPrefix(head, []byte{0x1f, 0x8b, 8, 0x10}) {
		return ""
	}
	text, _, _ := bytes.Cut(head[10:], []byte{0})
	for l := range strings.SplitSeq(string(text), "\n") {
		if v, ok := strings.CutPrefix(l, "date="); ok {
			if d, err := time.Parse(time.RFC3339, v); err == nil {
				return d.Format(time.DateOnly)
			}
		}
	}
	return ""
}

// pkgStep is one step of pkg_add: packages that are replaced and those that
// come, as "name-version".
type pkgStep struct{ old, next []string }

// pkgPlan reads the steps from the output of pkg_add -n -u, new dependencies
// included. A line names the packages before the last colon it depends on:
// "squid-7.8p0v0->7.9: ok", "squid-7.9:tdb-1.5: ok".
func pkgPlan(out string) ([]pkgStep, error) {
	var steps []pkgStep
	for l := range strings.SplitSeq(out, "\n") {
		l, ok := strings.CutSuffix(strings.TrimSpace(l), ": ok")
		if !ok || strings.Contains(l, " ") { // "Read shared items: ok"
			continue
		}
		l = l[strings.LastIndex(l, ":")+1:]
		if i := strings.LastIndex(l, "]"); i >= 0 {
			l = l[i+1:]
		}
		names := func(list string) []string {
			return slices.DeleteFunc(strings.Split(list, "+"), func(n string) bool { return n == "" })
		}
		var step pkgStep
		if old, next, update := strings.Cut(l, "->"); !update {
			step.next = names(old)
		} else if m := packageName.FindStringSubmatch(old + ".tgz"); m != nil && next != "" && next[0] >= '0' && next[0] <= '9' {
			step = pkgStep{old: []string{old}, next: []string{m[1] + "-" + next}}
		} else {
			step = pkgStep{old: names(old), next: names(next)}
		}
		for _, n := range step.next {
			if !packageName.MatchString(n + ".tgz") {
				return nil, gatectl.Errorf("unexpected answer of pkg_add: %s", clean(l, 200))
			}
		}
		steps = append(steps, step)
	}
	return steps, nil
}

// pkgFiles returns the names of the packages pkg_add -n -u would install.
func pkgFiles(out string) ([]string, error) {
	steps, err := pkgPlan(out)
	var names []string
	for _, step := range steps {
		for _, n := range step.next {
			if !slices.Contains(names, n) {
				names = append(names, n)
			}
		}
	}
	return names, err
}

// clean keeps printable text and newlines, at most limit bytes.
func clean(s string, limit int) string {
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "?")
	}
	s = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' || unicode.IsPrint(r) {
			return r
		}
		return -1
	}, s)
	s = strings.TrimSpace(s)
	if len(s) > limit {
		cut := limit
		for cut > 0 && !utf8.RuneStart(s[cut]) {
			cut--
		}
		s = strings.TrimSpace(s[:cut]) + "\n…"
	}
	return s
}

// releaseNotes reads the release notes of an unpacked product bundle.
func releaseNotes(bundle string) (string, error) {
	data, err := os.ReadFile(filepath.Join(bundle, notesFile))
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return clean(string(data), maxNotes), nil
}

// pkgUpdates lists the packages pkg_add -n -u would install, with the
// version they replace, for the approval. A new dependency replaces none.
func pkgUpdates(out string) ([]gatectl.UpdateItem, error) {
	steps, err := pkgPlan(out)
	var items []gatectl.UpdateItem
	for _, step := range steps {
		for _, n := range step.next {
			m := packageName.FindStringSubmatch(n + ".tgz")
			item := gatectl.UpdateItem{Kind: gatectl.UpdatePackages, Name: m[1], To: m[2]}
			for _, o := range step.old {
				if f := packageName.FindStringSubmatch(o + ".tgz"); f != nil && f[1] == m[1] {
					item.From = f[2]
				}
			}
			if len(items) < maxItems && !slices.ContainsFunc(items, func(i gatectl.UpdateItem) bool { return i.Name == item.Name && i.To == item.To }) {
				items = append(items, item)
			}
		}
	}
	return items, err
}

// errNotFound is the answer 404 of a server.
var errNotFound = gatectl.Errorf("not found on the server (404)")

// notFound reports whether ftp(1) failed because the server does not have
// the file.
func notFound(output string) bool {
	return strings.HasSuffix(strings.TrimSpace(output), ": 404 Not Found")
}

// settleReboot takes back the request for a reboot when the system was
// started after the installation, and marks a successful one as effective.
func settleReboot(run *gatectl.UpdateRun, boot time.Time) {
	if !run.Finished.IsZero() && boot.After(run.Finished) {
		run.Reboot, run.Rebooted = false, run.State == "done"
	}
}

// pkgSteps returns the arguments of the pkg_add calls that update the given
// packages. pkg_add replaces quirks on its own before everything else and
// then fails to find the version it was asked to update, so quirks goes
// first and without -u.
func pkgSteps(stems []string) [][]string {
	var steps [][]string
	rest := []string{"-Iu"}
	for _, s := range stems {
		if s == "quirks" {
			steps = append(steps, []string{"-I", s})
		} else {
			rest = append(rest, s)
		}
	}
	if len(rest) > 1 {
		steps = append(steps, rest)
	}
	return steps
}

// noUpdate starts the note of pkg_add on a package without a newer version.
const noUpdate = "Couldn't find updates for "

// pkgOutcome judges the output of pkg_add -u. With only some packages at
// hand (an upload, a stable mirror) pkg_add finds no update for unchanged
// dependencies and exits with an error after updating the rest. That and
// its notes on configuration files are no failure; any other line in a
// failed run is. Whether something was updated the caller decides: from
// the plan lines of a dry run, from pkg_info after an installation.
// A failure without that explanation stays one, above all of a pkg_add that
// was killed. It returns the notes for the administrator.
func pkgOutcome(out string, err error) ([]gatectl.Text, error) {
	var notes []gatectl.Text
	var exit *exec.ExitError
	explained := err == nil || strings.Contains(out, noUpdate) && errors.As(err, &exit) && exit.ExitCode() > 0
	for l := range strings.SplitSeq(out, "\n") {
		l = strings.TrimSpace(l)
		switch {
		case l == "", strings.HasPrefix(l, "--- "), strings.HasPrefix(l, "$ "), pkgDone.MatchString(l), pkgSigned.MatchString(l):
		case strings.HasPrefix(l, noUpdate), strings.HasPrefix(l, "You should also check "):
			notes = append(notes, gatectl.Plain(clean(l, 200)))
		default:
			if err != nil {
				return nil, gatectl.Errorf("%w: %s", err, clean(l, 300))
			}
		}
	}
	if !explained {
		return nil, err
	}
	return notes, nil
}

// openItems returns the updates of a search that are not installed yet.
// packages are the installed ones with their version. Of a package whose
// version stays the same only done tells that it was updated.
func openItems(items []gatectl.UpdateItem, patches, packages, done []string) []gatectl.UpdateItem {
	return slices.DeleteFunc(items, func(i gatectl.UpdateItem) bool {
		switch {
		case i.Kind == gatectl.UpdateSystem:
			return slices.Contains(patches, i.Name)
		case i.Kind != gatectl.UpdatePackages || len(packages) == 0:
			return false
		case i.From == "": // a new dependency
			return slices.Contains(packages, i.Name+"-"+i.To)
		case i.From == i.To:
			return slices.Contains(done, i.Name)
		}
		return !slices.Contains(packages, i.Name+"-"+i.From)
	})
}

// archiveFiles reads a gzip compressed tar archive to its end and returns
// the names of its files. A truncated or damaged archive is an error.
func archiveFiles(r io.Reader) ([]string, error) {
	z, err := gzip.NewReader(r)
	if err != nil {
		return nil, err
	}
	var names []string
	t := tar.NewReader(z)
	for {
		h, err := t.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		if h.Typeflag != tar.TypeDir {
			names = append(names, h.Name)
		}
	}
	if len(names) == 0 {
		return nil, gatectl.Errorf("the archive is empty")
	}
	// The checksum follows the end of the tar archive.
	_, err = io.Copy(io.Discard, z)
	return names, err
}

// systemFiles picks the files of a gateOS backup that belong to its version:
// programs and templates. The configuration of the system stays as it is.
func systemFiles(names []string) []string {
	return slices.DeleteFunc(slices.Clone(names), func(n string) bool {
		for _, dir := range []string{"usr/local/", "etc/gateos/templates/", "etc/gateos/extensions/"} {
			if strings.HasPrefix(n, dir) {
				return false
			}
		}
		return true
	})
}

// patchIDs reads the patch ids of syspatch -c or -l.
func patchIDs(out string) []string {
	var ids []string
	for l := range strings.SplitSeq(out, "\n") {
		if l = strings.TrimSpace(l); patchID.MatchString(l) {
			ids = append(ids, l)
		}
	}
	return ids
}

// errataURL is the public list of the errata of a release ("8.0").
func errataURL(release string) string {
	return "https://www.openbsd.org/errata" + strings.ReplaceAll(release, ".", "") + ".html"
}

// checkSourceURL checks the address of the release directory of a product.
func checkSourceURL(text string) (string, error) {
	address, ok := gatectl.SourceURL(text)
	if !ok {
		return "", gatectl.Errorf("invalid address of the releases, expected http(s)://host/path")
	}
	return address, nil
}

// elfMachines are the ELF machine numbers of the supported architectures.
var elfMachines = map[string]uint16{"amd64": 62, "arm64": 183, "i386": 3}

// checkArch refuses a binary patch with programs of another architecture:
// the signed checksum list names no architecture, and the patches of all
// architectures of a release carry the same signature key.
//
// It also reports whether the patch applies to this system, by the rule of
// syspatch: a patch none of whose files exists on the system belongs to a
// set that is not installed and is skipped.
func checkArch(r io.Reader, machine string, onSystem func(string) bool) (bool, error) {
	want, ok := elfMachines[machine]
	if !ok {
		return false, gatectl.Errorf("architecture %s is not supported", machine)
	}
	gz, err := gzip.NewReader(r)
	if err != nil {
		return false, err
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	applies := false
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return applies, nil
		}
		if err != nil {
			return false, err
		}
		if h.Typeflag != tar.TypeReg {
			continue
		}
		if !applies && onSystem(path.Clean("/"+h.Name)) {
			applies = true
		}
		var head [20]byte
		if n, _ := io.ReadFull(tr, head[:]); n < len(head) || string(head[:4]) != "\x7fELF" {
			continue
		}
		var got uint16
		switch head[5] {
		case 1:
			got = binary.LittleEndian.Uint16(head[18:])
		case 2:
			got = binary.BigEndian.Uint16(head[18:])
		}
		if got != want {
			return false, gatectl.Errorf("%s is for another architecture than %s", h.Name, machine)
		}
	}
}

// maxItemsNotes limits the errata texts of all items together, so the plan
// fits into one answer; the rest keep their public link.
const maxItemsNotes = 96 << 10

func fitNotes(items []gatectl.UpdateItem, release string) {
	total := 0
	for i := range items {
		total += len(items[i].Notes)
		if total > maxItemsNotes {
			items[i].Notes = ""
		}
		if items[i].Notes == "" {
			items[i].NotesURL = errataURL(release)
		}
	}
}

// installedStems returns the stems of package names (one per line).
func installedStems(names string) []string {
	var out []string
	for n := range strings.FieldsSeq(names) {
		if m := packageName.FindStringSubmatch(n + ".tgz"); m != nil {
			out = append(out, m[1])
		}
	}
	return out
}

// mirrorHost returns where a request to the mirror goes first: to the HTTP
// proxy or to the mirror itself; "" for a local mirror.
func mirrorHost(mirror, proxy string) (host, port string) {
	if proxy != "" {
		proxy = proxy[strings.LastIndex(proxy, "@")+1:]
		if h, p, err := net.SplitHostPort(proxy); err == nil {
			return h, p
		}
		return proxy, "80"
	}
	u, err := url.Parse(mirror)
	if err != nil || u.Scheme != "http" && u.Scheme != "https" {
		return "", ""
	}
	if port = u.Port(); port == "" {
		port = u.Scheme
	}
	return u.Hostname(), port
}
