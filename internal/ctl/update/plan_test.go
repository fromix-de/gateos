package update

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fromix-de/libgate/gatectl"
)

func TestClassify(t *testing.T) {
	cases := []struct {
		name  string
		files []string
		kind  string
		err   string
	}{
		{"product", []string{"patchgate-openbsd-amd64.tar.gz", "SHA256.sig"}, gatectl.UpdateProduct, ""},
		{"product without signature", []string{"patchgate-openbsd-amd64.tar.gz"}, "", "SHA256.sig"},
		{"two products", []string{"patchgate-openbsd-amd64.tar.gz", "gateos-openbsd-amd64.tar.gz", "SHA256.sig"}, "", "more than one"},
		{"patches", []string{"SHA256.sig", "syspatch80-001_ssl.tgz", "syspatch80-002_kernel.tgz", "001_ssl.patch.sig"}, gatectl.UpdateSystem, ""},
		{"patches with unsigned list", []string{"SHA256", "SHA256.sig", "syspatch80-001_ssl.tgz"}, gatectl.UpdateSystem, ""},
		{"unsigned list only", []string{"SHA256"}, "", "no update"},
		{"patches without signature", []string{"syspatch80-001_ssl.tgz"}, "", "SHA256.sig"},
		{"patches of two releases", []string{"SHA256.sig", "syspatch80-001_ssl.tgz", "syspatch79-004_x.tgz"}, "", "different OpenBSD"},
		{"packages", []string{"squid-7.1p0-ldap.tgz", "py3-cryptography-41.0.7.tgz", "quirks-7.14.tgz"}, gatectl.UpdatePackages, ""},
		{"packages with list", []string{"squid-7.1.tgz", "SHA256.sig"}, "", "own signature"},
		{"package twice", []string{"squid-7.1.tgz", "squid-7.2.tgz"}, "", "more than once"},
		{"mixed", []string{"squid-7.1.tgz", "syspatch80-001_ssl.tgz", "SHA256.sig"}, "", "separately"},
		{"unknown", []string{"readme.txt"}, "", "unknown files"},
		{"path", []string{"../etc/passwd"}, "", "not permitted"},
		{"hidden", []string{".profile"}, "", "not permitted"},
		{"nothing", nil, "", "no files"},
		{"errata only", []string{"001_ssl.patch.sig"}, "", "no update"},
	}
	for _, c := range cases {
		u, err := classify(c.files)
		if c.err != "" {
			if err == nil || !strings.Contains(err.Error(), c.err) {
				t.Errorf("%s: error %v, want %q", c.name, err, c.err)
			}
			continue
		}
		if err != nil || u.kind != c.kind {
			t.Errorf("%s: kind %q, error %v", c.name, u.kind, err)
		}
	}
	u, _ := classify([]string{"SHA256.sig", "syspatch80-001_ssl.tgz", "001_ssl.patch.sig"})
	if u.release != "80" || u.patches["001_ssl"] != "syspatch80-001_ssl.tgz" || u.errata["001_ssl"] != "001_ssl.patch.sig" {
		t.Errorf("patches classified as %+v", u)
	}
	u, _ = classify([]string{"squid-7.1p0-ldap.tgz", "py3-cryptography-41.0.7.tgz"})
	if u.pkgs["squid"] == "" || u.pkgs["py3-cryptography"] == "" {
		t.Errorf("package stems %v", u.pkgs)
	}
}

func TestNewerVersion(t *testing.T) {
	for _, c := range []struct {
		installed, release string
		ok                 bool
	}{
		{"1.2.0", "1.3.0", true},
		{"1.2.9", "1.10.0", true},
		{"1.2.0", "2.0.0", true},
		{"1.2.0", "1.2.1", true},
		{"dev-net2", "1.0.0", true},
		{"?", "1.0.0", true},
		{"1.2.0", "1.2.0", false},
		{"1.3.0", "1.2.9", false},
		{"2.0.0", "1.9.9", false},
		{"1.2.0", "dev-x", false},
		{"1.2.0", "1.3", false},
	} {
		if err := newerVersion(c.installed, c.release); (err == nil) != c.ok {
			t.Errorf("%s -> %s: %v", c.installed, c.release, err)
		}
	}
}

func TestMissingPatches(t *testing.T) {
	list := sha256List(strings.Repeat("x", 3) + "\n" +
		"SHA256 (syspatch80-001_ssl.tgz) = " + strings.Repeat("a", 64) + "\n" +
		"SHA256 (syspatch80-002_kernel.tgz) = " + strings.Repeat("b", 64) + "\n" +
		"SHA256 (syspatch80-003_x11.tgz) = " + strings.Repeat("c", 64) + "\n" +
		"SHA256 (syspatch79-009_old.tgz) = " + strings.Repeat("d", 64) + "\n" +
		"SHA256 (broken) = zz\n")
	if len(list) != 4 {
		t.Fatalf("list %v", list)
	}
	got := missingPatches(list, "80", patchIDs("001_ssl\n\n"))
	if strings.Join(got, " ") != "002_kernel 003_x11" {
		t.Errorf("missing %v", got)
	}
	if got := missingPatches(list, "80", []string{"001_ssl", "002_kernel", "003_x11"}); len(got) != 0 {
		t.Errorf("all installed: %v", got)
	}
}

func TestErrataText(t *testing.T) {
	patch := "OpenBSD 8.0 errata 001, May 6, 2026:\n\nIn libssl a crafted record could\x07 crash a server.\n\n" +
		"Apply by doing:\n    signify -Vep /etc/signify/openbsd-80-base.pub -x 001_ssl.patch.sig \\\n" +
		"Index: lib/libssl/ssl.c\n--- a\n+++ b\n"
	got := errataText(patch)
	if !strings.HasPrefix(got, "OpenBSD 8.0 errata 001") || !strings.Contains(got, "crash a server.") ||
		strings.Contains(got, "Apply") || strings.Contains(got, "\x07") {
		t.Errorf("errata text %q", got)
	}
	long := errataText(strings.Repeat("ä", 5000))
	if len(long) > maxItemNotes+8 || !strings.HasSuffix(long, "…") {
		t.Errorf("long text: %d bytes", len(long))
	}
}

func TestPkgUpdates(t *testing.T) {
	out := "quirks-7.14 signed on 2026-12-01T10:00:00Z\nsquid-7.1p0->7.2p0: ok\nlibiconv-1.17->1.18: ok\n" +
		"py3-cryptography-41.0.7->42.0.1: ok\nRead shared items: ok\n"
	items, err := pkgUpdates(out)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 3 || items[0] != (gatectl.UpdateItem{Kind: gatectl.UpdatePackages, Name: "squid", From: "7.1p0", To: "7.2p0"}) ||
		items[2].Name != "py3-cryptography" || items[2].To != "42.0.1" {
		t.Errorf("items %+v", items)
	}
	if got := installedStems("squid-7.1p0-ldap\npy3-cryptography-41.0.7\nquirks-7.14"); strings.Join(got, " ") != "squid py3-cryptography quirks" {
		t.Errorf("stems %v", got)
	}
}

func tarball(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var b bytes.Buffer
	gz := gzip.NewWriter(&b)
	tw := tar.NewWriter(gz)
	for name, data := range files {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o555, Size: int64(len(data)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func elf(machine uint16) []byte {
	h := make([]byte, 64)
	copy(h, "\x7fELF")
	h[4], h[5] = 2, 1 // 64 bit, little endian
	h[18], h[19] = byte(machine), byte(machine>>8)
	return h
}

func TestCheckArch(t *testing.T) {
	all := func(string) bool { return true }
	amd64 := tarball(t, map[string][]byte{"usr/lib/libssl.so.60.0": elf(62), "etc/x.conf": []byte("text")})
	if applies, err := checkArch(bytes.NewReader(amd64), "amd64", all); err != nil || !applies {
		t.Errorf("amd64 patch refused: %v %v", applies, err)
	}
	arm := tarball(t, map[string][]byte{"usr/lib/libssl.so.60.0": elf(183)})
	if _, err := checkArch(bytes.NewReader(arm), "amd64", all); err == nil || !strings.Contains(err.Error(), "another architecture") {
		t.Errorf("arm64 patch on amd64: %v", err)
	}
	if _, err := checkArch(bytes.NewReader(tarball(t, map[string][]byte{"etc/a": []byte("x")})), "amd64", all); err != nil {
		t.Errorf("patch without programs: %v", err)
	}
	if _, err := checkArch(bytes.NewReader([]byte("no gzip")), "amd64", all); err == nil {
		t.Error("broken archive accepted")
	}
	if _, err := checkArch(bytes.NewReader(amd64), "sparc64", all); err == nil {
		t.Error("unknown architecture accepted")
	}
	// The rule of syspatch: a patch applies when one of its files exists.
	x := tarball(t, map[string][]byte{"usr/X11R6/lib/libX11.so.18.0": elf(62), "usr/X11R6/lib/libXt.so.12.0": elf(62)})
	var asked []string
	onSystem := func(p string) bool { asked = append(asked, p); return p == "/etc/x.conf" }
	if applies, err := checkArch(bytes.NewReader(x), "amd64", onSystem); err != nil || applies {
		t.Errorf("patch of a set that is not installed: %v %v", applies, err)
	}
	if len(asked) != 2 || !strings.HasPrefix(asked[0], "/usr/X11R6/lib/") {
		t.Errorf("checked paths %v", asked)
	}
	if applies, _ := checkArch(bytes.NewReader(amd64), "amd64", onSystem); !applies {
		t.Error("patch with one installed file skipped")
	}
}

func TestFitNotes(t *testing.T) {
	items := make([]gatectl.UpdateItem, 20)
	for i := range items {
		items[i] = gatectl.UpdateItem{Name: "x", Notes: strings.Repeat("n", maxItemNotes)}
	}
	items[3].Notes = ""
	fitNotes(items, "8.0")
	total := 0
	for i, it := range items {
		total += len(it.Notes)
		if it.Notes == "" && it.NotesURL != "https://www.openbsd.org/errata80.html" {
			t.Errorf("item %d without text has no link", i)
		}
		if it.Notes != "" && it.NotesURL != "" {
			t.Errorf("item %d has text and link", i)
		}
	}
	if total > maxItemsNotes {
		t.Errorf("notes %d bytes", total)
	}
}

func TestReleaseNotes(t *testing.T) {
	dir := t.TempDir()
	if notes, err := releaseNotes(dir); err != nil || notes != "" {
		t.Errorf("without notes: %q %v", notes, err)
	}
	if err := os.WriteFile(filepath.Join(dir, notesFile), []byte("# patchGate 1.3.0\n\n- Neu: Web-Updates\x1b[31m\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	notes, err := releaseNotes(dir)
	if err != nil || !strings.Contains(notes, "Web-Updates") || strings.Contains(notes, "\x1b") {
		t.Errorf("notes %q %v", notes, err)
	}
}

// TestPkgOutcome: output of pkg_add -Iun on OpenBSD 8.0 with only the new
// squid package at hand.
func TestPkgOutcome(t *testing.T) {
	failed := exec.Command(os.Args[0], "-no-such-flag").Run() // ends with an exit code
	dryRun := "squid-7.7p0v0->7.8p0v0: ok\n--- -squid-7.7p0v0 -------------------\nYou should also check /etc/squid/squid.conf (which was modified)\nCouldn't find updates for tdb-1.4.15"
	notes, err := pkgOutcome(dryRun, failed)
	if err != nil || len(notes) != 2 || !strings.Contains(notes[1].String(), "tdb-1.4.15") {
		t.Errorf("partial update: %v %v", notes, err)
	}
	// The installation prints no plan lines; the command line comes from
	// the log of gatectl.
	install := "$ /usr/sbin/pkg_add -Iu squid\n--- -squid-7.7p0v0 -------------------\nYou should also check /etc/squid/squid.conf (which was modified)\nCouldn't find updates for tdb-1.4.15\n"
	if _, err := pkgOutcome(install, failed); err != nil {
		t.Errorf("installation: %v", err)
	}
	if notes, err := pkgOutcome("Couldn't find updates for tdb-1.4.15", failed); err != nil || len(notes) != 1 {
		t.Errorf("nothing newer: %v %v", notes, err)
	}
	quirks := "quirks-7.228 signed on 2026-12-26T14:58:44Z\nquirks-7.227->7.228: ok\n[quirks-7.228]quirks-7.227->: ok\nCouldn't find updates for updatedb-0p0"
	if notes, err := pkgOutcome(quirks, failed); err != nil || len(notes) != 1 {
		t.Errorf("quirks alone: %v %v", notes, err)
	}
	if _, err := pkgOutcome("squid-7.7p0v0->7.8p0v0: ok\nCan't install squid-7.8p0v0: conflicts", failed); err == nil {
		t.Error("other error accepted")
	}
	// A search that was killed or got no answer has found nothing out.
	for _, out := range []string{"", "quirks-7.228 signed on 2026-12-26T14:58:44Z"} {
		if _, err := pkgOutcome(out, failed); err == nil {
			t.Errorf("failure without a reason accepted: %q", out)
		}
	}
	if _, err := pkgOutcome("Couldn't find updates for tdb-1.4.15", errors.New("signal: killed")); err == nil {
		t.Error("killed pkg_add accepted")
	}
	if notes, err := pkgOutcome("", nil); err != nil || len(notes) != 0 {
		t.Errorf("nothing to do: %v %v", notes, err)
	}
	if _, err := pkgOutcome("unexpected text", nil); err != nil {
		t.Errorf("success with other text: %v", err)
	}
}

func TestMirrorHost(t *testing.T) {
	for _, c := range [][4]string{
		{"https://cdn.openbsd.org/pub/OpenBSD", "", "cdn.openbsd.org", "https"},
		{"http://mirror.example:8080/pub", "", "mirror.example", "8080"},
		{"https://cdn.openbsd.org/pub/OpenBSD", "user:p@ss@192.0.2.3:3128", "192.0.2.3", "3128"},
		{"file:///var/db/mirror", "", "", ""}, {"", "", "", ""},
	} {
		if host, port := mirrorHost(c[0], c[1]); host != c[2] || port != c[3] {
			t.Errorf("%q: %s %s", c, host, port)
		}
	}
}

func TestDescribePatch(t *testing.T) {
	text := "OpenBSD 8.0 errata 016, November 4, 2026:\n\nTCP SACK packets could crash the kernel remotely.\n\nApply by doing:\n    signify -Vep x\n\n" +
		"And then rebuild and install a new kernel:\n    make\n\nIndex: sys/netinet/tcp_output.c\nAnd then rebuild and install nothing:\n"
	var item gatectl.UpdateItem
	describePatch(&item, text)
	if item.Date != "2026-11-04" || !item.Kernel || item.Summary != "kernel" || !strings.Contains(item.Notes, "SACK") {
		t.Errorf("kernel patch %+v", item)
	}
	item = gatectl.UpdateItem{}
	describePatch(&item, strings.ReplaceAll(text, "a new kernel", "libexpat"))
	if item.Kernel || item.Summary != "libexpat" {
		t.Errorf("library patch %+v", item)
	}
	item = gatectl.UpdateItem{}
	describePatch(&item, "other text")
	if item.Date != "" || item.Kernel || item.Summary != "" {
		t.Errorf("unknown form %+v", item)
	}
}

func TestErrataClasses(t *testing.T) {
	got := errataClasses(`<li id="p040_smtpddns">
<strong>040: SECURITY FIX: December 24, 2026</strong>
<li id="p042_ixlro">
<strong>042: RELIABILITY FIX: December 24, 2026</strong>
<li id="p043_x"><strong>043: OTHER FIX: x</strong>`)
	if len(got) != 2 || got["040_smtpddns"] != gatectl.ClassSecurity || got["042_ixlro"] != gatectl.ClassReliability {
		t.Errorf("%v", got)
	}
}

func TestDescribePackage(t *testing.T) {
	var item gatectl.UpdateItem
	describePackage(&item, "Information for inst:squid-7.8p0v0\n\nComment:\nWWW and FTP proxy cache\n\nDescription:\nSquid is a proxy.\n\nMaintainer: A <a@example.org>\n\nWWW: https://www.squid-cache.org/\n")
	if item.Summary != "WWW and FTP proxy cache" || item.Homepage != "https://www.squid-cache.org/" || item.Notes != "Squid is a proxy." {
		t.Errorf("%+v", item)
	}
	item = gatectl.UpdateItem{}
	describePackage(&item, "Description:\nx\nWWW: javascript:alert(1)\n")
	if item.Homepage != "" {
		t.Errorf("homepage %q", item.Homepage)
	}
}

func TestSignedDate(t *testing.T) {
	var b bytes.Buffer
	gz := gzip.NewWriter(&b)
	gz.Comment = "untrusted comment: verify with openbsd-80-pkg.pub\nRWQ=\ndate=2026-12-26T14:58:44Z\nkey=/etc/signify/openbsd-80-pkg.sec\n\n" + strings.Repeat("0123456789abcdef", 100)
	_, _ = gz.Write([]byte("x"))
	gz.Close()
	if got := signedDate(&b); got != "2026-12-26" {
		t.Errorf("%q", got)
	}
	if got := signedDate(strings.NewReader("no package")); got != "" {
		t.Errorf("%q", got)
	}
}

func TestPkgFiles(t *testing.T) {
	out := "quirks-7.228 signed on 2026-12-26T14:58:44Z\nquirks-7.227->7.228: ok\nsquid-7.8p0v0->7.9v0:tdb-1.4.16: ok\n" +
		"squid-7.8p0v0->7.9v0: ok\nsquid-7.8p0v0->7.9v0:tdb-1.4.16: ok\n[libtalloc-2.4.3]a-1.0+b-2.0->c-3.0: ok\nRead shared items: ok\nCouldn't find updates for x-1\n"
	got, err := pkgFiles(out)
	var items []string
	updates, _ := pkgUpdates(out)
	for _, i := range updates {
		items = append(items, i.Name+" "+i.From+">"+i.To)
	}
	if want := []string{"quirks 7.227>7.228", "tdb >1.4.16", "squid 7.8p0v0>7.9v0", "c >3.0"}; !slices.Equal(items, want) {
		t.Errorf("updates %q, want %q", items, want)
	}
	if want := "quirks-7.228 tdb-1.4.16 squid-7.9v0 c-3.0"; err != nil || strings.Join(got, " ") != want {
		t.Errorf("%v %v", got, err)
	}
	if got, err := pkgFiles("quirks-7.228 signed on 2026-12-26T14:58:44Z"); err != nil || len(got) != 0 {
		t.Errorf("nothing: %v %v", got, err)
	}
	if got, err := pkgFiles("../../x->y: ok"); err == nil {
		t.Errorf("accepted %v", got)
	}
}

func TestPkgSteps(t *testing.T) {
	for _, c := range []struct{ stems, want string }{
		{"quirks", "[[-I quirks]]"},
		{"squid", "[[-Iu squid]]"},
		{"libxml quirks squid", "[[-I quirks] [-Iu libxml squid]]"},
	} {
		if got := fmt.Sprint(pkgSteps(strings.Fields(c.stems))); got != c.want {
			t.Errorf("%s: %s, want %s", c.stems, got, c.want)
		}
	}
}

func TestNotFound(t *testing.T) {
	if !notFound("gatectl: Error retrieving https://github.com/x/releases/latest/download/SHA256.sig: 404 Not Found\n") {
		t.Error("404 not recognised")
	}
	for _, other := range []string{"", "ftp: connect: Permission denied", "Error retrieving https://x/404 Not Found/y: 403 Forbidden"} {
		if notFound(other) {
			t.Errorf("%q taken for 404", other)
		}
	}
}

func TestSettleReboot(t *testing.T) {
	end := time.Date(2026, 12, 27, 15, 29, 46, 0, time.UTC)
	for _, c := range []struct {
		state            string
		finished, boot   time.Time
		reboot, rebooted bool
	}{
		{"done", end, end.Add(-time.Hour), true, false},
		{"done", end, end.Add(4 * time.Minute), false, true},
		{"failed", end, end.Add(4 * time.Minute), false, false},
		{"running", time.Time{}, end, true, false},
	} {
		run := gatectl.UpdateRun{State: c.state, Reboot: true, Finished: c.finished}
		if settleReboot(&run, c.boot); run.Reboot != c.reboot || run.Rebooted != c.rebooted {
			t.Errorf("finished %s, booted %s: %+v", c.finished, c.boot, run)
		}
	}
}
