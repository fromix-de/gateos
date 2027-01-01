//go:build openbsd

package update

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/fromix-de/gateos/internal/command"
	"github.com/fromix-de/gateos/internal/ctl/syslog"
	"github.com/fromix-de/gateos/internal/ctl/sysset"
	"github.com/fromix-de/libgate/gatectl"
)

// Updates from the internet or an internal mirror, in three separate
// steps: the search lists what is available and installs and keeps nothing,
// the download fetches the files of one kind into stagedDir and checks
// them like uploaded ones, and the installation uses only these files.

const (
	maxProduct = 512 << 20 // release archive
	maxList    = 1 << 20   // signed list of a directory
	maxErrata  = 4 << 20   // errata patch or page
)

func mirrorURL() string {
	if m := sysset.Mirror(); m != "" {
		return strings.TrimRight(m, "/")
	}
	return gatectl.DefaultMirror
}

// WebSearch starts a search for updates.
func WebSearch(req gatectl.UpdateRequest) error {
	if err := checkRequest(req); err != nil {
		return err
	}
	return startJob(req, gatectl.JobSearch, gatectl.Textf("search for updates"))
}

// WebFetch starts the download and check of the updates of one kind.
func WebFetch(req gatectl.UpdateRequest) error {
	if err := checkRequest(req); err != nil {
		return err
	}
	var text gatectl.Text
	switch req.Kind {
	case gatectl.UpdateProduct:
		text = gatectl.Textf("download the release of %s", req.Product)
	case gatectl.UpdateSystem:
		text = gatectl.Textf("download the system patches")
	case gatectl.UpdatePackages:
		text = gatectl.Textf("download the package updates")
	default:
		return gatectl.Errorf("unknown kind of update")
	}
	return startJob(req, req.Kind, text)
}

func startJob(req gatectl.UpdateRequest, kind string, text gatectl.Text) error {
	// A log of its own: that of the last installation stays.
	return start(jobLog, func(st *webState) (*gatectl.UpdateRun, error) {
		st.Job, st.Task = &gatectl.UpdateRun{Kind: kind, Summary: text}, &req
		return st.Job, nil
	})
}

// webJob carries out the search or download of the state file. Done, it
// leaves its result, the list or the plan; failed, it stays as Job.
func webJob(r runner, st webState) error {
	job := *st.Job
	var err error
	switch {
	case st.Task == nil:
		err = gatectl.Errorf("no job")
	case job.Kind == gatectl.JobSearch:
		st.Latest = search(r, *st.Task)
		st.Job, st.Task = nil, nil
	default:
		task := *st.Task
		// The state file keeps the job as running until the check has ended.
		err = st.stage(r, gatectl.SourceOnline, func(r runner) (*gatectl.UpdatePlan, *staged, error) {
			switch task.Kind {
			case gatectl.UpdateProduct:
				return fetchProduct(r, task.Product, task.URL)
			case gatectl.UpdateSystem:
				return fetchPatches(r)
			}
			return fetchPackages(r)
		})
	}
	state := "done"
	if err != nil {
		state = "failed"
		job.State, job.Step, job.Error, job.Finished = state, gatectl.Text{}, gatectl.TextOf(err), time.Now()
		st.Job, st.Task = &job, nil
	}
	syslog.Logf("update through the web interface: %s: %s %v", job.Summary, state, gatectl.TextOf(err))
	return st.save()
}

// WebLatest searches and waits for the result.
func WebLatest(req gatectl.UpdateRequest) (*gatectl.UpdateLatest, error) {
	if err := checkRequest(req); err != nil {
		return nil, err
	}
	l, err := lock()
	if err != nil {
		return nil, err
	}
	defer l.Close()
	latest := search(runner{out: io.Discard, net: updateNet()}, req)
	st := loadState()
	st.Latest = latest
	return latest, st.save()
}

// WebTest reports whether the mirror and the release directory of the
// product answer on the configured way.
func WebTest(req gatectl.UpdateRequest) (gatectl.Text, error) {
	r := runner{out: io.Discard, net: updateNet()}
	way := gatectl.Textf("directly")
	if p := sysset.Proxy(); p.Host != "" {
		way = gatectl.Textf("through the proxy %s", p.Address())
	}
	if err := r.reachable(); err != nil {
		return gatectl.Text{}, err
	}
	rel, machine, err := osRelease()
	if err != nil {
		return gatectl.Text{}, err
	}
	if err = r.fetch(mirrorURL()+"/syspatch/"+rel+"/"+machine+"/SHA256.sig", io.Discard, maxList); err != nil {
		return gatectl.Text{}, err
	}
	mirror := gatectl.Textf("The OpenBSD mirror answers (%s).", way)
	if req.URL == "" {
		return mirror, nil
	}
	base, err := checkSourceURL(req.URL)
	if err == nil {
		err = r.fetch(base+"/SHA256.sig", io.Discard, maxList)
	}
	if err != nil {
		return gatectl.Text{}, gatectl.Errorf("the OpenBSD mirror answers, the releases of the product do not: %w", err)
	}
	return gatectl.JoinText(" ", mirror, gatectl.Textf("The releases of the product answer.")), nil
}

// search lists what is available, with the result for each kind in Areas.
func search(r runner, req gatectl.UpdateRequest) *gatectl.UpdateLatest {
	latest := &gatectl.UpdateLatest{Product: req.Product, Checked: time.Now()}
	add := func(kind string, err error) {
		area := gatectl.UpdateArea{Kind: kind, Installed: installedText(kind, req.Product)}
		if errors.Is(err, errNotFound) {
			area.Note = gatectl.Textf("no release of %s is published at %s", req.Product, req.URL)
		} else if err != nil {
			area.Error = gatectl.TextOf(err)
		}
		latest.Areas = append(latest.Areas, area)
	}
	if req.URL != "" {
		r.progress(gatectl.Textf("searching for a release of %s", req.Product))
		v, err := latestVersion(r, req.Product, req.URL)
		if err == nil {
			latest.Version, latest.Installed = v, productVersion(req.Product)
			latest.Newer = newerVersion(latest.Installed, v) == nil
		}
		add(gatectl.UpdateProduct, err)
	}
	// Without an answer the tools of OpenBSD would wait for minutes each.
	if err := r.reachable(); err != nil {
		add(gatectl.UpdateSystem, err)
		add(gatectl.UpdatePackages, err)
		return latest
	}
	r.progress(gatectl.Textf("searching for system patches"))
	patches, rel, err := searchPatches(r)
	if err == nil {
		latest.Release, latest.Patches = rel, len(patches)
		latest.Items = append(latest.Items, patches...)
	}
	add(gatectl.UpdateSystem, mirrorError(err))
	r.progress(gatectl.Textf("searching for package updates"))
	packages, _, err := searchPackages(r)
	if err == nil {
		latest.Packages = len(packages)
		latest.Items = append(latest.Items, packages...)
	}
	add(gatectl.UpdatePackages, mirrorError(err))
	return latest
}

// mirrorError keeps a file missing on the mirror from being taken for a
// missing release: there it is a failure.
func mirrorError(err error) error {
	if errors.Is(err, errNotFound) {
		return errors.New(err.Error())
	}
	return err
}

// installedText describes what is installed of one kind; empty if it
// cannot be determined.
func installedText(kind, product string) gatectl.Text {
	switch kind {
	case gatectl.UpdateProduct:
		return gatectl.Plain(productVersion(product))
	case gatectl.UpdateSystem:
		rel, _, err := osRelease()
		list, e := command.Run(queryTime, "/usr/sbin/syspatch", "-l")
		if err != nil || e != nil {
			return gatectl.Text{}
		}
		if patches := strings.Fields(list); len(patches) > 0 {
			return gatectl.Textf("OpenBSD %s, last patch %s", rel, patches[len(patches)-1])
		}
		return gatectl.Textf("OpenBSD %s without patches", rel)
	case gatectl.UpdatePackages:
		if list, err := command.Run(queryTime, "/usr/sbin/pkg_info", "-q"); err == nil {
			return gatectl.Textf("%d packages", len(strings.Fields(list)))
		}
	}
	return gatectl.Text{}
}

// settle brings the result of the last search in line with what is installed
// now, after an installation or a restore of any kind. done names the
// packages an installation has dealt with.
func settle(l *gatectl.UpdateLatest, done []string) {
	if l == nil {
		return
	}
	for i := range l.Areas {
		if text := installedText(l.Areas[i].Kind, l.Product); !text.IsZero() {
			l.Areas[i].Installed = text
		}
	}
	if l.Version != "" {
		l.Installed = productVersion(l.Product)
		l.Newer = newerVersion(l.Installed, l.Version) == nil
	}
	// What cannot be determined stays open.
	patches, _ := command.Run(queryTime, "/usr/sbin/syspatch", "-l")
	packages, err := command.Run(queryTime, "/usr/sbin/pkg_info", "-q")
	if err != nil {
		packages = ""
	}
	l.Items = openItems(l.Items, strings.Fields(patches), strings.Fields(packages), done)
	l.Patches, l.Packages = 0, 0
	for _, i := range l.Items {
		switch i.Kind {
		case gatectl.UpdateSystem:
			l.Patches++
		case gatectl.UpdatePackages:
			l.Packages++
		}
	}
}

// settleState is settle for the state file.
func settleState(done []string) error {
	st := loadState()
	settle(st.Latest, done)
	return st.save()
}

// availablePatches asks syspatch for the patches that are not installed.
func availablePatches(r runner) ([]string, error) {
	out, err := r.query(true, nil, "/usr/sbin/syspatch", "-c")
	if err != nil {
		return nil, gatectl.Errorf("system patches cannot be determined, check mirror and proxy: %s", clean(lastLines(out, 4), 600))
	}
	return patchIDs(out), nil
}

// packageUpdates asks pkg_add for the packages it would install and returns
// its output as well.
func packageUpdates(r runner) ([]gatectl.UpdateItem, string, error) {
	out, err := r.query(true, nil, "/usr/sbin/pkg_add", "-Iun")
	if _, err = pkgOutcome(out, err); err != nil {
		return nil, "", gatectl.Errorf("package updates cannot be determined, check mirror and proxy: %s", err)
	}
	items, err := pkgUpdates(out)
	return items, out, err
}

// searchPatches lists the patches syspatch would install with their
// verified description. Descriptions of the last search are used again.
func searchPatches(r runner) ([]gatectl.UpdateItem, string, error) {
	ids, err := availablePatches(r)
	if err != nil {
		return nil, "", err
	}
	if len(ids) > maxItems {
		ids = ids[:maxItems]
	}
	rel, machine, err := osRelease()
	if err != nil || len(ids) == 0 {
		return nil, rel, err
	}
	known := map[string]gatectl.UpdateItem{}
	if last := loadState().Latest; last != nil && last.Release == rel {
		for _, i := range last.Items {
			if i.Kind == gatectl.UpdateSystem && i.Date != "" {
				known[i.Name] = i
			}
		}
	}
	tmp, err := os.MkdirTemp(workRoot, "errata-")
	if err != nil {
		return nil, rel, err
	}
	defer os.RemoveAll(tmp)
	items := make([]gatectl.UpdateItem, 0, len(ids))
	classes := false
	for _, id := range ids {
		item, ok := known[id]
		if !ok {
			item = gatectl.UpdateItem{Kind: gatectl.UpdateSystem, Name: id}
			file := filepath.Join(tmp, id+".patch.sig")
			err := fetchErrata(r, rel, machine, id, file)
			if err == nil {
				var text string
				if text, err = signedMessage(baseKey(rel), file); err == nil {
					describePatch(&item, text)
				}
			}
			if err != nil { // the page shows the patch without a description
				syslog.Logf("no description for the system patch %s: %v", id, gatectl.TextOf(err))
			}
		}
		classes = classes || item.Class == ""
		items = append(items, item)
	}
	if classes {
		classify := fetchClasses(r, rel)
		for i := range items {
			if c, ok := classify[items[i].Name]; ok {
				items[i].Class = c
			}
		}
	}
	fitNotes(items, rel)
	return items, rel, nil
}

func baseKey(rel string) string {
	return "/etc/signify/openbsd-" + strings.ReplaceAll(rel, ".", "") + "-base.pub"
}

// fetchErrata downloads the signed source patch with the description of a
// binary patch.
func fetchErrata(r runner, rel, machine, id, dst string) error {
	var err error
	for _, dir := range []string{"common", machine} {
		if err = fetchFile(r, mirrorURL()+"/patches/"+rel+"/"+dir+"/"+id+".patch.sig", dst, maxErrata); err == nil {
			return nil
		}
		_ = os.Remove(dst)
	}
	return err
}

// fetchClasses reads the errata page. It is asked only where the mirror is
// one of OpenBSD: with an internal mirror no other server is contacted.
func fetchClasses(r runner, rel string) map[string]string {
	host, _ := mirrorHost(mirrorURL(), "")
	if host != "openbsd.org" && !strings.HasSuffix(host, ".openbsd.org") {
		return nil
	}
	var page strings.Builder
	if err := r.fetch(errataURL(rel), &page, maxErrata); err != nil {
		syslog.Logf("no classes for the system patches: %v", gatectl.TextOf(err))
		return nil
	}
	return errataClasses(page.String())
}

// searchPackages lists the updates pkg_add would install and returns its
// output.
func searchPackages(r runner) ([]gatectl.UpdateItem, string, error) {
	items, out, err := packageUpdates(r)
	if err != nil {
		return nil, "", err
	}
	for i := range items {
		describeInstalled(&items[i])
	}
	return items, out, nil
}

// describeInstalled describes an update with the texts of the installed
// version of the package.
func describeInstalled(item *gatectl.UpdateItem) {
	if item.From == "" {
		return
	}
	if out, err := command.Run(queryTime, "/usr/sbin/pkg_info", "-cd", item.Name+"-"+item.From); err == nil {
		describePackage(item, out)
	}
	if exists("/etc/rc.d/" + item.Name) {
		item.Service = item.Name
	}
}

// fetchProduct downloads and checks a release of the product.
func fetchProduct(r runner, product, url string) (*gatectl.UpdatePlan, *staged, error) {
	base, err := checkSourceURL(url)
	if err != nil {
		return nil, nil, err
	}
	archive := ""
	for a, p := range products {
		if p == product {
			archive = a
		}
	}
	if archive == "" {
		return nil, nil, gatectl.Errorf("unknown product %q", product)
	}
	r.progress(gatectl.Textf("downloading %s", archive))
	for name, limit := range map[string]int64{archive: maxProduct, "SHA256.sig": maxList} {
		if err = fetchFile(r, base+"/"+name, filepath.Join(stagedDir, name), limit); err != nil {
			return nil, nil, err
		}
	}
	return checkProduct(r, archive)
}

// fetchPatches downloads the patches that are not installed, with their
// descriptions, and checks them.
func fetchPatches(r runner) (*gatectl.UpdatePlan, *staged, error) {
	rel, machine, err := osRelease()
	if err != nil {
		return nil, nil, err
	}
	base := mirrorURL() + "/syspatch/" + rel + "/" + machine + "/"
	if err = fetchFile(r, base+"SHA256.sig", filepath.Join(stagedDir, "SHA256.sig"), maxList); err != nil {
		return nil, nil, err
	}
	rev := strings.ReplaceAll(rel, ".", "")
	missing, _, err := listedPatches(rev)
	if err != nil {
		return nil, nil, err
	}
	ids, err := availablePatches(r)
	if err != nil {
		return nil, nil, err
	}
	if len(ids) == 0 {
		return nil, nil, gatectl.Errorf("there are no system patches to install")
	}
	names := []string{"SHA256.sig"}
	left := int64(gatectl.MaxImport)
	for i, id := range missing {
		r.progress(gatectl.Textf("downloading %s (%d of %d)", id, i+1, len(missing)))
		file := "syspatch" + rev + "-" + id + ".tgz"
		if err = fetchStaged(r, base+file, file, &left); err != nil {
			return nil, nil, err
		}
		names = append(names, file)
		// Without its description a patch is only less well explained.
		if e := id + ".patch.sig"; fetchErrata(r, rel, machine, id, filepath.Join(stagedDir, e)) == nil {
			names = append(names, e)
		}
	}
	r.progress(gatectl.Textf("checking the files"))
	u, err := classify(names)
	if err != nil {
		return nil, nil, err
	}
	plan, stg, err := checkPatches(u)
	if err != nil {
		return nil, nil, err
	}
	if last := loadState().Latest; last != nil && last.Release == rel {
		for _, known := range last.Items {
			for i := range plan.Items {
				if plan.Items[i].Name == known.Name {
					plan.Items[i].Class = known.Class
				}
			}
		}
	}
	return plan, stg, nil
}

// fetchPackages downloads the packages pkg_add would install, new
// dependencies included, and lets pkg_add check them.
func fetchPackages(r runner) (*gatectl.UpdatePlan, *staged, error) {
	r.progress(gatectl.Textf("searching for package updates"))
	_, out, err := searchPackages(r)
	if err != nil {
		return nil, nil, err
	}
	names, err := pkgFiles(out)
	if err != nil {
		return nil, nil, err
	}
	if len(names) == 0 {
		return nil, nil, gatectl.Errorf("there are no package updates")
	}
	rel, machine, err := osRelease()
	if err != nil {
		return nil, nil, err
	}
	var files []string
	left := int64(gatectl.MaxImport)
	for i, name := range names {
		r.progress(gatectl.Textf("downloading %s (%d of %d)", name, i+1, len(names)))
		file := name + ".tgz"
		// The directories pkg_add itself searches, in this order.
		for _, dir := range []string{"packages-stable", "packages"} {
			if err = fetchStaged(r, mirrorURL()+"/"+rel+"/"+dir+"/"+machine+"/"+file, file, &left); err == nil {
				break
			}
		}
		if err != nil {
			return nil, nil, err
		}
		files = append(files, file)
	}
	r.progress(gatectl.Textf("checking the files"))
	u, err := classify(files)
	if err != nil {
		return nil, nil, err
	}
	plan, stg, err := checkPackages(r, u)
	if err != nil {
		return nil, nil, err
	}
	// The search already compared all packages with the mirror.
	plan.Warnings = slices.DeleteFunc(plan.Warnings, func(t gatectl.Text) bool {
		return strings.HasPrefix(t.String(), noUpdate)
	})
	return plan, stg, nil
}

// fetchStaged downloads a file into stagedDir; left limits all together.
func fetchStaged(r runner, url, name string, left *int64) error {
	dst := filepath.Join(stagedDir, name)
	if err := fetchFile(r, url, dst, *left); err != nil {
		_ = os.Remove(dst)
		return err
	}
	info, err := os.Stat(dst)
	if err == nil {
		*left -= info.Size()
	}
	return err
}

func fetchFile(r runner, url, dst string, limit int64) error {
	f, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	err = r.fetch(url, f, limit)
	return errors.Join(err, f.Close())
}

// latestVersion reads the VERSION file of a release, verified with the
// signed checksum list of the release.
func latestVersion(r runner, product, url string) (string, error) {
	base, err := checkSourceURL(url)
	if err != nil {
		return "", err
	}
	rel := release{}
	for a, p := range products {
		if p == product {
			if rel, err = parseRelease(a); err != nil {
				return "", err
			}
		}
	}
	if rel.product == "" {
		return "", gatectl.Errorf("unknown product %q", product)
	}
	tmp, err := os.MkdirTemp(workRoot, "latest-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(tmp)
	for name, limit := range map[string]int64{"SHA256.sig": maxList, "VERSION": 1 << 10} {
		if err = fetchFile(r, base+"/"+name, filepath.Join(tmp, name), limit); err != nil {
			return "", err
		}
	}
	if problem, ok := signed(tmp, rel.key, "VERSION"); !ok {
		return "", gatectl.Errorf("VERSION of the release cannot be verified: %s", problem)
	}
	v, err := bundleVersion(tmp)
	if err != nil {
		return "", err
	}
	return v, nil
}
