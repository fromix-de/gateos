package update

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"slices"
	"testing"

	"github.com/fromix-de/libgate/gatectl"
)

func TestCheckRequest(t *testing.T) {
	for _, good := range []gatectl.UpdateRequest{{}, {Kind: gatectl.UpdateSystem}, {Product: "patchgate", URL: "https://x.example"},
		{Kind: gatectl.UpdateProduct, Product: system}} {
		if err := checkRequest(good); err != nil {
			t.Errorf("%+v: %v", good, err)
		}
	}
	for _, bad := range []gatectl.UpdateRequest{{URL: "https://x.example"}, {Kind: gatectl.UpdateProduct},
		{Product: "../../../var/db/gatectl-import/x"}, {Product: "patchgate ", URL: "https://x.example"}} {
		if checkRequest(bad) == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
}

func TestOpenItems(t *testing.T) {
	item := func(kind, name, from, to string) gatectl.UpdateItem {
		return gatectl.UpdateItem{Kind: kind, Name: name, From: from, To: to}
	}
	items := []gatectl.UpdateItem{item(gatectl.UpdateSystem, "001_a", "", ""), item(gatectl.UpdateSystem, "002_b", "", ""),
		item(gatectl.UpdatePackages, "squid", "7.7", "7.8"), item(gatectl.UpdatePackages, "tdb", "1.4", "1.5"),
		item(gatectl.UpdatePackages, "same", "1", "1"), item(gatectl.UpdatePackages, "other", "1", "1")}
	names := func(list []gatectl.UpdateItem) (out []string) {
		for _, i := range list {
			out = append(out, i.Name)
		}
		return out
	}
	got := names(openItems(slices.Clone(items), []string{"001_a"}, []string{"squid-7.8", "tdb-1.4", "same-1", "other-1"}, []string{"same"}))
	if want := []string{"002_b", "tdb", "other"}; !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	if got := openItems(slices.Clone(items), nil, nil, nil); len(got) != len(items) {
		t.Errorf("nothing known, still removed: %v", names(got))
	}
}

func TestArchiveFiles(t *testing.T) {
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	w := tar.NewWriter(z)
	files := []string{"etc/gateos/roles", "etc/gateos/templates/etc/pf.conf", "etc/pf.conf", "etc/rc.local", "usr/local/sbin/gatectl"}
	for n, name := range files {
		data := bytes.Repeat([]byte{byte(n), 7, 1}, 3000)
		if err := w.WriteHeader(&tar.Header{Name: name, Mode: 0600, Size: int64(len(data))}); err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write(data)
	}
	_, _ = w.Close(), z.Close()
	names, err := archiveFiles(bytes.NewReader(b.Bytes()))
	if err != nil || !slices.Equal(names, files) {
		t.Fatalf("%v %v", names, err)
	}
	if got, want := systemFiles(names), []string{files[1], files[4]}; !slices.Equal(got, want) {
		t.Errorf("files of the version %v, want %v", got, want)
	}
	for _, n := range []int{0, 5, b.Len() / 2, b.Len() - 1} {
		if _, err := archiveFiles(bytes.NewReader(b.Bytes()[:n])); err == nil {
			t.Errorf("archive cut to %d of %d bytes accepted", n, b.Len())
		}
	}
}
