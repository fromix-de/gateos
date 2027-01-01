// Package change checks the two native files involved in a gateOS preview.
// This optimistic comparison is not a lock or an authorization to write.
package change

import (
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/fromix-de/libgate/gatectl"
	"github.com/fromix-de/libgate/rootfile"
)

const maxBytes = 64 * 1024

type Snapshot struct {
	Primary, Related, Revision string
}

func Read(primary, related string) (Snapshot, error) {
	return readPair(primary, related, primary, related)
}

// Project computes the revision of staged files under their final names.
func Project(primary, related, finalPrimary, finalRelated string) (Snapshot, error) {
	return readPair(primary, related, finalPrimary, finalRelated)
}

// For a prepared rename, compute the expected revision using the final
// names but the identities of the staged files.
func readPair(primary, related, finalPrimary, finalRelated string) (Snapshot, error) {
	first, a, err := readFile(primary)
	if err != nil {
		return Snapshot{}, err
	}
	second, b, err := readFile(related)
	if err != nil {
		return Snapshot{}, err
	}
	return Snapshot{first, second, fmt.Sprintf("%x", sha256.Sum256([]byte(finalPrimary+" "+a+"\n"+finalRelated+" "+b)))}, nil
}

// ReadText reads a system file that nobody changes meanwhile and returns its
// text and revision. An unprivileged account may own the file: a link or a
// FIFO in its place is refused.
func ReadText(path string) (string, string, error) { return readFile(path) }

func readFile(path string) (string, string, error) {
	f, before, err := rootfile.OpenRegular(path)
	if err != nil {
		return "", "", err
	}
	defer f.Close()
	if before.Size() > maxBytes {
		return "", "", gatectl.Errorf("%s is larger than 64 KiB", path)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return "", "", err
	}
	latest, err := os.Lstat(path)
	if err != nil {
		return "", "", err
	}
	if !os.SameFile(before, latest) || identity(before) != identity(latest) || before.Mode() != latest.Mode() ||
		!before.ModTime().Equal(latest.ModTime()) || int64(len(data)) != latest.Size() {
		return "", "", gatectl.Errorf("%s changed while it was read", path)
	}
	text := string(data)
	if !utf8.Valid(data) || strings.IndexFunc(text, func(r rune) bool { return r != '\n' && r != '\t' && unicode.IsControl(r) }) >= 0 {
		return "", "", gatectl.Errorf("%s contains invalid text", path)
	}
	return text, fmt.Sprintf("%d %d %s %x", latest.Mode(), latest.ModTime().UnixNano(), identity(latest), sha256.Sum256(data)), nil
}
