package sysbackup

import (
	"bytes"
	"errors"
	"io"
	"testing"
)

var pass = []byte("korrekt pferd batterie")

func seal(t *testing.T, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w, err := Seal(&buf, pass)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = w.Write(data); err != nil {
		t.Fatal(err)
	}
	if err = w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func open(file []byte, p []byte) ([]byte, error) {
	r, _, err := Open(bytes.NewReader(file), p)
	if err != nil {
		return nil, err
	}
	return io.ReadAll(r)
}

func TestRoundTripSizes(t *testing.T) {
	for _, n := range []int{0, 1, chunkSize - 1, chunkSize, chunkSize + 1, 3 * chunkSize} {
		data := bytes.Repeat([]byte{byte(n)}, n)
		got, err := open(seal(t, data), pass)
		if err != nil || !bytes.Equal(got, data) {
			t.Fatalf("size %d: %v", n, err)
		}
	}
}

func TestRejectsWrongPassAndTampering(t *testing.T) {
	data := bytes.Repeat([]byte("x"), 2*chunkSize+10)
	file := seal(t, data)
	if _, err := open(file, []byte("falsches kennwort!")); !errors.Is(err, ErrAuth) {
		t.Fatal("wrong passphrase accepted", err)
	}
	flipped := bytes.Clone(file)
	flipped[len(flipped)/2] ^= 1
	if _, err := open(flipped, pass); !errors.Is(err, ErrAuth) {
		t.Fatal("modified chunk accepted", err)
	}
	// Truncation at a chunk boundary must not look like a complete file.
	head := len(file) - (10 + aesOverhead)
	if _, err := open(file[:head], pass); !errors.Is(err, ErrAuth) {
		t.Fatal("truncated file accepted", err)
	}
	header := bytes.Clone(file)
	header[len(magic)+10] ^= 1
	if _, err := open(header, pass); err == nil {
		t.Fatal("modified header accepted")
	}
}

func TestShortPassphrase(t *testing.T) {
	if _, err := Seal(io.Discard, []byte("kurz")); err == nil {
		t.Fatal("short passphrase accepted")
	}
}

// TestRecipient: a backup for a recipient opens with the passphrase only, and
// nothing in it can be exchanged.
func TestRecipient(t *testing.T) {
	r, err := NewRecipient(pass)
	if err != nil {
		t.Fatal(err)
	}
	data := bytes.Repeat([]byte("y"), chunkSize+5)
	file := func() []byte {
		var buf bytes.Buffer
		w, err := SealFor(&buf, r)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = w.Write(data); err != nil {
			t.Fatal(err)
		}
		if err = w.Close(); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes()
	}
	first, second := file(), file()
	if bytes.Contains(first, r.Public) || bytes.Equal(first[len(first)-64:], second[len(second)-64:]) {
		t.Error("the file names the public key or two files have the same key")
	}
	if got, err := open(first, pass); err != nil || !bytes.Equal(got, data) {
		t.Fatal(err)
	}
	if _, err := open(first, []byte("falsches kennwort!")); !errors.Is(err, ErrAuth) {
		t.Error("wrong passphrase:", err)
	}
	for _, at := range []int{len(magic) + 4 + 60, len(magic) + 4 + 900, len(first) / 2, len(first) - 1} {
		changed := bytes.Clone(first)
		changed[at] ^= 1
		if _, err := open(changed, pass); err == nil {
			t.Errorf("change at %d accepted", at)
		}
	}
	for name, damage := range map[string]func(*Recipient){
		"no key":       func(r *Recipient) { r.Public = nil },
		"short key":    func(r *Recipient) { r.Public = r.Public[:100] },
		"weak":         func(r *Recipient) { r.Memory = 1024 },
		"without salt": func(r *Recipient) { r.Salt = nil },
	} {
		bad := r
		damage(&bad)
		if _, err := SealFor(io.Discard, bad); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := NewRecipient([]byte("kurz")); err == nil {
		t.Error("short passphrase accepted")
	}
}
