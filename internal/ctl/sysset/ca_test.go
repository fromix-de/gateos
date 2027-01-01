package sysset

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"
)

func TestLogCA(t *testing.T) {
	now := time.Now()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	issue := func(isCA bool, from, to time.Time) string {
		c := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test"}, IsCA: isCA, BasicConstraintsValid: true, NotBefore: from, NotAfter: to}
		der, err := x509.CreateCertificate(rand.Reader, c, c, key.Public(), key)
		if err != nil {
			t.Fatal(err)
		}
		return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	}
	good := issue(true, now.Add(-time.Hour), now.Add(time.Hour))
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	// Text around the certificates and the line ends of a form are dropped.
	if got, err := logCA("subject=Test\r\n"+strings.ReplaceAll(good, "\n", "\r\n")+good, now); err != nil || got != good+good {
		t.Errorf("%q, %v", got, err)
	}
	if got, err := logCA(" \r\n", now); err != nil || got != "" {
		t.Errorf("empty: %q, %v", got, err)
	}
	for name, text := range map[string]string{
		"no certificate": "abc",
		"no CA":          issue(false, now.Add(-time.Hour), now.Add(time.Hour)),
		"expired":        issue(true, now.Add(-2*time.Hour), now.Add(-time.Hour)),
		"not yet valid":  issue(true, now.Add(time.Hour), now.Add(2*time.Hour)),
		"private key":    good + string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})),
		"broken":         string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("x")})),
		"too large":      strings.Repeat(good, 1+maxCA/len(good)),
	} {
		if _, err := logCA(text, now); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestCAFile(t *testing.T) {
	for _, c := range []struct{ flags, file, set, removed string }{
		{"", "", "-C /ca.pem", ""},
		{"-C /old.pem", "/old.pem", "-C /ca.pem", ""},
		{"-h -C/old.pem -c /cl.crt -k /cl.key", "/old.pem", "-h -c /cl.crt -k /cl.key -C /ca.pem", "-h -c /cl.crt -k /cl.key"},
	} {
		if got := caFile(c.flags); got != c.file {
			t.Errorf("%q: file %q", c.flags, got)
		}
		if got := strings.Join(withCAFile(c.flags, "/ca.pem"), " "); got != c.set {
			t.Errorf("%q: set %q", c.flags, got)
		}
		if got := strings.Join(withCAFile(c.flags, ""), " "); got != c.removed {
			t.Errorf("%q: removed %q", c.flags, got)
		}
	}
}
