// Command management-login checks a fresh login on an isolated
// lab network. Obtain the leaf fingerprint independently at the VM console.
package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"time"
)

func main() {
	if len(os.Args) != 5 {
		fmt.Fprintln(os.Stderr, "usage: management-login destination source sha256 user < password")
		os.Exit(2)
	}
	in := bufio.NewScanner(os.Stdin)
	if !in.Scan() || in.Text() == "" {
		fmt.Fprintln(os.Stderr, "missing password on stdin")
		os.Exit(2)
	}
	if err := check(os.Args[1]+":8443", os.Args[2], os.Args[3], os.Args[4], in.Text()); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println("HTTPS: certificate pinned, anonymous 401, fresh login 200")
}

func check(dst, source, pin, user, password string) error {
	target, err := netip.ParseAddrPort(dst)
	src, e := netip.ParseAddr(source)
	if err != nil || e != nil || !target.Addr().Is4() || !src.Is4() || src.IsUnspecified() || user == "" || strings.Contains(user, ":") {
		return errors.New("invalid endpoint or user")
	}
	raw, err := hex.DecodeString(strings.ReplaceAll(pin, ":", ""))
	if err != nil || len(raw) != sha256.Size {
		return errors.New("expected SHA-256 leaf fingerprint")
	}
	expected := [sha256.Size]byte(raw)
	dial := net.Dialer{LocalAddr: &net.TCPAddr{IP: src.AsSlice()}}
	transport := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			return dial.DialContext(ctx, "tcp4", addr)
		},
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			// The console-provided leaf is the trust anchor for this self-signed
			// lab endpoint. VerifyConnection runs before any HTTP data is sent.
			InsecureSkipVerify: true,
			VerifyConnection: func(s tls.ConnectionState) error {
				if len(s.PeerCertificates) == 0 {
					return errors.New("missing server certificate")
				}
				leaf := s.PeerCertificates[0]
				now := time.Now()
				if sha256.Sum256(leaf.Raw) != expected || now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
					return errors.New("certificate fingerprint or validity mismatch")
				}
				return nil
			},
		},
	}
	client := http.Client{Transport: transport, Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	base := "https://" + target.String()
	ask := func(method, path, body string, cookies []*http.Cookie, want int) ([]*http.Cookie, error) {
		req, err := http.NewRequest(method, base+path, strings.NewReader(body))
		if err != nil {
			return nil, err
		}
		if body != "" {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		for _, c := range cookies {
			req.AddCookie(c)
		}
		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		resp.Body.Close()
		if resp.StatusCode != want {
			return nil, fmt.Errorf("%s %s: expected HTTP %d, received %d", method, path, want, resp.StatusCode)
		}
		return resp.Cookies(), nil
	}
	if _, err = ask("GET", "/clients", "", nil, http.StatusUnauthorized); err != nil {
		return err
	}
	form := url.Values{"username": {user}, "password": {password}}
	session, err := ask("POST", "/login", form.Encode(), nil, http.StatusSeeOther)
	if err != nil {
		return err
	}
	_, err = ask("GET", "/clients", "", session, http.StatusOK)
	return err
}
