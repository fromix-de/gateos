package pair

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/fromix-de/gateos/internal/sshclient"
	"golang.org/x/crypto/ssh"
)

// Version is the version of gateOS; the command line sets it.
var Version string

const (
	gatectlBin = "/usr/local/sbin/gatectl"
	// Account is the login of the other node.
	Account = "_gatepair"

	// Arguments of gatectl the account may run: Pairing with the one-time
	// key of a code, Serve with the lasting key of the partner.
	Pairing = "_pairing"
	Serve   = "_pair"
	// SyncJob compares the nodes; cron(8) runs it.
	SyncJob = "_sync"

	// Addresses on a card of its own between the nodes.
	linkFirst  = "169.254.7.1"
	linkSecond = "169.254.7.2"
	linkPrefix = "/30"

	cronLine = "*\t*\t*\t*\t*\t-ns " + gatectlBin + " " + SyncJob
)

// authorizedKey returns the line of authorized_keys that lets the partner
// run gatectl with one argument, only from its address and, for a one-time
// key, only until the given time.
func authorizedKey(key, address, argument string, until time.Time) string {
	options := fmt.Sprintf(`restrict,from="%s",command="/usr/bin/doas -n %s %s"`, address, gatectlBin, argument)
	if !until.IsZero() {
		options += fmt.Sprintf(`,expiry-time="%sZ"`, until.UTC().Format("20060102150405"))
	}
	return "# Written by gatectl.\n" + options + " " + key + "\n"
}

// doasRule is the line of doas.conf(5) for an argument.
func doasRule(argument string) string {
	return "permit nopass " + Account + " as root cmd " + gatectlBin + " args " + argument
}

// sshArgs returns the arguments of ssh(1) for a connection to the partner.
// With learn the host key is recorded instead of compared.
func sshArgs(address, identity, knownHosts string, learn bool) []string {
	return append(sshclient.Options(identity, knownHosts, ssh.KeyAlgoED25519, learn), "-T", "-l", Account, "--", address)
}

// recordedKey returns the host key ssh recorded for the address.
func recordedKey(knownHosts []byte, address string) (ssh.PublicKey, error) {
	_, hosts, key, _, rest, err := ssh.ParseKnownHosts(knownHosts)
	if err != nil {
		return nil, err
	}
	if !slices.Equal(hosts, []string{address}) || strings.TrimSpace(string(rest)) != "" {
		return nil, errors.New("unexpected host keys recorded")
	}
	return key, nil
}

// nodeAddress reads the address under which the nodes reach each other. It is
// always one of IPv4, which every node has.
func nodeAddress(s string) (netip.Addr, error) {
	ip, err := parseAddress(s)
	if err == nil && !ip.Is4() {
		err = fmt.Errorf("the nodes reach each other over IPv4, %s is no such address", ip)
	}
	return ip, err
}

func parseAddress(s string) (netip.Addr, error) {
	ip, err := netip.ParseAddr(s)
	if err != nil || ip.Is4In6() || ip.Is6() && !ip.IsGlobalUnicast() || ip.IsUnspecified() || ip.IsLoopback() || ip.IsMulticast() {
		return ip, fmt.Errorf("%q is not an address of a node", s)
	}
	return ip, nil
}
