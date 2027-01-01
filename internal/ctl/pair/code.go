// Package pair couples two gateOS nodes and keeps the state of the product
// equal on both. The nodes talk over ssh(1) of the base system: each has an
// own account for the other one that can only run gatectl with a fixed
// argument. A code that the administrator carries from the first to the
// second node replaces the first exchange of keys.
package pair

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/pem"
	"errors"
	"strings"

	"github.com/fromix-de/gateos/internal/sshclient"
	"golang.org/x/crypto/ssh"
)

// alphabet holds 32 characters that cannot be confused on a screen.
const alphabet = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"

const (
	codeLength = 12 // 60 bits
	codeGroup  = 4
	// codeRounds makes each guess expensive for somebody who recorded a
	// login with the one-time key.
	codeRounds = 2_000_000
	codeSalt   = "gateOS pairing 1"
)

var errCode = errors.New("the code has 12 characters in three groups; 0, 1, I and O do not occur")

// newCode returns a random code as it is shown, ABCD-EFGH-JKLM.
func newCode() string {
	raw := make([]byte, codeLength)
	rand.Read(raw) // never fails
	var b strings.Builder
	for i, c := range raw {
		if i > 0 && i%codeGroup == 0 {
			b.WriteByte('-')
		}
		b.WriteByte(alphabet[c%32])
	}
	return b.String()
}

// parseCode returns the characters of a code typed with or without groups.
func parseCode(s string) (string, error) {
	s = strings.ToUpper(strings.NewReplacer("-", "", " ", "", "\t", "").Replace(s))
	if len(s) != codeLength || strings.Trim(s, alphabet) != "" {
		return "", errCode
	}
	return s, nil
}

// secrets are derived from a code by both nodes.
type secrets struct {
	login ed25519.PrivateKey // the one-time SSH key
	proof []byte             // key of the proof over the host key
}

func derive(code string) (secrets, error) {
	code, err := parseCode(code)
	if err != nil {
		return secrets{}, err
	}
	key, err := pbkdf2.Key(sha256.New, code, []byte(codeSalt), codeRounds, ed25519.SeedSize+sha256.Size)
	if err != nil {
		return secrets{}, err
	}
	return secrets{ed25519.NewKeyFromSeed(key[:ed25519.SeedSize]), key[ed25519.SeedSize:]}, nil
}

// proven checks the proof of the first node.
func (s secrets) proven(host ssh.PublicKey, proof []byte) bool {
	return hmac.Equal(proveWith(s.proof, host), proof)
}

// proveWith shows that the holder of a code has the host key.
func proveWith(key []byte, host ssh.PublicKey) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("host key\n"))
	mac.Write(host.Marshal())
	return mac.Sum(nil)
}

// privateKey encodes a key for ssh(1).
func privateKey(key ed25519.PrivateKey) ([]byte, error) {
	block, err := ssh.MarshalPrivateKey(key, "")
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(block), nil
}

func publicKey(key ed25519.PrivateKey) (string, error) {
	public, err := ssh.NewPublicKey(key.Public())
	if err != nil {
		return "", err
	}
	return sshclient.KeyLine(public), nil
}

// parseKey reads a public Ed25519 key without options; the result of
// sshclient.KeyLine contains nothing the sender chose besides the key itself.
func parseKey(line string) (ssh.PublicKey, error) {
	key, _, options, rest, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil {
		return nil, err
	}
	if key.Type() != ssh.KeyAlgoED25519 || len(options) != 0 || len(rest) != 0 {
		return nil, errors.New("not a public Ed25519 key")
	}
	return key, nil
}
