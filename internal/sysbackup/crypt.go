// Package sysbackup writes and reads the encrypted one-file backup of a
// gateOS appliance: native system configuration and product data together.
//
// File layout: magic, big-endian uint32 header length, JSON header, then
// AES-256-GCM chunks. The key is derived with Argon2id from the passphrase.
// Every chunk authenticates the complete header as additional data. The
// nonce is a random prefix, a chunk counter and a final-chunk flag, so
// truncation, reordering and header changes are detected.
package sysbackup

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hpke"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"io"

	"github.com/fromix-de/libgate/gatectl"
	"golang.org/x/crypto/argon2"
)

const (
	magic         = "GATEOS-BACKUP\n"
	FormatVersion = 1
	// recipientFormat is the header of a backup for a Recipient.
	recipientFormat = 2
	chunkSize       = 64 * 1024
	maxHeader       = 4096
	minPassLen      = 12
)

// ErrAuth reports a wrong passphrase or a damaged or manipulated file.
var ErrAuth = gatectl.Errorf("wrong passphrase or damaged backup")

// Header is stored unencrypted but authenticated.
type Header struct {
	Format  int    `json:"format"`
	KDF     string `json:"kdf"`
	Time    uint32 `json:"time"`
	Memory  uint32 `json:"memory_kib"`
	Threads uint8  `json:"threads"`
	Salt    []byte `json:"salt"`
	Nonce   []byte `json:"nonce_prefix"`
	Chunk   int    `json:"chunk"`
	Key     []byte `json:"key,omitempty"` // key of the file, encrypted for a Recipient
}

// Argon2id parameters following the second recommendation of RFC 9106
// for memory-constrained environments.
func newHeader() (Header, error) {
	h := Header{Format: FormatVersion, KDF: "argon2id", Time: 3, Memory: 64 * 1024, Threads: 4,
		Salt: make([]byte, 16), Nonce: make([]byte, 7), Chunk: chunkSize}
	if _, err := rand.Read(h.Salt); err != nil {
		return h, err
	}
	_, err := rand.Read(h.Nonce)
	return h, err
}

func (h Header) valid() error {
	if h.Format != FormatVersion && h.Format != recipientFormat || (h.Format == recipientFormat) != (len(h.Key) > 0) || h.KDF != "argon2id" || h.Chunk != chunkSize ||
		len(h.Salt) != 16 || len(h.Nonce) != 7 || h.Threads == 0 ||
		h.Time < 1 || h.Time > 10 || h.Memory < 19*1024 || h.Memory > 1024*1024 {
		return gatectl.Errorf("unknown or insecure backup format")
	}
	return nil
}

// derive makes a key from the passphrase.
func (h Header) derive(pass []byte) []byte {
	return argon2.IDKey(pass, h.Salt, h.Time, h.Memory, h.Threads, 32)
}

// fileKey returns the key of the file: the one from the passphrase itself or,
// of a backup for a Recipient, the one its private key opens.
func (h Header) fileKey(pass []byte) ([]byte, error) {
	key := h.derive(pass)
	if h.Format != recipientFormat {
		return key, nil
	}
	defer clear(key)
	private, err := kem().DeriveKeyPair(key)
	if err != nil {
		return nil, err
	}
	key, err = hpke.Open(private, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte(purpose), h.Key)
	if err != nil {
		return nil, ErrAuth
	}
	return key, nil
}

func aeadOf(key []byte) (cipher.AEAD, error) {
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func nonce(prefix []byte, counter uint32, last bool) []byte {
	n := make([]byte, 12)
	copy(n, prefix)
	binary.BigEndian.PutUint32(n[7:11], counter)
	if last {
		n[11] = 1
	}
	return n
}

// CheckPassphrase rejects passphrases that are too short to protect keys.
func CheckPassphrase(pass []byte) error {
	if len([]rune(string(pass))) < minPassLen {
		return gatectl.Errorf("the passphrase must have at least %d characters", minPassLen)
	}
	return nil
}

type sealer struct {
	w       io.Writer
	aead    cipher.AEAD
	h       Header
	aad     []byte
	buf     []byte
	counter uint32
	closed  bool
}

// Recipient is a public key made from a passphrase. A system that only knows
// the recipient writes backups, but cannot read them; the passphrase opens
// them on any system. The keys are X25519 with ML-KEM-768, since a stored
// backup has to stay secret for a long time.
type Recipient struct {
	Time    uint32 `json:"time"`
	Memory  uint32 `json:"memory_kib"`
	Threads uint8  `json:"threads"`
	Salt    []byte `json:"salt"`
	Public  []byte `json:"public"`
}

// purpose binds the encrypted key to its use.
const purpose = "gateOS backup"

func kem() hpke.KEM { return hpke.MLKEM768X25519() }

// NewRecipient derives the key pair of a passphrase and returns its public
// part.
func NewRecipient(pass []byte) (Recipient, error) {
	if err := CheckPassphrase(pass); err != nil {
		return Recipient{}, err
	}
	h, err := newHeader()
	if err != nil {
		return Recipient{}, err
	}
	seed := h.derive(pass)
	defer clear(seed)
	private, err := kem().DeriveKeyPair(seed)
	if err != nil {
		return Recipient{}, err
	}
	return Recipient{Time: h.Time, Memory: h.Memory, Threads: h.Threads, Salt: h.Salt, Public: private.PublicKey().Bytes()}, nil
}

// Check validates a stored recipient: a backup for a damaged one could never
// be opened.
func (r Recipient) Check() error {
	h, err := r.header(make([]byte, 1))
	if err == nil {
		err = h.valid()
	}
	if err == nil {
		_, err = kem().NewPublicKey(r.Public)
	}
	if err != nil {
		return gatectl.Errorf("the key of the backups is damaged, set the passphrase again")
	}
	return nil
}

func (r Recipient) header(key []byte) (Header, error) {
	h, err := newHeader()
	h.Format, h.Time, h.Memory, h.Threads, h.Salt, h.Key = recipientFormat, r.Time, r.Memory, r.Threads, r.Salt, key
	return h, err
}

// Seal returns a writer that encrypts everything written to it into w.
// Close must be called to write the final chunk.
func Seal(w io.Writer, pass []byte) (io.WriteCloser, error) {
	if err := CheckPassphrase(pass); err != nil {
		return nil, err
	}
	h, err := newHeader()
	if err != nil {
		return nil, err
	}
	return sealWith(w, h, h.derive(pass))
}

// SealFor is Seal with a new key for this file, encrypted for the recipient.
func SealFor(w io.Writer, r Recipient) (io.WriteCloser, error) {
	if err := r.Check(); err != nil {
		return nil, err
	}
	public, err := kem().NewPublicKey(r.Public)
	if err != nil {
		return nil, err
	}
	key := make([]byte, 32)
	if _, err = rand.Read(key); err != nil {
		return nil, err
	}
	wrapped, err := hpke.Seal(public, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte(purpose), key)
	if err != nil {
		return nil, err
	}
	h, err := r.header(wrapped)
	if err != nil {
		return nil, err
	}
	return sealWith(w, h, key)
}

func sealWith(w io.Writer, h Header, key []byte) (io.WriteCloser, error) {
	head, err := json.Marshal(h)
	if err != nil {
		return nil, err
	}
	aead, err := aeadOf(key)
	if err != nil {
		return nil, err
	}
	var prefix bytes.Buffer
	prefix.WriteString(magic)
	_ = binary.Write(&prefix, binary.BigEndian, uint32(len(head)))
	prefix.Write(head)
	if _, err = w.Write(prefix.Bytes()); err != nil {
		return nil, err
	}
	return &sealer{w: w, aead: aead, h: h, aad: prefix.Bytes(), buf: make([]byte, 0, chunkSize)}, nil
}

func (s *sealer) Write(p []byte) (int, error) {
	if s.closed {
		return 0, gatectl.Errorf("the backup is already closed")
	}
	n := 0
	for len(p) > 0 {
		// Keep a full chunk buffered: only Close knows which one is last.
		if len(s.buf) == chunkSize {
			if err := s.flush(false); err != nil {
				return n, err
			}
		}
		k := copy(s.buf[len(s.buf):chunkSize], p)
		s.buf = s.buf[:len(s.buf)+k]
		p, n = p[k:], n+k
	}
	return n, nil
}

func (s *sealer) flush(last bool) error {
	if s.counter == ^uint32(0) {
		return gatectl.Errorf("the backup is too large")
	}
	out := s.aead.Seal(nil, nonce(s.h.Nonce, s.counter, last), s.buf, s.aad)
	s.counter++
	s.buf = s.buf[:0]
	_, err := s.w.Write(out)
	return err
}

func (s *sealer) Close() error {
	if s.closed {
		return nil
	}
	s.closed = true
	return s.flush(true)
}

type opener struct {
	r       *bufio.Reader
	aead    cipher.AEAD
	h       Header
	aad     []byte
	plain   []byte
	counter uint32
	done    bool
}

// Open reads the header, derives the key and returns a reader of the
// authenticated plaintext. A read error after the end of a chunk means the
// file is damaged; callers must not use data of a failed read stream.
func Open(r io.Reader, pass []byte) (io.Reader, Header, error) {
	br := bufio.NewReaderSize(r, chunkSize+2*aesOverhead)
	var h Header
	head := make([]byte, len(magic)+4)
	if _, err := io.ReadFull(br, head); err != nil || string(head[:len(magic)]) != magic {
		return nil, h, gatectl.Errorf("not a gateOS backup file")
	}
	size := binary.BigEndian.Uint32(head[len(magic):])
	if size == 0 || size > maxHeader {
		return nil, h, gatectl.Errorf("invalid header of the backup")
	}
	body := make([]byte, size)
	if _, err := io.ReadFull(br, body); err != nil {
		return nil, h, gatectl.Errorf("invalid header of the backup")
	}
	if err := json.Unmarshal(body, &h); err != nil {
		return nil, h, gatectl.Errorf("invalid header of the backup")
	}
	if err := h.valid(); err != nil {
		return nil, h, err
	}
	key, err := h.fileKey(pass)
	if err != nil {
		return nil, h, err
	}
	aead, err := aeadOf(key)
	if err != nil {
		return nil, h, err
	}
	return &opener{r: br, aead: aead, h: h, aad: append(head, body...)}, h, nil
}

const aesOverhead = 16

func (o *opener) Read(p []byte) (int, error) {
	for len(o.plain) == 0 {
		if o.done {
			return 0, io.EOF
		}
		if err := o.next(); err != nil {
			return 0, err
		}
	}
	n := copy(p, o.plain)
	o.plain = o.plain[n:]
	return n, nil
}

func (o *opener) next() error {
	sealed := make([]byte, chunkSize+aesOverhead)
	n, err := io.ReadFull(o.r, sealed)
	switch {
	case err == io.ErrUnexpectedEOF || err == io.EOF:
		o.done = true
	case err != nil:
		return err
	default:
		// A full chunk is final only if nothing follows.
		if _, e := o.r.Peek(1); e == io.EOF {
			o.done = true
		} else if e != nil {
			return e
		}
	}
	if n < aesOverhead {
		return ErrAuth
	}
	plain, err := o.aead.Open(nil, nonce(o.h.Nonce, o.counter, o.done), sealed[:n], o.aad)
	if err != nil {
		return ErrAuth
	}
	o.counter++
	o.plain = plain
	return nil
}
