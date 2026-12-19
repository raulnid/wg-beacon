// Package beacon seals and opens the client's IP report.
//
// Wire format: nonce(24) || box.Seal(ts(8, big-endian unix seconds) || ip).
package beacon

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strings"
	"time"

	"golang.org/x/crypto/nacl/box"
)

// MaxSkew is how far a message timestamp may be from the server clock.
const MaxSkew = 2 * time.Minute

// MaxMessageSize is the maximum allowed wire size of a sealed beacon message.
const MaxMessageSize = 256

const (
	nonceSize      = 24
	tsSize         = 8
	keySize        = 32
	maxKeyFileSize = 256
	maxIPTextLen   = 45
	minMessageSize = nonceSize + box.Overhead + tsSize
)

var (
	ErrMalformed = errors.New("malformed message")
	ErrAuth      = errors.New("decryption failed")
	ErrStale     = errors.New("timestamp outside the allowed window")
	ErrReplay    = errors.New("timestamp not newer than the last accepted one")
	ErrInvalidIP = errors.New("disallowed IP address")
)

// Keys holds our private key and the other side's public key.
type Keys struct {
	Peer    [keySize]byte
	Private [keySize]byte
}

// Cipher holds a precomputed X25519 shared key so Seal and Open avoid
// repeating scalar multiplication on every request (faster and resists CPU DoS).
type Cipher struct {
	shared       [keySize]byte
	allowPrivate bool
}

// NewCipher precomputes the shared key from k.
func NewCipher(k Keys) *Cipher {
	c := &Cipher{}
	box.Precompute(&c.shared, &k.Peer, &k.Private)
	return c
}

// AllowPrivateIPs controls whether RFC1918 / ULA private addresses are accepted.
func (c *Cipher) AllowPrivateIPs(allow bool) {
	c.allowPrivate = allow
}

// LoadCipher reads hex-encoded keys from disk, precomputes the shared secret,
// and wipes the raw private key from memory before returning.
func LoadCipher(peerPubPath, privPath string) (*Cipher, error) {
	peer, err := ReadKey(peerPubPath)
	if err != nil {
		return nil, fmt.Errorf("reading peer public key: %w", err)
	}
	priv, err := ReadKey(privPath)
	if err != nil {
		return nil, fmt.Errorf("reading private key: %w", err)
	}
	defer clear(priv[:])
	return NewCipher(Keys{Peer: peer, Private: priv}), nil
}

// GenerateKeyPair creates a fresh NaCl box keypair and returns hex-encoded (public, private).
func GenerateKeyPair() (pubHex, privHex string, err error) {
	pub, priv, err := box.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", fmt.Errorf("generating keypair: %w", err)
	}
	defer clear(priv[:])
	return hex.EncodeToString(pub[:]), hex.EncodeToString(priv[:]), nil
}

// ReadKey reads a hex-encoded 32-byte key from path.
func ReadKey(path string) ([keySize]byte, error) {
	var key [keySize]byte
	f, err := os.Open(path) //nolint:gosec // path is a fixed key location, not user input
	if err != nil {
		return key, err
	}
	defer f.Close()

	raw, err := io.ReadAll(io.LimitReader(f, maxKeyFileSize+1))
	if err != nil {
		return key, err
	}
	if len(raw) > maxKeyFileSize {
		return key, fmt.Errorf("key file %s is unexpectedly large", path)
	}
	trimmed := strings.TrimSpace(string(raw))
	clear(raw)

	decoded, err := hex.DecodeString(trimmed)
	if err != nil {
		return key, err
	}
	defer clear(decoded)

	if len(decoded) != keySize {
		return key, fmt.Errorf("key at %s must be %d bytes, got %d", path, keySize, len(decoded))
	}
	copy(key[:], decoded)
	return key, nil
}

// ValidateIP parses raw as a canonical IPv4 or IPv6 address (no zone ID) and
// rejects non-routable addresses (loopback, unspecified, multicast, link-local,
// and private addresses unless allowPrivate is true).
func ValidateIP(raw string, allowPrivate bool) (netip.Addr, error) {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil || !addr.IsValid() || addr.Zone() != "" {
		return netip.Addr{}, fmt.Errorf("%w: invalid IP %q", ErrMalformed, raw)
	}
	addr = addr.Unmap()
	if addr.IsLoopback() || addr.IsUnspecified() || addr.IsMulticast() ||
		addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() {
		return netip.Addr{}, fmt.Errorf("%w: non-routable IP %s", ErrInvalidIP, addr)
	}
	if !allowPrivate && addr.IsPrivate() {
		return netip.Addr{}, fmt.Errorf("%w: private IP %s", ErrInvalidIP, addr)
	}
	return addr, nil
}

// Seal encrypts ip together with timestamp now using the precomputed shared key.
func (c *Cipher) Seal(ip string, now time.Time) ([]byte, error) {
	if len(ip) > maxIPTextLen {
		return nil, fmt.Errorf("%w: IP too long", ErrMalformed)
	}
	var nonce [nonceSize]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, fmt.Errorf("generating nonce: %w", err)
	}
	var plainBuf [tsSize + maxIPTextLen]byte
	binary.BigEndian.PutUint64(plainBuf[:tsSize], uint64(now.Unix())) //nolint:gosec // unix time is positive
	n := copy(plainBuf[tsSize:], ip)

	out := make([]byte, nonceSize, nonceSize+box.Overhead+tsSize+n)
	copy(out, nonce[:])
	return box.SealAfterPrecomputation(out, plainBuf[:tsSize+n], &nonce, &c.shared), nil
}

// Open decrypts msg, verifies the timestamp window and monotonic replay guard,
// and validates any embedded IP address. If the client sent a timestamp-only
// beacon (no embedded IP), Open returns ip == "" so the server can use the
// authenticated TCP peer address directly.
func (c *Cipher) Open(msg []byte, now time.Time, last int64) (string, int64, error) {
	if len(msg) < minMessageSize || len(msg) > MaxMessageSize {
		return "", 0, ErrMalformed
	}
	var nonce [nonceSize]byte
	copy(nonce[:], msg[:nonceSize])
	plain, ok := box.OpenAfterPrecomputation(nil, msg[nonceSize:], &nonce, &c.shared)
	if !ok {
		return "", 0, ErrAuth
	}
	if len(plain) < tsSize {
		return "", 0, ErrMalformed
	}
	ts := int64(binary.BigEndian.Uint64(plain[:tsSize])) //nolint:gosec // overflow just yields a rejected ts
	if d := now.Sub(time.Unix(ts, 0)); d > MaxSkew || d < -MaxSkew {
		return "", 0, ErrStale
	}
	if ts <= last {
		return "", 0, ErrReplay
	}
	if len(plain) == tsSize {
		return "", ts, nil
	}
	addr, err := ValidateIP(string(plain[tsSize:]), c.allowPrivate)
	if err != nil {
		return "", 0, err
	}
	return addr.String(), ts, nil
}

// Seal is a convenience wrapper around NewCipher(k).Seal(ip, now).
func Seal(ip string, now time.Time, k Keys) ([]byte, error) {
	return NewCipher(k).Seal(ip, now)
}

// Open is a convenience wrapper around NewCipher(k).Open(msg, now, last).
func Open(msg []byte, now time.Time, last int64, k Keys) (string, int64, error) {
	return NewCipher(k).Open(msg, now, last)
}
