package beacon

import (
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/crypto/nacl/box"
)

// keyPairs returns the client-side and server-side Keys for a fresh pair of keypairs.
func keyPairs(t *testing.T) (client, server Keys) {
	t.Helper()
	cPub, cPriv, err := box.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sPub, sPriv, err := box.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return Keys{Peer: *sPub, Private: *cPriv}, Keys{Peer: *cPub, Private: *sPriv}
}

func seal(t *testing.T, ip string, ts time.Time, k Keys) []byte {
	t.Helper()
	msg, err := Seal(ip, ts, k)
	if err != nil {
		t.Fatal(err)
	}
	return msg
}

func TestRoundtrip(t *testing.T) {
	c, s := keyPairs(t)
	now := time.Now()
	cases := []struct {
		in   string
		want string
	}{
		{"", ""},
		{"203.0.113.7", "203.0.113.7"},
		{"2001:db8::1", "2001:db8::1"},
		{"2001:0db8::0001", "2001:db8::1"}, // canonicalized IPv6
		{"::ffff:203.0.113.7", "203.0.113.7"},
	}
	for _, tc := range cases {
		ip2, ts, err := Open(seal(t, tc.in, now, c), now, 0, s)
		if err != nil {
			t.Fatalf("%s: %v", tc.in, err)
		}
		if ip2 != tc.want || ts != now.Unix() {
			t.Fatalf("got %q %d, want %q %d", ip2, ts, tc.want, now.Unix())
		}
	}
}

func TestRejects(t *testing.T) {
	c, s := keyPairs(t)
	other, _ := keyPairs(t)
	now := time.Now()

	flipped := seal(t, "203.0.113.7", now, c)
	flipped[len(flipped)-1] ^= 1

	tests := []struct {
		name string
		msg  []byte
		last int64
		want error
	}{
		{"short", make([]byte, 10), 0, ErrMalformed},
		{"oversized", make([]byte, MaxMessageSize+1), 0, ErrMalformed},
		{"flipped byte", flipped, 0, ErrAuth},
		{"wrong keys", seal(t, "203.0.113.7", now, other), 0, ErrAuth},
		{"too old", seal(t, "203.0.113.7", now.Add(-MaxSkew-time.Second), c), 0, ErrStale},
		{"too far in future", seal(t, "203.0.113.7", now.Add(MaxSkew+time.Second), c), 0, ErrStale},
		{"same ts twice", seal(t, "203.0.113.7", now, c), now.Unix(), ErrReplay},
		{"not an IP", seal(t, "nope", now, c), 0, ErrMalformed},
		{"zone id", seal(t, "fe80::1%eth0", now, c), 0, ErrMalformed},
		{"loopback v4", seal(t, "127.0.0.1", now, c), 0, ErrInvalidIP},
		{"loopback v6", seal(t, "::1", now, c), 0, ErrInvalidIP},
		{"unspecified", seal(t, "0.0.0.0", now, c), 0, ErrInvalidIP},
		{"metadata link-local", seal(t, "169.254.169.254", now, c), 0, ErrInvalidIP},
		{"multicast", seal(t, "224.0.0.1", now, c), 0, ErrInvalidIP},
		{"private rfc1918", seal(t, "10.0.0.1", now, c), 0, ErrInvalidIP},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, _, err := Open(tt.msg, now, tt.last, s); !errors.Is(err, tt.want) {
				t.Fatalf("got %v, want %v", err, tt.want)
			}
		})
	}
}

func TestAllowPrivateIPs(t *testing.T) {
	c, s := keyPairs(t)
	now := time.Now()
	sc := NewCipher(s)
	sc.AllowPrivateIPs(true)

	ip, _, err := sc.Open(seal(t, "192.168.1.50", now, c), now, 0)
	if err != nil || ip != "192.168.1.50" {
		t.Fatalf("expected private IP accepted when opted in, got %q err=%v", ip, err)
	}
	if _, _, err := sc.Open(seal(t, "127.0.0.1", now, c), now, 0); !errors.Is(err, ErrInvalidIP) {
		t.Fatalf("loopback must stay rejected even with AllowPrivateIPs, got %v", err)
	}
}

func TestGenerateAndLoadCipher(t *testing.T) {
	cPub, cPriv, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	sPub, sPriv, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	write := func(name, val string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(val+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}

	cc, err := LoadCipher(write("server_public", sPub), write("client_private", cPriv))
	if err != nil {
		t.Fatal(err)
	}
	sc, err := LoadCipher(write("client_public", cPub), write("server_private", sPriv))
	if err != nil {
		t.Fatal(err)
	}

	now := time.Now()
	msg, err := cc.Seal("198.51.100.42", now)
	if err != nil {
		t.Fatal(err)
	}
	ip, _, err := sc.Open(msg, now, 0)
	if err != nil || ip != "198.51.100.42" {
		t.Fatalf("roundtrip via LoadCipher failed: ip=%q err=%v", ip, err)
	}
}
