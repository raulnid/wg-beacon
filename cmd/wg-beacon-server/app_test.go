package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/nacl/box"

	"wg-beacon/internal/beacon"
)

// Valid 32-byte base64 WireGuard public key for tests.
var peerKey = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x42}, 32))

// fakeWG answers `wg show` with endpoints and records every call.
type fakeWG struct {
	endpoints string
	calls     [][]string
}

func (f *fakeWG) run(_ context.Context, name string, args ...string) ([]byte, error) {
	f.calls = append(f.calls, append([]string{name}, args...))
	if len(args) > 0 && args[0] == "show" {
		return []byte(f.endpoints), nil
	}
	return nil, nil
}

func newTestApp(wg *fakeWG) *App {
	a := &App{
		cfg: &Config{Endpoint: "beacon", Interface: "wg0", PeerPublicKey: peerKey, PeerPort: "51820"},
	}
	if wg != nil {
		a.run = wg.run
	}
	return a
}

func TestSetEndpoint(t *testing.T) {
	ctx := context.Background()
	t.Run("unchanged", func(t *testing.T) {
		wg := &fakeWG{endpoints: "OTHER=\t198.51.100.1:51820\n" + peerKey + "\t[2001:db8::1]:51820\n"}
		if err := newTestApp(wg).setEndpoint(ctx, "2001:db8::1"); err != nil {
			t.Fatal(err)
		}
		if len(wg.calls) != 1 {
			t.Fatalf("expected only wg show, got %v", wg.calls)
		}
	})
	t.Run("changed", func(t *testing.T) {
		wg := &fakeWG{endpoints: peerKey + "\t(none)\n"}
		if err := newTestApp(wg).setEndpoint(ctx, "203.0.113.7"); err != nil {
			t.Fatal(err)
		}
		want := []string{"wg", "set", "wg0", "peer", peerKey, "endpoint", "203.0.113.7:51820"}
		if len(wg.calls) != 2 || !slices.Equal(wg.calls[1], want) {
			t.Fatalf("got %v, want second call %v", wg.calls, want)
		}
	})
	t.Run("peer missing", func(t *testing.T) {
		wg := &fakeWG{endpoints: "OTHER=\t198.51.100.1:51820\n"}
		if err := newTestApp(wg).setEndpoint(ctx, "203.0.113.7"); err == nil {
			t.Fatal("expected an error")
		}
		if len(wg.calls) != 1 {
			t.Fatalf("wg set must not run, got %v", wg.calls)
		}
	})
	t.Run("wg show fails", func(t *testing.T) {
		a := newTestApp(nil)
		a.run = func(context.Context, string, ...string) ([]byte, error) { return nil, errors.New("boom") }
		if err := a.setEndpoint(ctx, "203.0.113.7"); err == nil {
			t.Fatal("expected an error")
		}
	})
}

func TestHandler(t *testing.T) {
	cPub, cPriv, _ := box.GenerateKey(rand.Reader)
	sPub, sPriv, _ := box.GenerateKey(rand.Reader)
	a := newTestApp(&fakeWG{endpoints: peerKey + "\t203.0.113.7:51820\n"})
	a.cipher = beacon.NewCipher(beacon.Keys{Peer: *cPub, Private: *sPriv})
	h := a.routes()

	do := func(method, path string, body []byte) int {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(method, path, bytes.NewReader(body)))
		return rec.Code
	}

	clientCipher := beacon.NewCipher(beacon.Keys{Peer: *sPub, Private: *cPriv})
	msg, err := clientCipher.Seal("203.0.113.7", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	privateMsg, err := clientCipher.Seal("10.0.0.1", time.Now().Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}

	if got := do(http.MethodGet, "/healthz", nil); got != http.StatusOK {
		t.Errorf("GET /healthz: got %d", got)
	}
	if got := do(http.MethodGet, "/beacon", nil); got != http.StatusMethodNotAllowed {
		t.Errorf("GET: got %d", got)
	}
	if got := do(http.MethodPost, "/beacon", []byte("short")); got != http.StatusBadRequest {
		t.Errorf("short body: got %d", got)
	}
	if got := do(http.MethodPost, "/beacon", []byte(strings.Repeat("x", maxBodySize+1))); got != http.StatusBadRequest {
		t.Errorf("oversized body: got %d", got)
	}
	if got := do(http.MethodPost, "/beacon", privateMsg); got != http.StatusBadRequest {
		t.Errorf("private IP: got %d", got)
	}
	if got := do(http.MethodPost, "/beacon", msg); got != http.StatusOK {
		t.Errorf("first message: got %d", got)
	}
	if got := do(http.MethodPost, "/beacon", msg); got != http.StatusUnauthorized {
		t.Errorf("replayed message: got %d", got)
	}
}

func TestRateLimiter(t *testing.T) {
	cPub, _, _ := box.GenerateKey(rand.Reader)
	_, sPriv, _ := box.GenerateKey(rand.Reader)
	a := newTestApp(&fakeWG{endpoints: peerKey + "\t203.0.113.7:51820\n"})
	a.cipher = beacon.NewCipher(beacon.Keys{Peer: *cPub, Private: *sPriv})
	a.limiter = newTokenBucket(0.001, 2)
	h := a.routes()

	for i := range 2 {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/beacon", bytes.NewReader([]byte("short"))))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("req %d: expected 400, got %d", i, rec.Code)
		}
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/beacon", bytes.NewReader([]byte("short"))))
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 after burst exhausted, got %d", rec.Code)
	}
}

func TestConfigValidators(t *testing.T) {
	for _, good := range []string{"wg0", "wg-home_1.0"} {
		if err := validateInterfaceName(good); err != nil {
			t.Errorf("expected valid interface %q, got %v", good, err)
		}
	}
	for _, bad := range []string{"", "-wg0", "thisinterfacenameistoolong", "wg 0", "wg;rm"} {
		if err := validateInterfaceName(bad); err == nil {
			t.Errorf("expected invalid interface %q", bad)
		}
	}
	if err := validateWGKey(peerKey); err != nil {
		t.Errorf("expected valid WG key, got %v", err)
	}
	for _, bad := range []string{"", "not-base64!", "-invalid", base64.StdEncoding.EncodeToString([]byte("short"))} {
		if err := validateWGKey(bad); err == nil {
			t.Errorf("expected invalid WG key %q", bad)
		}
	}
}
