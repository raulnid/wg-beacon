package main

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/nacl/box"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"wg-beacon/internal/beacon"
)

var (
	peerKeyStr = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x42}, 32))
	peerKey    = mustParseKey(peerKeyStr)
	otherKey   = mustParseKey(base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x99}, 32)))
)

func mustParseKey(s string) wgtypes.Key {
	k, err := wgtypes.ParseKey(s)
	if err != nil {
		panic(err)
	}
	return k
}

// fakeWG implements wgClient in memory and records ConfigureDevice calls.
type fakeWG struct {
	peers   []wgtypes.Peer
	devErr  error
	cfgErr  error
	updates []wgtypes.Config
}

func (f *fakeWG) Device(name string) (*wgtypes.Device, error) {
	if f.devErr != nil {
		return nil, f.devErr
	}
	return &wgtypes.Device{Name: name, Peers: f.peers}, nil
}

func (f *fakeWG) ConfigureDevice(_ string, cfg wgtypes.Config) error {
	if f.cfgErr != nil {
		return f.cfgErr
	}
	f.updates = append(f.updates, cfg)
	for _, upd := range cfg.Peers {
		for i := range f.peers {
			if f.peers[i].PublicKey == upd.PublicKey {
				f.peers[i].Endpoint = upd.Endpoint
			}
		}
	}
	return nil
}

func (f *fakeWG) Close() error { return nil }

func newTestApp(wg wgClient) *App {
	return &App{
		cfg: &Config{
			Endpoint:      "beacon",
			Interface:     "wg0",
			PeerPublicKey: peerKeyStr,
			PeerKey:       peerKey,
			PeerPort:      51820,
		},
		wg: wg,
	}
}

func TestSetEndpoint(t *testing.T) {
	t.Run("unchanged", func(t *testing.T) {
		wg := &fakeWG{
			peers: []wgtypes.Peer{
				{PublicKey: otherKey, Endpoint: &net.UDPAddr{IP: net.ParseIP("198.51.100.1"), Port: 51820}},
				{PublicKey: peerKey, Endpoint: &net.UDPAddr{IP: net.ParseIP("2001:db8::1"), Port: 51820}},
			},
		}
		if err := newTestApp(wg).setEndpoint("2001:db8::1"); err != nil {
			t.Fatal(err)
		}
		if len(wg.updates) != 0 {
			t.Fatalf("expected no ConfigureDevice call, got %d", len(wg.updates))
		}
	})
	t.Run("changed", func(t *testing.T) {
		wg := &fakeWG{
			peers: []wgtypes.Peer{{PublicKey: peerKey}},
		}
		if err := newTestApp(wg).setEndpoint("203.0.113.7"); err != nil {
			t.Fatal(err)
		}
		if len(wg.updates) != 1 || len(wg.updates[0].Peers) != 1 {
			t.Fatalf("expected 1 peer update, got %+v", wg.updates)
		}
		p := wg.updates[0].Peers[0]
		if !p.UpdateOnly || p.PublicKey != peerKey || p.Endpoint.String() != "203.0.113.7:51820" {
			t.Fatalf("unexpected peer config: %+v", p)
		}
	})
	t.Run("peer missing", func(t *testing.T) {
		wg := &fakeWG{
			peers: []wgtypes.Peer{{PublicKey: otherKey}},
		}
		if err := newTestApp(wg).setEndpoint("203.0.113.7"); err == nil {
			t.Fatal("expected an error")
		}
		if len(wg.updates) != 0 {
			t.Fatalf("ConfigureDevice must not run for missing peer, got %d", len(wg.updates))
		}
	})
	t.Run("device lookup fails", func(t *testing.T) {
		wg := &fakeWG{devErr: errors.New("netlink boom")}
		if err := newTestApp(wg).setEndpoint("203.0.113.7"); err == nil {
			t.Fatal("expected an error")
		}
	})
}

func TestHandler(t *testing.T) {
	cPub, cPriv, _ := box.GenerateKey(rand.Reader)
	sPub, sPriv, _ := box.GenerateKey(rand.Reader)
	wg := &fakeWG{
		peers: []wgtypes.Peer{
			{PublicKey: peerKey, Endpoint: &net.UDPAddr{IP: net.ParseIP("203.0.113.7"), Port: 51820}},
		},
	}
	a := newTestApp(wg)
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

	if got := do(http.MethodGet, "/healthz", nil); got != http.StatusNotFound {
		t.Errorf("GET /healthz: got %d, want 404", got)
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
	a := newTestApp(&fakeWG{})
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
	if _, err := parseWGKey(peerKeyStr); err != nil {
		t.Errorf("expected valid WG key, got %v", err)
	}
	for _, bad := range []string{"", "not-base64!", "-invalid", base64.StdEncoding.EncodeToString([]byte("short"))} {
		if _, err := parseWGKey(bad); err == nil {
			t.Errorf("expected invalid WG key %q", bad)
		}
	}
}

func TestStatePersistenceAndRestore(t *testing.T) {
	cPub, cPriv, _ := box.GenerateKey(rand.Reader)
	sPub, sPriv, _ := box.GenerateKey(rand.Reader)
	statePath := filepath.Join(t.TempDir(), "state.json")

	// First server instance receives a valid beacon and saves state.
	wg1 := &fakeWG{peers: []wgtypes.Peer{{PublicKey: peerKey}}}
	a1 := newTestApp(wg1)
	a1.cfg.StateFile = statePath
	a1.cipher = beacon.NewCipher(beacon.Keys{Peer: *cPub, Private: *sPriv})

	clientCipher := beacon.NewCipher(beacon.Keys{Peer: *sPub, Private: *cPriv})
	now := time.Now()
	msg, err := clientCipher.Seal("203.0.113.55", now)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	a1.routes().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/beacon", bytes.NewReader(msg)))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}

	// Simulate VPS reboot: new server instance with stale peer endpoint in kernel.
	wg2 := &fakeWG{
		peers: []wgtypes.Peer{
			{PublicKey: peerKey, Endpoint: &net.UDPAddr{IP: net.ParseIP("198.51.100.1"), Port: 51820}},
		},
	}
	a2 := newTestApp(wg2)
	a2.cfg.StateFile = statePath
	a2.cipher = beacon.NewCipher(beacon.Keys{Peer: *cPub, Private: *sPriv})
	a2.restoreState()

	// Endpoint should be restored immediately on boot.
	if len(wg2.updates) != 1 || wg2.updates[0].Peers[0].Endpoint.String() != "203.0.113.55:51820" {
		t.Fatalf("expected endpoint restored to 203.0.113.55:51820, got %+v", wg2.updates)
	}

	// Replaying the pre-reboot message must still be rejected after restart!
	rec2 := httptest.NewRecorder()
	a2.routes().ServeHTTP(rec2, httptest.NewRequest(http.MethodPost, "/beacon", bytes.NewReader(msg)))
	if rec2.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on replayed message after restart, got %d", rec2.Code)
	}
}

func TestHandlerDirectPeerIP(t *testing.T) {
	cPub, cPriv, _ := box.GenerateKey(rand.Reader)
	sPub, sPriv, _ := box.GenerateKey(rand.Reader)
	wg := &fakeWG{peers: []wgtypes.Peer{{PublicKey: peerKey}}}
	a := newTestApp(wg)
	a.cipher = beacon.NewCipher(beacon.Keys{Peer: *cPub, Private: *sPriv})
	h := a.routes()

	clientCipher := beacon.NewCipher(beacon.Keys{Peer: *sPub, Private: *cPriv})

	// Loopback RemoteAddr must be rejected for timestamp-only beacons.
	msgLoopback, err := clientCipher.Seal("", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	reqBad := httptest.NewRequest(http.MethodPost, "/beacon", bytes.NewReader(msgLoopback))
	reqBad.RemoteAddr = "127.0.0.1:54321"
	recBad := httptest.NewRecorder()
	h.ServeHTTP(recBad, reqBad)
	if recBad.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for loopback RemoteAddr, got %d", recBad.Code)
	}

	// Valid public IPv4 RemoteAddr updates the WireGuard peer with zero payload IP.
	msgV4, err := clientCipher.Seal("", time.Now().Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if len(msgV4) != 48 {
		t.Fatalf("expected 48-byte timestamp-only beacon, got %d", len(msgV4))
	}
	reqV4 := httptest.NewRequest(http.MethodPost, "/beacon", bytes.NewReader(msgV4))
	reqV4.RemoteAddr = "203.0.113.42:54321"
	recV4 := httptest.NewRecorder()
	h.ServeHTTP(recV4, reqV4)
	if recV4.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", recV4.Code)
	}
	if len(wg.updates) != 1 || wg.updates[0].Peers[0].Endpoint.String() != "203.0.113.42:51820" {
		t.Fatalf("expected endpoint 203.0.113.42:51820, got %+v", wg.updates)
	}

	// Valid public IPv6 RemoteAddr works too.
	msgV6, err := clientCipher.Seal("", time.Now().Add(2*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	reqV6 := httptest.NewRequest(http.MethodPost, "/beacon", bytes.NewReader(msgV6))
	reqV6.RemoteAddr = "[2001:db8::9]:54321"
	recV6 := httptest.NewRecorder()
	h.ServeHTTP(recV6, reqV6)
	if recV6.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", recV6.Code)
	}
	if len(wg.updates) != 2 || wg.updates[1].Peers[0].Endpoint.String() != "[2001:db8::9]:51820" {
		t.Fatalf("expected endpoint [2001:db8::9]:51820, got %+v", wg.updates)
	}
}
