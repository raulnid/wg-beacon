package main

import (
	"context"
	"crypto/rand"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"golang.org/x/crypto/nacl/box"

	"wg-beacon/internal/beacon"
)

func TestRunFallbackAndRoundtrip(t *testing.T) {
	cPub, cPriv, err := box.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sPub, sPriv, err := box.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	// Provider 1: fails with 500
	p1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "down", http.StatusInternalServerError)
	}))
	defer p1.Close()

	// Provider 2: tries to return loopback (must be rejected)
	p2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "127.0.0.1\n")
	}))
	defer p2.Close()

	// Provider 3: tries to redirect (must be refused)
	p3 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://127.0.0.1/", http.StatusFound)
	}))
	defer p3.Close()

	// Provider 4: valid public IP
	p4 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "203.0.113.99\n")
	}))
	defer p4.Close()

	// Mock beacon server verifying the sealed payload
	serverCipher := beacon.NewCipher(beacon.Keys{Peer: *cPub, Private: *sPriv})
	var receivedIP string
	beaconSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("reading body: %v", err)
			http.Error(w, "bad", http.StatusBadRequest)
			return
		}
		ip, _, err := serverCipher.Open(body, time.Now(), 0)
		if err != nil {
			t.Errorf("opening beacon: %v", err)
			http.Error(w, "unauth", http.StatusUnauthorized)
			return
		}
		receivedIP = ip
		w.WriteHeader(http.StatusOK)
	}))
	defer beaconSrv.Close()

	app := &App{
		cfg: &Config{
			TargetURL:   beaconSrv.URL + "/beacon",
			IPProviders: []string{p1.URL, p2.URL, p3.URL, p4.URL},
		},
		cipher: beacon.NewCipher(beacon.Keys{Peer: *sPub, Private: *cPriv}),
		client: newHTTPClient(),
	}

	if err := app.Run(context.Background()); err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	if receivedIP != "203.0.113.99" {
		t.Fatalf("server received %q, want 203.0.113.99", receivedIP)
	}
}

func TestRunDirectMode(t *testing.T) {
	cPub, cPriv, err := box.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sPub, sPriv, err := box.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	serverCipher := beacon.NewCipher(beacon.Keys{Peer: *cPub, Private: *sPriv})
	var gotLen int
	var gotIP string
	beaconSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("reading body: %v", err)
			http.Error(w, "bad", http.StatusBadRequest)
			return
		}
		gotLen = len(body)
		ip, _, err := serverCipher.Open(body, time.Now(), 0)
		if err != nil {
			t.Errorf("opening beacon: %v", err)
			http.Error(w, "unauth", http.StatusUnauthorized)
			return
		}
		gotIP = ip
		w.WriteHeader(http.StatusOK)
	}))
	defer beaconSrv.Close()

	app := &App{
		cfg:    &Config{TargetURL: beaconSrv.URL + "/beacon"},
		cipher: beacon.NewCipher(beacon.Keys{Peer: *sPub, Private: *cPriv}),
		client: newHTTPClient(),
	}

	if err := app.Run(context.Background()); err != nil {
		t.Fatalf("direct Run failed: %v", err)
	}
	if gotLen != 48 || gotIP != "" {
		t.Fatalf("expected 48-byte timestamp-only beacon with empty IP, got len=%d ip=%q", gotLen, gotIP)
	}
}

func TestParseProviders(t *testing.T) {
	got, err := parseProviders("")
	if err != nil || len(got) != 0 {
		t.Fatalf("empty IP_PROVIDERS should enable direct mode (nil), got %v %v", got, err)
	}
	got, err = parseProviders("https://api.ipify.org, https://icanhazip.com")
	if err != nil || len(got) != 2 {
		t.Fatalf("custom providers failed: %v %v", got, err)
	}
	for _, bad := range []string{"http://insecure.example.com", "not-a-url", ",,,"} {
		if _, err := parseProviders(bad); err == nil {
			t.Errorf("expected error for IP_PROVIDERS=%q", bad)
		}
	}
}
