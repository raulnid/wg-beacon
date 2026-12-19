package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"wg-beacon/internal/beacon"
)

const (
	maxBodySize     = beacon.MaxMessageSize
	shutdownTimeout = 5 * time.Second
	rateBurst       = 5.0
	ratePerSecond   = 1.0
)

// wgClient is the subset of *wgctrl.Client used by the server; swapped out in tests.
type wgClient interface {
	Device(name string) (*wgtypes.Device, error)
	ConfigureDevice(name string, cfg wgtypes.Config) error
	Close() error
}

// tokenBucket is a tiny zero-dependency rate limiter protecting the public endpoint.
type tokenBucket struct {
	mu     sync.Mutex
	tokens float64
	last   time.Time
	burst  float64
	rate   float64
}

func newTokenBucket(ratePerSec, burst float64) *tokenBucket {
	return &tokenBucket{
		tokens: burst,
		last:   time.Now(),
		burst:  burst,
		rate:   ratePerSec,
	}
}

func (b *tokenBucket) allow(now time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if elapsed := now.Sub(b.last).Seconds(); elapsed > 0 {
		b.tokens = min(b.burst, b.tokens+elapsed*b.rate)
		b.last = now
	}
	if b.tokens < 1.0 {
		return false
	}
	b.tokens -= 1.0
	return true
}

type App struct {
	cfg     *Config
	cipher  *beacon.Cipher
	wg      wgClient
	limiter *tokenBucket

	mu   sync.Mutex // guards last and serializes endpoint updates
	last int64      // timestamp of the last accepted message
}

func NewApp(cfg *Config) (*App, error) {
	cipher, err := beacon.LoadCipher("pem/client_public", "pem/server_private")
	if err != nil {
		return nil, err
	}
	cipher.AllowPrivateIPs(cfg.AllowPrivateIPs)

	wg, err := wgctrl.New()
	if err != nil {
		return nil, fmt.Errorf("opening WireGuard netlink client: %w", err)
	}

	app := &App{
		cfg:     cfg,
		cipher:  cipher,
		wg:      wg,
		limiter: newTokenBucket(ratePerSecond, rateBurst),
	}
	app.restoreState()
	return app, nil
}

func logInfo(format string, args ...any) {
	log.Printf(format, args...)
}

func logWarn(format string, args ...any) {
	log.Printf("warning: "+format, args...)
}

// Close releases the underlying WireGuard netlink client.
func (a *App) Close() error {
	if a.wg != nil {
		return a.wg.Close()
	}
	return nil
}

func (a *App) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok\n")
	})
	mux.HandleFunc("POST /"+a.cfg.Endpoint, a.handleUpdateIP)
	return mux
}

func (a *App) handleUpdateIP(w http.ResponseWriter, r *http.Request) {
	if a.limiter != nil && !a.limiter.allow(time.Now()) {
		http.Error(w, "Too Many Requests", http.StatusTooManyRequests)
		return
	}

	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBodySize))
	if err != nil {
		http.Error(w, "Failed to read request body", http.StatusBadRequest)
		return
	}

	a.mu.Lock()
	defer a.mu.Unlock()

	ip, ts, err := a.cipher.Open(body, time.Now(), a.last)
	switch {
	case errors.Is(err, beacon.ErrMalformed) || errors.Is(err, beacon.ErrInvalidIP):
		http.Error(w, "Malformed message", http.StatusBadRequest)
		return
	case err != nil:
		log.Printf("rejected message from %s: %v", r.RemoteAddr, err) //nolint:gosec // RemoteAddr is host:port set by net/http
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}
	if ip == "" {
		peerIP, err := extractPeerIP(r.RemoteAddr, a.cfg.AllowPrivateIPs)
		if err != nil {
			log.Printf("rejected peer address %s: %v", r.RemoteAddr, err) //nolint:gosec // RemoteAddr is host:port set by net/http
			http.Error(w, "Invalid peer address", http.StatusBadRequest)
			return
		}
		ip = peerIP
	}
	a.last = ts

	if err := a.setEndpoint(ip); err != nil {
		log.Printf("setting endpoint: %v", err)
		http.Error(w, "Failed to update WireGuard endpoint", http.StatusInternalServerError)
		return
	}
	if err := saveState(a.cfg.StateFile, persistedState{LastTimestamp: ts, LastIP: ip}); err != nil {
		logWarn("saving state to %s: %v", a.cfg.StateFile, err)
	}
	w.WriteHeader(http.StatusOK)
}

func extractPeerIP(remoteAddr string, allowPrivate bool) (string, error) {
	ap, err := netip.ParseAddrPort(remoteAddr)
	if err != nil {
		return "", err
	}
	addr, err := beacon.ValidateIP(ap.Addr().String(), allowPrivate)
	if err != nil {
		return "", err
	}
	return addr.String(), nil
}

// setEndpoint points the configured peer at ip:PEER_PORT over netlink, doing nothing if already set.
func (a *App) setEndpoint(ip string) error {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return fmt.Errorf("invalid IP %q: %w", ip, err)
	}
	target := netip.AddrPortFrom(addr.Unmap(), uint16(a.cfg.PeerPort)) //nolint:gosec // PeerPort validated 1..65535

	dev, err := a.wg.Device(a.cfg.Interface)
	if err != nil {
		return fmt.Errorf("reading WireGuard interface %s: %w", a.cfg.Interface, err)
	}

	found := false
	for _, peer := range dev.Peers {
		if peer.PublicKey == a.cfg.PeerKey {
			if sameEndpoint(peer.Endpoint, target) {
				return nil
			}
			found = true
			break
		}
	}
	if !found {
		return fmt.Errorf("peer %s is not configured on %s", a.cfg.PeerPublicKey, a.cfg.Interface)
	}

	err = a.wg.ConfigureDevice(a.cfg.Interface, wgtypes.Config{
		Peers: []wgtypes.PeerConfig{
			{
				PublicKey:  a.cfg.PeerKey,
				UpdateOnly: true,
				Endpoint:   net.UDPAddrFromAddrPort(target),
			},
		},
	})
	if err != nil {
		return fmt.Errorf("configuring WireGuard peer: %w", err)
	}
	log.Printf("endpoint of %s set to %s", a.cfg.PeerPublicKey, target) //nolint:gosec // PeerPublicKey is validated base64 and target is a validated netip.AddrPort
	return nil
}

func sameEndpoint(cur *net.UDPAddr, target netip.AddrPort) bool {
	if cur == nil {
		return false
	}
	curAddr, ok := netip.AddrFromSlice(cur.IP)
	if !ok {
		return false
	}
	return curAddr.Unmap() == target.Addr() && cur.Port == int(target.Port())
}

func (a *App) Run(ctx context.Context) error {
	addr := net.JoinHostPort(a.cfg.BindAddr, a.cfg.Port)
	server := &http.Server{
		Addr:              addr,
		Handler:           a.routes(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    4 << 10,
	}

	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	log.Printf("listening on %s", ln.Addr())

	errCh := make(chan error, 1)
	go func() {
		errCh <- server.Serve(ln)
	}()

	select {
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-ctx.Done():
		log.Printf("shutting down")
		shutCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()
		if err := server.Shutdown(shutCtx); err != nil {
			return fmt.Errorf("graceful shutdown: %w", err)
		}
		err := <-errCh
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}
