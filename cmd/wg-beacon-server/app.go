package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os/exec"
	"strings"
	"sync"
	"time"

	"wg-beacon/internal/beacon"
)

const (
	maxBodySize     = beacon.MaxMessageSize
	wgExecTimeout   = 5 * time.Second
	shutdownTimeout = 5 * time.Second
	rateBurst       = 5.0
	ratePerSecond   = 1.0
)

// runner runs a command with a context and returns its stdout; swapped out in tests.
type runner func(ctx context.Context, name string, args ...string) ([]byte, error)

func execRunner(ctx context.Context, name string, args ...string) ([]byte, error) {
	return exec.CommandContext(ctx, name, args...).Output() //nolint:gosec // args are validated config values and a validated IP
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
	run     runner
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
	return &App{
		cfg:     cfg,
		cipher:  cipher,
		run:     execRunner,
		limiter: newTokenBucket(ratePerSecond, rateBurst),
	}, nil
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
	a.last = ts

	ctx, cancel := context.WithTimeout(r.Context(), wgExecTimeout)
	defer cancel()

	if err := a.setEndpoint(ctx, ip); err != nil {
		log.Printf("setting endpoint: %v", err)
		http.Error(w, "Failed to update WireGuard endpoint", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusOK)
}

// setEndpoint points the configured peer at ip:PEER_PORT, doing nothing if it already is.
func (a *App) setEndpoint(ctx context.Context, ip string) error {
	ep := net.JoinHostPort(ip, a.cfg.PeerPort)
	out, err := a.run(ctx, "wg", "show", a.cfg.Interface, "endpoints")
	if err != nil {
		return fmt.Errorf("wg show %s endpoints: %w", a.cfg.Interface, err)
	}

	found := false
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Fields(line)
		if len(f) == 2 && f[0] == a.cfg.PeerPublicKey {
			if f[1] == ep {
				return nil
			}
			found = true
			break
		}
	}
	// wg set would silently create a missing peer.
	if !found {
		return fmt.Errorf("peer %s is not configured on %s", a.cfg.PeerPublicKey, a.cfg.Interface)
	}

	if _, err := a.run(ctx, "wg", "set", a.cfg.Interface, "peer", a.cfg.PeerPublicKey, "endpoint", ep); err != nil {
		return fmt.Errorf("wg set: %w", err)
	}
	log.Printf("endpoint of %s set to %s", a.cfg.PeerPublicKey, ep)
	return nil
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
