package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"time"

	"wg-beacon/internal/beacon"
)

const (
	httpTimeout   = 10 * time.Second
	maxIPBodySize = 64
)

type App struct {
	cfg    *Config
	cipher *beacon.Cipher
	client *http.Client
	lastIP string
}

func newHTTPClient() *http.Client {
	return &http.Client{
		Timeout: httpTimeout,
		// Never follow redirects from public IP echo providers or beacon server.
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func NewApp(cfg *Config) (*App, error) {
	cipher, err := beacon.LoadCipher("pem/server_public", "pem/client_private")
	if err != nil {
		return nil, err
	}
	cipher.AllowPrivateIPs(cfg.AllowPrivateIPs)
	if len(cfg.IPProviders) == 0 {
		log.Printf("beaconing directly to %s every %s (server uses peer IP)", cfg.TargetURL, cfg.Interval)
	} else {
		log.Printf("reporting public IP to %s every %s", cfg.TargetURL, cfg.Interval)
	}
	return &App{
		cfg:    cfg,
		cipher: cipher,
		client: newHTTPClient(),
	}, nil
}

func (a *App) Run(ctx context.Context) error {
	var ip string
	if len(a.cfg.IPProviders) > 0 {
		var err error
		ip, err = a.fetchPublicIP(ctx)
		if err != nil {
			return fmt.Errorf("fetching public IP: %w", err)
		}
	}
	msg, err := a.cipher.Seal(ip, time.Now())
	if err != nil {
		return err
	}
	if err := a.postIP(ctx, msg); err != nil {
		return fmt.Errorf("reporting beacon to server: %w", err)
	}
	if ip != "" && ip != a.lastIP {
		log.Printf("reported public IP %s", ip)
		a.lastIP = ip
	}
	return nil
}

func (a *App) fetchPublicIP(ctx context.Context) (string, error) {
	var errs []error
	for _, providerURL := range a.cfg.IPProviders {
		ip, err := a.fetchIPFrom(ctx, providerURL)
		if err == nil {
			return ip, nil
		}
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		errs = append(errs, fmt.Errorf("%s: %w", providerURL, err))
	}
	return "", errors.Join(errs...)
}

func (a *App) fetchIPFrom(ctx context.Context, providerURL string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, providerURL, nil)
	if err != nil {
		return "", err
	}
	resp, err := a.client.Do(req) //nolint:gosec // providerURL is validated config (https://)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 512))
		return "", fmt.Errorf("unexpected status %s", resp.Status)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxIPBodySize))
	if err != nil {
		return "", err
	}
	addr, err := beacon.ValidateIP(string(raw), a.cfg.AllowPrivateIPs)
	if err != nil {
		return "", err
	}
	return addr.String(), nil
}

func (a *App) postIP(ctx context.Context, msg []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.cfg.TargetURL, bytes.NewReader(msg))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	resp, err := a.client.Do(req) //nolint:gosec // TargetURL is validated config
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 512))

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("unexpected status %s", resp.Status)
	}
	return nil
}
