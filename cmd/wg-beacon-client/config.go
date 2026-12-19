package main

import (
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
	"time"

	"wg-beacon/internal/envfile"
)

var defaultIPProviders = []string{
	"https://api.ipify.org",
	"https://icanhazip.com",
	"https://ifconfig.me/ip",
}

type Config struct {
	Scheme          string
	Host            string
	Port            string
	Endpoint        string
	TargetURL       string
	Interval        time.Duration
	IPProviders     []string
	AllowPrivateIPs bool
}

// loadConfig reads the environment, with an optional .env that never overrides real env vars.
func loadConfig() (*Config, error) {
	if err := envfile.LoadOptional(".env"); err != nil {
		return nil, fmt.Errorf("loading .env: %w", err)
	}

	host := strings.TrimSpace(os.Getenv("HOST"))
	if host == "" {
		return nil, fmt.Errorf("HOST is required")
	}
	if strings.ContainsAny(host, " \t\r\n/\\?#") {
		return nil, fmt.Errorf("HOST must be a hostname or IP without scheme/path, got %q", host)
	}

	port, err := envfile.ValidatePort("PORT", os.Getenv("PORT"))
	if err != nil {
		return nil, err
	}
	endpoint, err := envfile.NormalizeEndpoint(os.Getenv("ENDPOINT"))
	if err != nil {
		return nil, err
	}

	scheme := strings.ToLower(strings.TrimSpace(os.Getenv("SCHEME")))
	if scheme == "" {
		scheme = "http"
	}
	if scheme != "http" && scheme != "https" {
		return nil, fmt.Errorf("SCHEME must be http or https, got %q", scheme)
	}

	interval := 5 * time.Minute
	if s := strings.TrimSpace(os.Getenv("INTERVAL")); s != "" {
		d, err := time.ParseDuration(s)
		if err != nil || d <= 0 {
			return nil, fmt.Errorf("INTERVAL must be a positive duration, got %q", s)
		}
		interval = d
	}

	providers, err := parseProviders(os.Getenv("IP_PROVIDERS"))
	if err != nil {
		return nil, err
	}

	return &Config{
		Scheme:          scheme,
		Host:            host,
		Port:            port,
		Endpoint:        endpoint,
		TargetURL:       fmt.Sprintf("%s://%s/%s", scheme, net.JoinHostPort(host, port), endpoint),
		Interval:        interval,
		IPProviders:     providers,
		AllowPrivateIPs: envfile.ParseBool(os.Getenv("ALLOW_PRIVATE_IPS")),
	}, nil
}

func parseProviders(raw string) ([]string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		out := make([]string, len(defaultIPProviders))
		copy(out, defaultIPProviders)
		return out, nil
	}
	var out []string
	for _, item := range strings.Split(raw, ",") {
		s := strings.TrimSpace(item)
		if s == "" {
			continue
		}
		u, err := url.Parse(s)
		if err != nil || u.Scheme != "https" || u.Host == "" {
			return nil, fmt.Errorf("IP_PROVIDERS entries must be valid https:// URLs, got %q", s)
		}
		out = append(out, s)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("IP_PROVIDERS must contain at least one https:// URL")
	}
	return out, nil
}
