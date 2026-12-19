package main

import (
	"encoding/base64"
	"fmt"
	"os"
	"strings"

	"wg-beacon/internal/envfile"
)

type Config struct {
	BindAddr        string
	Port            string
	Endpoint        string
	Interface       string
	PeerPublicKey   string
	PeerPort        string
	AllowPrivateIPs bool
}

// loadConfig reads the environment, with an optional .env that never overrides real env vars.
func loadConfig() (*Config, error) {
	if err := envfile.LoadOptional(".env"); err != nil {
		return nil, fmt.Errorf("loading .env: %w", err)
	}

	port, err := envfile.ValidatePort("PORT", os.Getenv("PORT"))
	if err != nil {
		return nil, err
	}
	peerPort, err := envfile.ValidatePort("PEER_PORT", os.Getenv("PEER_PORT"))
	if err != nil {
		return nil, err
	}
	endpoint, err := envfile.NormalizeEndpoint(os.Getenv("ENDPOINT"))
	if err != nil {
		return nil, err
	}

	iface := strings.TrimSpace(os.Getenv("WG_INTERFACE"))
	if iface == "" {
		iface = "wg0"
	}
	if err := validateInterfaceName(iface); err != nil {
		return nil, err
	}

	peerKey := strings.TrimSpace(os.Getenv("PEER_PUBLIC_KEY"))
	if err := validateWGKey(peerKey); err != nil {
		return nil, err
	}

	return &Config{
		BindAddr:        strings.TrimSpace(os.Getenv("BIND_ADDR")),
		Port:            port,
		Endpoint:        endpoint,
		Interface:       iface,
		PeerPublicKey:   peerKey,
		PeerPort:        peerPort,
		AllowPrivateIPs: envfile.ParseBool(os.Getenv("ALLOW_PRIVATE_IPS")),
	}, nil
}

// validateInterfaceName ensures WG_INTERFACE fits Linux IFNAMSIZ (1..15) and cannot be parsed as a CLI flag.
func validateInterfaceName(name string) error {
	if len(name) == 0 || len(name) > 15 || name[0] == '-' {
		return fmt.Errorf("WG_INTERFACE must be 1-15 safe characters and not start with '-': %q", name)
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.'
		if !ok {
			return fmt.Errorf("WG_INTERFACE contains invalid character %q", c)
		}
	}
	return nil
}

// validateWGKey checks that PEER_PUBLIC_KEY is a standard 32-byte base64 WireGuard key.
func validateWGKey(key string) error {
	if key == "" {
		return fmt.Errorf("PEER_PUBLIC_KEY is required")
	}
	if key[0] == '-' {
		return fmt.Errorf("PEER_PUBLIC_KEY must not start with '-'")
	}
	raw, err := base64.StdEncoding.DecodeString(key)
	if err != nil || len(raw) != 32 {
		return fmt.Errorf("PEER_PUBLIC_KEY must be a valid 32-byte base64 WireGuard public key")
	}
	return nil
}
