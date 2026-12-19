package main

import (
	"fmt"
	"os"
	"strconv"
	"strings"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"wg-beacon/internal/envfile"
)

type Config struct {
	BindAddr        string
	Port            string
	Endpoint        string
	Interface       string
	PeerPublicKey   string
	PeerKey         wgtypes.Key
	PeerPort        int
	AllowPrivateIPs bool
	StateFile       string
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
	peerPortStr, err := envfile.ValidatePort("PEER_PORT", os.Getenv("PEER_PORT"))
	if err != nil {
		return nil, err
	}
	peerPort, err := strconv.Atoi(peerPortStr)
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

	peerKeyStr := strings.TrimSpace(os.Getenv("PEER_PUBLIC_KEY"))
	peerKey, err := parseWGKey(peerKeyStr)
	if err != nil {
		return nil, err
	}

	return &Config{
		BindAddr:        strings.TrimSpace(os.Getenv("BIND_ADDR")),
		Port:            port,
		Endpoint:        endpoint,
		Interface:       iface,
		PeerPublicKey:   peerKeyStr,
		PeerKey:         peerKey,
		PeerPort:        peerPort,
		AllowPrivateIPs: envfile.ParseBool(os.Getenv("ALLOW_PRIVATE_IPS")),
		StateFile:       strings.TrimSpace(os.Getenv("STATE_FILE")),
	}, nil
}

// validateInterfaceName ensures WG_INTERFACE fits Linux IFNAMSIZ (1..15) and is safe.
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

// parseWGKey parses PEER_PUBLIC_KEY as a standard 32-byte base64 WireGuard public key.
func parseWGKey(raw string) (wgtypes.Key, error) {
	if raw == "" {
		return wgtypes.Key{}, fmt.Errorf("PEER_PUBLIC_KEY is required")
	}
	k, err := wgtypes.ParseKey(raw)
	if err != nil {
		return wgtypes.Key{}, fmt.Errorf("PEER_PUBLIC_KEY must be a valid base64 WireGuard key: %w", err)
	}
	return k, nil
}
