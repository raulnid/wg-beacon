// Package envfile loads an optional .env file without overriding existing
// environment variables and provides shared configuration validators.
package envfile

import (
	"bufio"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strconv"
	"strings"
)

// LoadOptional reads KEY=VALUE pairs from path if it exists and sets any key
// not already present in the process environment.
func LoadOptional(path string) error {
	f, err := os.Open(path) //nolint:gosec // fixed local config path
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("opening %s: %w", path, err)
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	for lineNum := 1; scanner.Scan(); lineNum++ {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			return fmt.Errorf("%s:%d: expected KEY=VALUE", path, lineNum)
		}
		key = strings.TrimSpace(key)
		if key == "" || strings.ContainsAny(key, " \t") {
			return fmt.Errorf("%s:%d: invalid variable name %q", path, lineNum, key)
		}
		val = parseValue(val)
		if _, exists := os.LookupEnv(key); !exists {
			if err := os.Setenv(key, val); err != nil {
				return fmt.Errorf("%s:%d: setting %s: %w", path, lineNum, key, err)
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return fmt.Errorf("reading %s: %w", path, err)
	}
	return nil
}

func parseValue(raw string) string {
	val := strings.TrimSpace(raw)
	if len(val) >= 2 {
		if val[0] == '"' && val[len(val)-1] == '"' {
			if unq, err := strconv.Unquote(val); err == nil {
				return unq
			}
			return val[1 : len(val)-1]
		}
		if val[0] == '\'' && val[len(val)-1] == '\'' {
			return val[1 : len(val)-1]
		}
	}
	if i := strings.Index(val, " #"); i >= 0 {
		val = strings.TrimSpace(val[:i])
	}
	return val
}

// ValidatePort ensures raw is a valid TCP/UDP port number (1-65535).
func ValidatePort(name, raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", fmt.Errorf("%s is required", name)
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 || n > 65535 {
		return "", fmt.Errorf("%s must be a port between 1 and 65535, got %q", name, raw)
	}
	return strconv.Itoa(n), nil
}

// NormalizeEndpoint strips any leading slash and verifies the path contains no
// whitespace, query strings, fragments, or traversal segments.
func NormalizeEndpoint(raw string) (string, error) {
	ep := strings.TrimLeft(strings.TrimSpace(raw), "/")
	if ep == "" {
		return "", errors.New("ENDPOINT is required")
	}
	if strings.ContainsAny(ep, " \t\r\n?#\\") || strings.Contains(ep, "..") {
		return "", fmt.Errorf("ENDPOINT contains invalid characters: %q", raw)
	}
	return ep, nil
}

// ParseBool parses a common truthy env var value ("1", "true", "yes").
func ParseBool(raw string) bool {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "1", "true", "yes":
		return true
	default:
		return false
	}
}
