package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"wg-beacon/internal/beacon"
)

const maxStateFileSize = 1024

type persistedState struct {
	LastTimestamp int64  `json:"last_timestamp"`
	LastIP        string `json:"last_ip"`
}

func loadState(path string) (*persistedState, error) {
	if path == "" {
		return nil, nil
	}
	f, err := os.Open(path) //nolint:gosec // configured local state path
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("opening state file: %w", err)
	}
	defer f.Close()

	raw, err := io.ReadAll(io.LimitReader(f, maxStateFileSize+1))
	if err != nil {
		return nil, fmt.Errorf("reading state file: %w", err)
	}
	if len(raw) > maxStateFileSize {
		return nil, fmt.Errorf("state file %s is unexpectedly large", path)
	}
	var st persistedState
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, fmt.Errorf("parsing state file: %w", err)
	}
	return &st, nil
}

// saveState writes state atomically via a 0600 temp file in the same directory.
func saveState(path string, st persistedState) error {
	if path == "" {
		return nil
	}
	data, err := json.Marshal(st)
	if err != nil {
		return err
	}
	data = append(data, '\n')

	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".wg-beacon-state-*")
	if err != nil {
		return fmt.Errorf("creating temp state file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil { //nolint:gosec // configured local state path
		return fmt.Errorf("replacing state file: %w", err)
	}
	cleanup = false
	return nil
}

// restoreState reloads the last replay timestamp and reapplies the last known
// endpoint to WireGuard so a VPS reboot recovers the tunnel immediately.
func (a *App) restoreState() {
	if a.cfg.StateFile == "" {
		return
	}
	st, err := loadState(a.cfg.StateFile)
	if err != nil {
		logWarn("loading state from %s: %v", a.cfg.StateFile, err)
		return
	}
	if st == nil {
		return
	}

	a.mu.Lock()
	defer a.mu.Unlock()

	if st.LastTimestamp > a.last {
		a.last = st.LastTimestamp
	}
	if st.LastIP == "" {
		return
	}
	addr, err := beacon.ValidateIP(st.LastIP, a.cfg.AllowPrivateIPs)
	if err != nil {
		logWarn("ignoring invalid persisted IP in %s: %v", a.cfg.StateFile, err)
		return
	}
	if err := a.setEndpoint(addr.String()); err != nil {
		logWarn("restoring persisted endpoint %s: %v", addr, err)
		return
	}
	logInfo("restored state from %s (ip=%s, last_ts=%d)", a.cfg.StateFile, addr, a.last)
}
