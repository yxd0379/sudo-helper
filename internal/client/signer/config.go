package signer

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const (
	// WindowsApprovalUAC approves each command with a single Windows UAC prompt (no passphrase).
	WindowsApprovalUAC = "uac"
	// WindowsApprovalPassphrase approves each command by prompting for the key passphrase.
	WindowsApprovalPassphrase = "passphrase"
)

// ClientConfig holds local client preferences stored alongside keys in config.json.
type ClientConfig struct {
	Windows WindowsConfig `json:"windows,omitempty"`
}

// WindowsConfig configures local approval behavior on Windows clients.
type WindowsConfig struct {
	ApprovalMode string `json:"approval_mode,omitempty"`
}

// ClientConfigPath returns the per-user client config.json path.
func ClientConfigPath() (string, error) {
	keyDir, err := DefaultKeyDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(filepath.Dir(keyDir), "config.json"), nil
}

// ValidateWindowsApprovalMode normalizes and validates a Windows approval mode value.
func ValidateWindowsApprovalMode(mode string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case WindowsApprovalUAC:
		return WindowsApprovalUAC, nil
	case WindowsApprovalPassphrase:
		return WindowsApprovalPassphrase, nil
	default:
		return "", fmt.Errorf("invalid windows.approval_mode %q (want %q or %q)", mode, WindowsApprovalUAC, WindowsApprovalPassphrase)
	}
}

// LoadClientConfig loads config.json, returning an empty config when the file does not exist.
func LoadClientConfig() (ClientConfig, error) {
	path, err := ClientConfigPath()
	if err != nil {
		return ClientConfig{}, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return ClientConfig{}, nil
		}
		return ClientConfig{}, fmt.Errorf("read client config %s: %w", path, err)
	}
	var cfg ClientConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		return ClientConfig{}, fmt.Errorf("parse client config %s: %w", path, err)
	}
	if cfg.Windows.ApprovalMode != "" {
		mode, err := ValidateWindowsApprovalMode(cfg.Windows.ApprovalMode)
		if err != nil {
			return ClientConfig{}, fmt.Errorf("invalid client config %s: %w", path, err)
		}
		cfg.Windows.ApprovalMode = mode
	}
	return cfg, nil
}

// SaveClientConfig validates and atomically persists config.json.
func SaveClientConfig(cfg ClientConfig) error {
	if cfg.Windows.ApprovalMode != "" {
		mode, err := ValidateWindowsApprovalMode(cfg.Windows.ApprovalMode)
		if err != nil {
			return err
		}
		cfg.Windows.ApprovalMode = mode
	}
	path, err := ClientConfigPath()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// EffectiveWindowsApprovalMode resolves the active approval mode for an existing key.
// Explicit config always wins; when unset, mode follows whether a UAC wrap file exists.
func (c ClientConfig) EffectiveWindowsApprovalMode(hasWinWrap bool) string {
	if c.Windows.ApprovalMode != "" {
		return c.Windows.ApprovalMode
	}
	if hasWinWrap {
		return WindowsApprovalUAC
	}
	return WindowsApprovalPassphrase
}

// NewKeyWindowsApprovalMode resolves the approval mode for newly created keys.
func (c ClientConfig) NewKeyWindowsApprovalMode() string {
	if c.Windows.ApprovalMode != "" {
		return c.Windows.ApprovalMode
	}
	return WindowsApprovalUAC
}
