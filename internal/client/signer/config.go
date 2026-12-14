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
	// WindowsApprovalUAC approves each execution with a single UAC prompt (no passphrase).
	WindowsApprovalUAC = "uac"
	// WindowsApprovalPassphrase prompts for the key passphrase via Windows Security (CredUI).
	WindowsApprovalPassphrase = "passphrase"
)

// ClientConfig stores per-user client preferences in config.json.
type ClientConfig struct {
	Windows struct {
		ApprovalMode string `json:"approval_mode,omitempty"`
	} `json:"windows,omitempty"`
}

// ClientConfigPath returns the per-user config.json path alongside the keys directory.
func ClientConfigPath() (string, error) {
	keyDir, err := DefaultKeyDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(filepath.Dir(keyDir), "config.json"), nil
}

// ValidateWindowsApprovalMode normalizes and checks windows.approval_mode.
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

// LoadClientConfig reads config.json, returning an empty config when absent.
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
		return ClientConfig{}, fmt.Errorf("read config %s: %w", path, err)
	}
	var cfg ClientConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		return ClientConfig{}, fmt.Errorf("parse config %s: %w", path, err)
	}
	if cfg.Windows.ApprovalMode != "" {
		mode, err := ValidateWindowsApprovalMode(cfg.Windows.ApprovalMode)
		if err != nil {
			return ClientConfig{}, fmt.Errorf("invalid config %s: %w", path, err)
		}
		cfg.Windows.ApprovalMode = mode
	}
	return cfg, nil
}

// SaveClientConfig validates and atomically writes config.json.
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
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(data, '\n'), 0600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func (c ClientConfig) resolveWindowsMode(hasWrap bool) string {
	if c.Windows.ApprovalMode != "" {
		return c.Windows.ApprovalMode
	}
	if hasWrap {
		return WindowsApprovalUAC
	}
	return WindowsApprovalPassphrase
}
