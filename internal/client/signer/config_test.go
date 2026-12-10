package signer

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func setTestConfigHome(t *testing.T, dir string) {
	t.Helper()
	switch runtime.GOOS {
	case "windows":
		t.Setenv("APPDATA", dir)
	case "darwin":
		t.Setenv("HOME", dir)
	default:
		t.Setenv("XDG_CONFIG_HOME", dir)
		t.Setenv("HOME", dir)
	}
}

func TestClientConfigRoundTripAndValidation(t *testing.T) {
	setTestConfigHome(t, t.TempDir())

	cfg, err := LoadClientConfig()
	if err != nil {
		t.Fatalf("LoadClientConfig(missing): %v", err)
	}
	if cfg.Windows.ApprovalMode != "" {
		t.Fatalf("expected empty default approval_mode, got %q", cfg.Windows.ApprovalMode)
	}
	if got := cfg.NewKeyWindowsApprovalMode(); got != WindowsApprovalUAC {
		t.Fatalf("NewKeyWindowsApprovalMode = %q, want %q", got, WindowsApprovalUAC)
	}
	if got := cfg.EffectiveWindowsApprovalMode(true); got != WindowsApprovalUAC {
		t.Fatalf("EffectiveWindowsApprovalMode(true) = %q, want %q", got, WindowsApprovalUAC)
	}
	if got := cfg.EffectiveWindowsApprovalMode(false); got != WindowsApprovalPassphrase {
		t.Fatalf("EffectiveWindowsApprovalMode(false) = %q, want %q", got, WindowsApprovalPassphrase)
	}

	if err := SaveClientConfig(ClientConfig{Windows: WindowsConfig{ApprovalMode: "PASSPHRASE"}}); err != nil {
		t.Fatalf("SaveClientConfig: %v", err)
	}
	loaded, err := LoadClientConfig()
	if err != nil {
		t.Fatalf("LoadClientConfig: %v", err)
	}
	if loaded.Windows.ApprovalMode != WindowsApprovalPassphrase {
		t.Fatalf("loaded approval_mode = %q, want %q", loaded.Windows.ApprovalMode, WindowsApprovalPassphrase)
	}
	// Explicit config overrides implicit wrap detection.
	if got := loaded.EffectiveWindowsApprovalMode(true); got != WindowsApprovalPassphrase {
		t.Fatalf("EffectiveWindowsApprovalMode(true) = %q, want %q", got, WindowsApprovalPassphrase)
	}

	if err := SaveClientConfig(ClientConfig{Windows: WindowsConfig{ApprovalMode: "invalid"}}); err == nil {
		t.Fatal("expected SaveClientConfig to reject invalid approval_mode")
	}
}

func TestLoadClientConfigRejectsCorruptMode(t *testing.T) {
	setTestConfigHome(t, t.TempDir())
	path, err := ClientConfigPath()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(`{"windows":{"approval_mode":"bogus"}}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadClientConfig(); err == nil {
		t.Fatal("expected LoadClientConfig to reject unknown approval_mode")
	}
}
