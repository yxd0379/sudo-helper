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
	if cfg.resolveWindowsMode(true) != WindowsApprovalUAC || cfg.resolveWindowsMode(false) != WindowsApprovalPassphrase {
		t.Fatalf("unexpected default mode resolution: %+v", cfg)
	}

	cfg.Windows.ApprovalMode = "PASSPHRASE"
	if err := SaveClientConfig(cfg); err != nil {
		t.Fatalf("SaveClientConfig: %v", err)
	}
	loaded, err := LoadClientConfig()
	if err != nil || loaded.Windows.ApprovalMode != WindowsApprovalPassphrase || loaded.resolveWindowsMode(true) != WindowsApprovalPassphrase {
		t.Fatalf("LoadClientConfig got (%+v, %v), want passphrase override", loaded, err)
	}

	cfg.Windows.ApprovalMode = "invalid"
	if err := SaveClientConfig(cfg); err == nil {
		t.Fatal("expected SaveClientConfig to reject invalid mode")
	}

	path, _ := ClientConfigPath()
	_ = os.MkdirAll(filepath.Dir(path), 0700)
	_ = os.WriteFile(path, []byte(`{"windows":{"approval_mode":"bogus"}}`), 0600)
	if _, err := LoadClientConfig(); err == nil {
		t.Fatal("expected LoadClientConfig to reject corrupt config")
	}
}
