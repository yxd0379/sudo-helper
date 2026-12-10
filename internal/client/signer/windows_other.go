//go:build !windows

package signer

const WinUACHelperSubcommand = "__win-uac"

// ConfigureWindowsApprovalMode updates windows.approval_mode in config.json.
func ConfigureWindowsApprovalMode(mode, _ string) error {
	normalized, err := ValidateWindowsApprovalMode(mode)
	if err != nil {
		return err
	}
	cfg, err := LoadClientConfig()
	if err != nil {
		return err
	}
	cfg.Windows.ApprovalMode = normalized
	return SaveClientConfig(cfg)
}

// WindowsApprovalStatus returns the configured and effective Windows approval mode.
func WindowsApprovalStatus(_ string) (configured, effective string, err error) {
	cfg, err := LoadClientConfig()
	if err != nil {
		return "", "", err
	}
	eff := cfg.Windows.ApprovalMode
	if eff == "" {
		eff = WindowsApprovalUAC
	}
	return cfg.Windows.ApprovalMode, eff, nil
}

// RunWindowsUACHelper is only supported on Windows.
func RunWindowsUACHelper(_ []string) int { return 2 }
