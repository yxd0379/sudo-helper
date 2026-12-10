//go:build !windows

package signer

const (
	WinUACSignSubcommand   = "__win-uac-sign"
	WinUACStoreSubcommand  = "__win-uac-store"
	WinUACUnwrapSubcommand = "__win-uac-unwrap"
)

// ConfigureWindowsApprovalMode updates windows.approval_mode in config.json on non-Windows hosts.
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

// WindowsApprovalStatus returns the configured Windows approval mode on non-Windows hosts.
func WindowsApprovalStatus(_ string) (configured, effective string, err error) {
	cfg, err := LoadClientConfig()
	if err != nil {
		return "", "", err
	}
	return cfg.Windows.ApprovalMode, cfg.NewKeyWindowsApprovalMode(), nil
}

// RunWindowsUACHelper is only supported on Windows.
func RunWindowsUACHelper(_ string, _ []string) int {
	return 2
}
