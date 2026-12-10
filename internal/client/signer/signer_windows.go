//go:build windows

package signer

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/yxd0379/sudo-helper/pkg/crypto"
	"github.com/yxd0379/sudo-helper/pkg/protocol"
)

const (
	// Internal subcommands launched under Windows UAC elevation.
	WinUACSignSubcommand   = "__win-uac-sign"
	WinUACStoreSubcommand  = "__win-uac-store"
	WinUACUnwrapSubcommand = "__win-uac-unwrap"

	helperExitCancelled = 130
	helperExitTimeout   = 124
)

var errApprovalTimedOut = errors.New("local approval timed out before the command was sent")

type uacSignRequest struct {
	KeyPath string       `json:"key_path"`
	Input   SigningInput `json:"input"`
}

type uacSignResponse struct {
	Signature string `json:"signature,omitempty"`
	Error     string `json:"error,omitempty"`
	Cancelled bool   `json:"cancelled,omitempty"`
	TimedOut  bool   `json:"timed_out,omitempty"`
}

type windowsSigner struct {
	KeystoreSigner
}

// NewPlatformSigner returns the Windows signer driven by config.json (windows.approval_mode).
func NewPlatformSigner() Signer {
	return &windowsSigner{}
}

// SetupPlatformKeySecret provisions a key secret according to config.json (defaulting to UAC mode).
func SetupPlatformKeySecret(keyID string) (string, error) {
	return SetupKeySecret(keyID, false)
}

// SetupKeySecret provisions either a UAC-wrapped secret or a passphrase according to config/flags.
func SetupKeySecret(keyID string, forcePassphrase bool) (string, error) {
	if keyID == "" {
		keyID = "default"
	}
	if !isSafeKeyID(keyID) {
		return "", fmt.Errorf("invalid key identifier %q", keyID)
	}

	cfg, err := LoadClientConfig()
	if err != nil {
		return "", err
	}
	mode := cfg.NewKeyWindowsApprovalMode()
	if forcePassphrase {
		mode = WindowsApprovalPassphrase
	}

	var secret string
	if mode == WindowsApprovalPassphrase {
		secret, err = promptPassphraseCredUI(
			"sudo-helper key setup",
			fmt.Sprintf("Enter a passphrase to protect signing key %q.", keyID),
			keyID,
		)
	} else {
		secret, err = provisionWinWrapSecret(keyID)
	}
	if err != nil {
		return "", err
	}

	if cfg.Windows.ApprovalMode == "" {
		cfg.Windows.ApprovalMode = mode
		if serr := SaveClientConfig(cfg); serr != nil {
			return "", serr
		}
	}
	return secret, nil
}

// WindowsApprovalStatus returns the configured and effective Windows approval mode for keyID.
func WindowsApprovalStatus(keyID string) (configured, effective string, err error) {
	if keyID == "" {
		keyID = "default"
	}
	cfg, err := LoadClientConfig()
	if err != nil {
		return "", "", err
	}
	wrapped, err := HasWinWrap(keyID)
	if err != nil {
		return "", "", err
	}
	return cfg.Windows.ApprovalMode, cfg.EffectiveWindowsApprovalMode(wrapped), nil
}

// ConfigureWindowsApprovalMode updates config.json and migrates keyID in place when needed,
// preserving the existing ECDSA keypair and remote server registrations.
func ConfigureWindowsApprovalMode(mode, keyID string) error {
	targetMode, err := ValidateWindowsApprovalMode(mode)
	if err != nil {
		return err
	}
	if keyID == "" {
		keyID = "default"
	}
	if !isSafeKeyID(keyID) {
		return fmt.Errorf("invalid key identifier %q", keyID)
	}

	cfg, err := LoadClientConfig()
	if err != nil {
		return err
	}
	keyPath, err := KeyPath(keyID)
	if err != nil {
		return err
	}

	if _, err := os.Lstat(keyPath); err == nil {
		wrapped, werr := HasWinWrap(keyID)
		if werr != nil {
			return werr
		}
		switch {
		case targetMode == WindowsApprovalUAC && !wrapped:
			if err := migratePassphraseToUAC(keyID, keyPath); err != nil {
				return err
			}
		case targetMode == WindowsApprovalPassphrase && wrapped:
			if err := migrateUACToPassphrase(keyID, keyPath); err != nil {
				return err
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	cfg.Windows.ApprovalMode = targetMode
	return SaveClientConfig(cfg)
}

func (s *windowsSigner) ApproveAndSign(req ApprovalRequest, signBytes []byte) (string, error) {
	if req.KeyID == "" {
		req.KeyID = "default"
	}
	keyPath, err := KeyPath(req.KeyID)
	if err != nil {
		return "", err
	}
	cfg, err := LoadClientConfig()
	if err != nil {
		return "", err
	}
	wrapped, err := HasWinWrap(req.KeyID)
	if err != nil {
		return "", err
	}
	mode := cfg.EffectiveWindowsApprovalMode(wrapped)

	if mode == WindowsApprovalPassphrase {
		if wrapped {
			return "", fmt.Errorf("key %q uses UAC wrapping, but config sets windows.approval_mode=%q (run 'sudo-helper.exe config set windows.approval_mode passphrase')", req.KeyID, mode)
		}
		return signWithPassphraseCredUI(keyPath, req, signBytes)
	}

	if !wrapped {
		return "", fmt.Errorf("key %q uses passphrase protection, but config sets windows.approval_mode=%q (run 'sudo-helper.exe config set windows.approval_mode uac')", req.KeyID, mode)
	}

	pubText, err := s.PublicKeyB64(req.KeyID)
	if err != nil {
		return "", err
	}
	pubKey, err := crypto.ParsePublicKeyB64(pubText)
	if err != nil {
		return "", fmt.Errorf("load local public key: %w", err)
	}

	rawInput, err := json.Marshal(SigningInput{
		Host:          req.Host,
		Payload:       signBytes,
		StandardInput: req.StdinBytes,
	})
	if err != nil {
		return "", err
	}
	parsed, err := ParseSigningRequest(rawInput)
	if err != nil {
		return "", err
	}

	elevated, err := isElevated()
	if err != nil {
		return "", err
	}

	var sig string
	if elevated {
		// Windows skips UAC when the caller is already Administrator; require explicit confirmation.
		deadline := time.Now().Add(protocolDefaultTimeout())
		if err := confirmElevatedShellReview(parsed.Review()); err != nil {
			return "", err
		}
		if time.Now().After(deadline) {
			return "", errApprovalTimedOut
		}
		sig, err = signWithWinWrap(keyPath, parsed)
	} else {
		sig, err = requestUACSignature(keyPath, parsed)
	}
	if err != nil {
		return "", err
	}
	if err := crypto.VerifyPayload(pubKey, signBytes, sig); err != nil {
		return "", fmt.Errorf("UAC helper returned an invalid signature: %w", err)
	}
	return sig, nil
}

func signWithPassphraseCredUI(keyPath string, req ApprovalRequest, signBytes []byte) (string, error) {
	ek, err := crypto.LoadEncryptedKey(keyPath)
	if err != nil {
		return "", fmt.Errorf("load key %q: %w", req.KeyID, err)
	}
	review := NewCommandReview(req)
	deadline := time.Now().Add(protocolDefaultTimeout())
	pass, err := promptPassphraseCredUI("sudo-helper approval", FormatReviewBody(review), req.KeyID)
	if err != nil {
		return "", err
	}
	defer func() { pass = "" }()
	if time.Now().After(deadline) {
		return "", errApprovalTimedOut
	}
	priv, err := crypto.DecryptPrivateKey(ek, pass)
	if err != nil {
		return "", err
	}
	defer wipePrivateKey(priv)
	return crypto.SignPayload(priv, signBytes)
}

func signWithWinWrap(keyPath string, parsed *ParsedSigningRequest) (string, error) {
	secret, err := loadWinWrapSecret(parsed.Payload.KeyID)
	if err != nil {
		return "", fmt.Errorf("unlock UAC wrapping secret: %w", err)
	}
	defer crypto.ZeroBytes(secret)

	ek, err := crypto.LoadEncryptedKey(keyPath)
	if err != nil {
		return "", fmt.Errorf("load signing key %q: %w", parsed.Payload.KeyID, err)
	}
	return parsed.sign(ek, secret)
}

func requestUACSignature(keyPath string, parsed *ParsedSigningRequest) (string, error) {
	tmpDir, err := os.MkdirTemp("", "sudo-helper-uac-*")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(tmpDir)

	reqBytes, err := json.Marshal(uacSignRequest{
		KeyPath: keyPath,
		Input: SigningInput{
			Host:          parsed.Host,
			Payload:       parsed.CanonicalPayload,
			StandardInput: parsed.StandardInput,
		},
	})
	if err != nil {
		return "", err
	}
	reqPath := filepath.Join(tmpDir, "req.json")
	resPath := filepath.Join(tmpDir, "res.json")
	if err := os.WriteFile(reqPath, reqBytes, 0600); err != nil {
		return "", err
	}

	ctx, cancel := context.WithTimeout(context.Background(), protocolDefaultTimeout())
	defer cancel()

	code, err := runElevatedSelf(ctx, []string{
		WinUACSignSubcommand,
		"--preview", formatUACPreview(parsed.Review()),
		"--req-sha256", crypto.SHA256Hex(reqBytes),
		"--request", reqPath,
		"--response", resPath,
	})
	if err != nil {
		return "", err
	}

	resBytes, rerr := os.ReadFile(resPath)
	if rerr == nil {
		var resp uacSignResponse
		if json.Unmarshal(resBytes, &resp) == nil {
			switch {
			case resp.Cancelled:
				return "", ErrCancelled
			case resp.TimedOut:
				return "", errApprovalTimedOut
			case resp.Error != "":
				return "", errors.New(resp.Error)
			case resp.Signature != "":
				return resp.Signature, nil
			}
		}
	}
	switch code {
	case helperExitCancelled:
		return "", ErrCancelled
	case helperExitTimeout:
		return "", errApprovalTimedOut
	default:
		return "", fmt.Errorf("UAC signing helper failed (exit %d)", code)
	}
}

func generateWrappingSecret() (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	defer crypto.ZeroBytes(raw)
	return hex.EncodeToString(raw), nil
}

func provisionWinWrapSecret(keyID string) (string, error) {
	secret, err := generateWrappingSecret()
	if err != nil {
		return "", err
	}
	if err := storeWinWrapViaUAC(keyID, []byte(secret)); err != nil {
		return "", err
	}
	return secret, nil
}

func storeWinWrapViaUAC(keyID string, secret []byte) error {
	elevated, err := isElevated()
	if err != nil {
		return err
	}
	if elevated {
		return saveWinWrapSecret(keyID, secret)
	}

	tmpDir, err := os.MkdirTemp("", "sudo-helper-uac-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmpDir)

	secretFile := filepath.Join(tmpDir, "secret")
	if err := os.WriteFile(secretFile, secret, 0600); err != nil {
		return err
	}
	defer wipeAndRemoveFile(secretFile)

	ctx, cancel := context.WithTimeout(context.Background(), protocolDefaultTimeout())
	defer cancel()

	code, err := runElevatedSelf(ctx, []string{
		WinUACStoreSubcommand,
		"--key-id", keyID,
		"--secret-file", secretFile,
	})
	if err != nil {
		return err
	}
	if code != 0 {
		return fmt.Errorf("elevated key setup failed (exit %d)", code)
	}
	return nil
}

func migratePassphraseToUAC(keyID, keyPath string) error {
	ek, err := crypto.LoadEncryptedKey(keyPath)
	if err != nil {
		return fmt.Errorf("load key %q from %s: %w", keyID, keyPath, err)
	}
	oldPass, err := promptPassphraseCredUI(
		"sudo-helper config",
		fmt.Sprintf("Enter the current passphrase for key %q once to enable UAC mode.\nYour public key and server registrations will stay unchanged.", keyID),
		keyID,
	)
	if err != nil {
		return err
	}
	defer func() { oldPass = "" }()

	priv, err := crypto.DecryptPrivateKey(ek, oldPass)
	if err != nil {
		return err
	}
	defer wipePrivateKey(priv)

	secret, err := generateWrappingSecret()
	if err != nil {
		return err
	}
	reencrypted, err := crypto.EncryptPrivateKey(keyID, priv, secret)
	if err != nil {
		return fmt.Errorf("re-encrypt private key: %w", err)
	}
	if reencrypted.PublicKeyB64 != ek.PublicKeyB64 {
		return errors.New("internal error: public key changed during migration")
	}
	if err := storeWinWrapViaUAC(keyID, []byte(secret)); err != nil {
		return err
	}
	if err := crypto.SaveEncryptedKey(keyPath, reencrypted); err != nil {
		return fmt.Errorf("save re-encrypted key: %w", err)
	}
	return nil
}

func migrateUACToPassphrase(keyID, keyPath string) error {
	newPass, err := promptPassphraseCredUI(
		"sudo-helper config",
		fmt.Sprintf("Set a passphrase for key %q to enable passphrase mode.\nYour public key and server registrations will stay unchanged.", keyID),
		keyID,
	)
	if err != nil {
		return err
	}
	defer func() { newPass = "" }()

	elevated, err := isElevated()
	if err != nil {
		return err
	}
	if elevated {
		return unwrapKeyToPassphrase(keyID, keyPath, newPass)
	}

	tmpDir, err := os.MkdirTemp("", "sudo-helper-uac-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmpDir)

	passFile := filepath.Join(tmpDir, "pass")
	if err := os.WriteFile(passFile, []byte(newPass), 0600); err != nil {
		return err
	}
	defer wipeAndRemoveFile(passFile)

	ctx, cancel := context.WithTimeout(context.Background(), protocolDefaultTimeout())
	defer cancel()

	code, err := runElevatedSelf(ctx, []string{
		WinUACUnwrapSubcommand,
		"--key-id", keyID,
		"--key-file", keyPath,
		"--pass-file", passFile,
	})
	if err != nil {
		return err
	}
	if code != 0 {
		return fmt.Errorf("elevated key migration failed (exit %d)", code)
	}
	return nil
}

func unwrapKeyToPassphrase(keyID, keyPath, newPass string) error {
	secret, err := loadWinWrapSecret(keyID)
	if err != nil {
		return fmt.Errorf("unlock UAC wrapping secret: %w", err)
	}
	defer crypto.ZeroBytes(secret)

	ek, err := crypto.LoadEncryptedKey(keyPath)
	if err != nil {
		return fmt.Errorf("load key %q: %w", keyID, err)
	}
	if ek.KeyID != keyID {
		return errors.New("keystore key ID mismatch")
	}
	priv, err := crypto.DecryptPrivateKey(ek, string(secret))
	if err != nil {
		return err
	}
	defer wipePrivateKey(priv)

	reencrypted, err := crypto.EncryptPrivateKey(keyID, priv, newPass)
	if err != nil {
		return fmt.Errorf("re-encrypt private key: %w", err)
	}
	if reencrypted.PublicKeyB64 != ek.PublicKeyB64 {
		return errors.New("internal error: public key changed during migration")
	}
	if err := crypto.SaveEncryptedKey(keyPath, reencrypted); err != nil {
		return fmt.Errorf("save re-encrypted key: %w", err)
	}
	return removeWinWrapSecret(keyID)
}

// RunWindowsUACHelper executes internal elevated UAC subcommands and returns an exit code.
func RunWindowsUACHelper(sub string, args []string) int {
	elevated, err := isElevated()
	if err != nil || !elevated {
		fmt.Fprintln(os.Stderr, "refusing to run UAC helper without administrator elevation")
		return 1
	}
	switch sub {
	case WinUACStoreSubcommand:
		return runUACStore(args)
	case WinUACSignSubcommand:
		return runUACSign(args)
	case WinUACUnwrapSubcommand:
		return runUACUnwrap(args)
	default:
		return 2
	}
}

func runUACStore(args []string) int {
	fs := flag.NewFlagSet(WinUACStoreSubcommand, flag.ContinueOnError)
	keyID := fs.String("key-id", "", "")
	secretFile := fs.String("secret-file", "", "")
	if err := fs.Parse(args); err != nil || !isSafeKeyID(*keyID) || *secretFile == "" {
		return 2
	}
	defer wipeAndRemoveFile(*secretFile)

	secret, err := os.ReadFile(*secretFile)
	if err != nil || len(secret) == 0 {
		return 1
	}
	defer crypto.ZeroBytes(secret)

	if err := saveWinWrapSecret(*keyID, secret); err != nil {
		return 1
	}
	return 0
}

func runUACUnwrap(args []string) int {
	fs := flag.NewFlagSet(WinUACUnwrapSubcommand, flag.ContinueOnError)
	keyID := fs.String("key-id", "", "")
	keyFile := fs.String("key-file", "", "")
	passFile := fs.String("pass-file", "", "")
	if err := fs.Parse(args); err != nil || !isSafeKeyID(*keyID) || !filepath.IsAbs(*keyFile) || *passFile == "" {
		return 2
	}
	defer wipeAndRemoveFile(*passFile)

	passBytes, err := os.ReadFile(*passFile)
	if err != nil || len(passBytes) == 0 {
		return 1
	}
	defer crypto.ZeroBytes(passBytes)

	if err := unwrapKeyToPassphrase(*keyID, *keyFile, string(passBytes)); err != nil {
		return 1
	}
	return 0
}

func runUACSign(args []string) int {
	fs := flag.NewFlagSet(WinUACSignSubcommand, flag.ContinueOnError)
	preview := fs.String("preview", "", "")
	reqSHA := fs.String("req-sha256", "", "")
	reqPath := fs.String("request", "", "")
	resPath := fs.String("response", "", "")
	if err := fs.Parse(args); err != nil || *reqPath == "" || *resPath == "" {
		return 2
	}

	writeResp := func(resp uacSignResponse, code int) int {
		if data, err := json.Marshal(resp); err == nil {
			_ = os.WriteFile(*resPath, data, 0600)
		}
		return code
	}

	reqBytes, err := os.ReadFile(*reqPath)
	if err != nil {
		return writeResp(uacSignResponse{Error: err.Error()}, 1)
	}
	keyPath, parsed, err := verifyUACRequest(reqBytes, *reqSHA, *preview)
	if err != nil {
		return writeResp(uacSignResponse{Error: err.Error()}, 1)
	}

	// Single-prompt UAC flow: user approval occurred in Windows UAC (consent.exe).
	sig, err := signWithWinWrap(keyPath, parsed)
	if err != nil {
		return writeResp(uacSignResponse{Error: err.Error()}, 1)
	}
	return writeResp(uacSignResponse{Signature: sig}, 0)
}

func verifyUACRequest(raw []byte, expectedSHA, expectedPreview string) (string, *ParsedSigningRequest, error) {
	if !strings.EqualFold(crypto.SHA256Hex(raw), expectedSHA) {
		return "", nil, errors.New("request digest does not match UAC command line")
	}
	var req uacSignRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return "", nil, fmt.Errorf("decode UAC request: %w", err)
	}
	if strings.TrimSpace(req.KeyPath) == "" || !filepath.IsAbs(req.KeyPath) {
		return "", nil, errors.New("invalid signing key path")
	}
	inputBytes, err := json.Marshal(req.Input)
	if err != nil {
		return "", nil, err
	}
	parsed, err := ParseSigningRequest(inputBytes)
	if err != nil {
		return "", nil, err
	}
	if formatUACPreview(parsed.Review()) != expectedPreview {
		return "", nil, errors.New("preview does not match signed payload")
	}
	return req.KeyPath, parsed, nil
}

func formatUACPreview(review CommandReview) string {
	return TruncateUTF8(fmt.Sprintf("%s: %s", review.Host, review.Command), 240)
}

func protocolDefaultTimeout() time.Duration {
	return protocol.DefaultChallengeTTLSeconds * time.Second
}
