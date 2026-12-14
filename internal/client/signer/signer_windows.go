//go:build windows

package signer

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/yxd0379/sudo-helper/pkg/crypto"
	"github.com/yxd0379/sudo-helper/pkg/protocol"
)

// WinUACHelperSubcommand is the internal subcommand invoked under Windows UAC elevation.
const WinUACHelperSubcommand = "__win-uac"

var errApprovalTimedOut = errors.New("local approval timed out before the command was sent")

type winSigningInput struct {
	Host          string `json:"host"`
	Payload       []byte `json:"payload"`
	StandardInput []byte `json:"standard_input"`
}

type uacOpRequest struct {
	Op      string          `json:"op"` // "sign", "store", or "unwrap"
	KeyID   string          `json:"key_id,omitempty"`
	KeyPath string          `json:"key_path,omitempty"`
	Secret  string          `json:"secret,omitempty"`
	Input   winSigningInput `json:"input,omitempty"`
}

type uacOpResponse struct {
	Signature string `json:"signature,omitempty"`
	Error     string `json:"error,omitempty"`
}

type windowsSigner struct{ KeystoreSigner }

// NewPlatformSigner returns the Windows signer driven by config.json (windows.approval_mode).
func NewPlatformSigner() Signer { return &windowsSigner{} }

// SetupPlatformKeySecret provisions a UAC-wrapped secret (default) or passphrase per config.json.
func SetupPlatformKeySecret(keyID string) (string, error) {
	keyID = defaultKeyID(keyID)
	if !isSafeKeyID(keyID) {
		return "", fmt.Errorf("invalid key identifier %q", keyID)
	}
	cfg, err := LoadClientConfig()
	if err != nil {
		return "", err
	}
	mode := cfg.Windows.ApprovalMode
	if mode == "" {
		mode = WindowsApprovalUAC
	}

	var secret string
	if mode == WindowsApprovalPassphrase {
		secret, err = promptPassphraseCredUI("sudo-helper key setup", fmt.Sprintf("Enter a passphrase to protect signing key %q.", keyID), keyID)
	} else {
		secret, err = generateWrappingSecret()
		if err == nil {
			err = runOrElevate(func() error { return saveWinWrap(keyID, []byte(secret)) }, "", uacOpRequest{Op: "store", KeyID: keyID, Secret: secret})
		}
	}
	if err != nil {
		return "", err
	}
	if cfg.Windows.ApprovalMode == "" {
		cfg.Windows.ApprovalMode = mode
		if err := SaveClientConfig(cfg); err != nil {
			return "", err
		}
	}
	return secret, nil
}

// WindowsApprovalStatus reports the configured and effective Windows approval mode for keyID.
func WindowsApprovalStatus(keyID string) (configured, effective string, err error) {
	cfg, err := LoadClientConfig()
	if err != nil {
		return "", "", err
	}
	wrapped, err := HasWinWrap(defaultKeyID(keyID))
	if err != nil {
		return "", "", err
	}
	return cfg.Windows.ApprovalMode, cfg.resolveWindowsMode(wrapped), nil
}

// ConfigureWindowsApprovalMode saves windows.approval_mode and migrates keyID in place
// while preserving the ECDSA keypair and remote server registration.
func ConfigureWindowsApprovalMode(mode, keyID string) error {
	target, err := ValidateWindowsApprovalMode(mode)
	if err != nil {
		return err
	}
	keyID = defaultKeyID(keyID)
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
		case target == WindowsApprovalUAC && !wrapped:
			oldPass, err := promptPassphraseCredUI("sudo-helper config",
				fmt.Sprintf("Enter the current passphrase for key %q once to enable UAC mode.\nYour public key and server registrations will stay unchanged.", keyID), keyID)
			if err != nil {
				return err
			}
			secret, err := generateWrappingSecret()
			if err != nil {
				return err
			}
			next, err := reencryptKey(keyID, keyPath, oldPass, secret)
			oldPass = ""
			if err != nil {
				return err
			}
			if err := runOrElevate(func() error { return saveWinWrap(keyID, []byte(secret)) }, "", uacOpRequest{Op: "store", KeyID: keyID, Secret: secret}); err != nil {
				return err
			}
			if err := crypto.SaveEncryptedKey(keyPath, next); err != nil {
				return err
			}
		case target == WindowsApprovalPassphrase && wrapped:
			newPass, err := promptPassphraseCredUI("sudo-helper config",
				fmt.Sprintf("Set a passphrase for key %q to enable passphrase mode.\nYour public key and server registrations will stay unchanged.", keyID), keyID)
			if err != nil {
				return err
			}
			err = runOrElevate(func() error { return unwrapKeyToPassphrase(keyID, keyPath, newPass) }, "", uacOpRequest{Op: "unwrap", KeyID: keyID, KeyPath: keyPath, Secret: newPass})
			newPass = ""
			if err != nil {
				return err
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	cfg.Windows.ApprovalMode = target
	return SaveClientConfig(cfg)
}

func (s *windowsSigner) ApproveAndSign(req ApprovalRequest, signBytes []byte) (string, error) {
	req.KeyID = defaultKeyID(req.KeyID)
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
	mode := cfg.resolveWindowsMode(wrapped)

	if mode == WindowsApprovalPassphrase {
		if wrapped {
			return "", fmt.Errorf("key %q uses UAC wrapping; run 'sudo-helper.exe config set windows.approval_mode passphrase' first", req.KeyID)
		}
		return signWithPassphrase(keyPath, req, signBytes)
	}
	if !wrapped {
		return "", fmt.Errorf("key %q uses passphrase protection; run 'sudo-helper.exe config set windows.approval_mode uac' first", req.KeyID)
	}

	pubText, err := s.PublicKeyB64(req.KeyID)
	if err != nil {
		return "", err
	}
	pubKey, err := crypto.ParsePublicKeyB64(pubText)
	if err != nil {
		return "", err
	}
	input := winSigningInput{Host: req.Host, Payload: signBytes, StandardInput: req.StdinBytes}
	payload, canonical, err := parseWinSigningRequest(input)
	if err != nil {
		return "", err
	}

	elevated, err := isElevated()
	if err != nil {
		return "", err
	}
	var sig string
	if elevated {
		// Windows skips UAC inside an Administrator shell; require an explicit click instead.
		deadline := time.Now().Add(challengeTimeout())
		if err := confirmElevatedShellBox(FormatSummary(req)); err != nil {
			return "", err
		}
		if time.Now().After(deadline) {
			return "", errApprovalTimedOut
		}
		sig, err = signWithWrap(keyPath, payload.KeyID, canonical)
	} else {
		resp, rerr := runElevatedOp(uacPreview(req.Host, payload.Program, payload.Args), uacOpRequest{Op: "sign", KeyPath: keyPath, Input: input})
		sig, err = resp.Signature, rerr
	}
	if err != nil {
		return "", err
	}
	if err := crypto.VerifyPayload(pubKey, signBytes, sig); err != nil {
		return "", fmt.Errorf("UAC helper returned invalid signature: %w", err)
	}
	return sig, nil
}

func signWithPassphrase(keyPath string, req ApprovalRequest, signBytes []byte) (string, error) {
	ek, err := crypto.LoadEncryptedKey(keyPath)
	if err != nil {
		return "", fmt.Errorf("load key %q: %w", req.KeyID, err)
	}
	deadline := time.Now().Add(challengeTimeout())
	pass, err := promptPassphraseCredUI("sudo-helper approval", FormatSummary(req), req.KeyID)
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

func signWithWrap(keyPath, keyID string, canonical []byte) (string, error) {
	secret, err := loadWinWrap(keyID)
	if err != nil {
		return "", fmt.Errorf("unlock UAC wrapping secret: %w", err)
	}
	defer crypto.ZeroBytes(secret)

	ek, err := crypto.LoadEncryptedKey(keyPath)
	if err != nil {
		return "", err
	}
	if ek.KeyID != keyID {
		return "", errors.New("keystore key ID does not match the approval")
	}
	priv, err := crypto.DecryptPrivateKey(ek, string(secret))
	if err != nil {
		return "", err
	}
	defer wipePrivateKey(priv)
	return crypto.SignPayload(priv, canonical)
}

func unwrapKeyToPassphrase(keyID, keyPath, newPass string) error {
	secret, err := loadWinWrap(keyID)
	if err != nil {
		return fmt.Errorf("unlock UAC wrapping secret: %w", err)
	}
	defer crypto.ZeroBytes(secret)

	next, err := reencryptKey(keyID, keyPath, string(secret), newPass)
	if err != nil {
		return err
	}
	if err := crypto.SaveEncryptedKey(keyPath, next); err != nil {
		return err
	}
	return removeWinWrap(keyID)
}

func reencryptKey(keyID, keyPath, oldSecret, newSecret string) (*crypto.EncryptedKey, error) {
	ek, err := crypto.LoadEncryptedKey(keyPath)
	if err != nil {
		return nil, fmt.Errorf("load key %q: %w", keyID, err)
	}
	if ek.KeyID != keyID {
		return nil, errors.New("keystore key ID mismatch")
	}
	priv, err := crypto.DecryptPrivateKey(ek, oldSecret)
	if err != nil {
		return nil, err
	}
	defer wipePrivateKey(priv)

	next, err := crypto.EncryptPrivateKey(keyID, priv, newSecret)
	if err != nil {
		return nil, err
	}
	if next.PublicKeyB64 != ek.PublicKeyB64 {
		return nil, errors.New("internal error: public key changed during migration")
	}
	return next, nil
}

func runOrElevate(direct func() error, preview string, req uacOpRequest) error {
	elevated, err := isElevated()
	if err != nil {
		return err
	}
	if elevated {
		return direct()
	}
	_, err = runElevatedOp(preview, req)
	return err
}

func runElevatedOp(preview string, req uacOpRequest) (uacOpResponse, error) {
	tmpDir, err := os.MkdirTemp("", "sudo-helper-uac-*")
	if err != nil {
		return uacOpResponse{}, err
	}
	defer os.RemoveAll(tmpDir)

	reqBytes, err := json.Marshal(req)
	if err != nil {
		return uacOpResponse{}, err
	}
	reqPath := filepath.Join(tmpDir, "req.json")
	resPath := filepath.Join(tmpDir, "res.json")
	if err := os.WriteFile(reqPath, reqBytes, 0600); err != nil {
		return uacOpResponse{}, err
	}
	defer wipeAndRemoveFile(reqPath)

	args := []string{WinUACHelperSubcommand}
	if preview != "" {
		args = append(args, "--preview", preview)
	}
	args = append(args, "--sha256", crypto.SHA256Hex(reqBytes), "--req", reqPath, "--res", resPath)

	code, err := runElevatedSelf(challengeTimeout(), args)
	if err != nil {
		return uacOpResponse{}, err
	}
	var resp uacOpResponse
	if data, rerr := os.ReadFile(resPath); rerr == nil {
		_ = json.Unmarshal(data, &resp)
	}
	if resp.Error != "" {
		return resp, errors.New(resp.Error)
	}
	if code != 0 {
		return resp, fmt.Errorf("elevated helper failed (exit %d)", code)
	}
	return resp, nil
}

// RunWindowsUACHelper executes internal elevated UAC operations and returns an exit code.
func RunWindowsUACHelper(args []string) int {
	if elevated, err := isElevated(); err != nil || !elevated {
		fmt.Fprintln(os.Stderr, "refusing to run UAC helper without administrator elevation")
		return 1
	}
	fs := flag.NewFlagSet(WinUACHelperSubcommand, flag.ContinueOnError)
	preview := fs.String("preview", "", "")
	sha := fs.String("sha256", "", "")
	reqPath := fs.String("req", "", "")
	resPath := fs.String("res", "", "")
	if err := fs.Parse(args); err != nil || *reqPath == "" || *resPath == "" {
		return 2
	}
	defer wipeAndRemoveFile(*reqPath)

	reply := func(sig string, err error, code int) int {
		resp := uacOpResponse{Signature: sig}
		if err != nil {
			resp.Error = err.Error()
		}
		if data, merr := json.Marshal(resp); merr == nil {
			_ = os.WriteFile(*resPath, data, 0600)
		}
		return code
	}

	raw, err := os.ReadFile(*reqPath)
	if err != nil {
		return reply("", err, 1)
	}
	req, payload, canonical, err := verifyUACRequest(raw, *sha, *preview)
	if err != nil {
		return reply("", err, 1)
	}

	switch req.Op {
	case "store":
		if !isSafeKeyID(req.KeyID) || req.Secret == "" {
			return reply("", errors.New("invalid store request"), 2)
		}
		if err := saveWinWrap(req.KeyID, []byte(req.Secret)); err != nil {
			return reply("", err, 1)
		}
		return reply("", nil, 0)
	case "unwrap":
		if !isSafeKeyID(req.KeyID) || !filepath.IsAbs(req.KeyPath) || req.Secret == "" {
			return reply("", errors.New("invalid unwrap request"), 2)
		}
		if err := unwrapKeyToPassphrase(req.KeyID, req.KeyPath, req.Secret); err != nil {
			return reply("", err, 1)
		}
		return reply("", nil, 0)
	case "sign":
		sig, err := signWithWrap(req.KeyPath, payload.KeyID, canonical)
		if err != nil {
			return reply("", err, 1)
		}
		return reply(sig, nil, 0)
	default:
		return reply("", errors.New("unknown UAC operation"), 2)
	}
}

func verifyUACRequest(raw []byte, expectedSHA, expectedPreview string) (uacOpRequest, protocol.SignPayload, []byte, error) {
	if !strings.EqualFold(crypto.SHA256Hex(raw), expectedSHA) {
		return uacOpRequest{}, protocol.SignPayload{}, nil, errors.New("request digest does not match UAC command line")
	}
	var req uacOpRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return uacOpRequest{}, protocol.SignPayload{}, nil, fmt.Errorf("decode UAC request: %w", err)
	}
	if req.Op != "sign" {
		return req, protocol.SignPayload{}, nil, nil
	}
	if !filepath.IsAbs(req.KeyPath) {
		return uacOpRequest{}, protocol.SignPayload{}, nil, errors.New("invalid signing key path")
	}
	payload, canonical, err := parseWinSigningRequest(req.Input)
	if err != nil {
		return uacOpRequest{}, protocol.SignPayload{}, nil, err
	}
	if uacPreview(req.Input.Host, payload.Program, payload.Args) != expectedPreview {
		return uacOpRequest{}, protocol.SignPayload{}, nil, errors.New("preview does not match signed payload")
	}
	return req, payload, canonical, nil
}

func parseWinSigningRequest(in winSigningInput) (protocol.SignPayload, []byte, error) {
	if strings.TrimSpace(in.Host) == "" {
		return protocol.SignPayload{}, nil, errors.New("missing SSH host")
	}
	var p protocol.SignPayload
	if err := json.Unmarshal(in.Payload, &p); err != nil {
		return protocol.SignPayload{}, nil, fmt.Errorf("decode approval payload: %w", err)
	}
	nonce, err := base64.StdEncoding.DecodeString(p.Nonce)
	if err != nil || len(nonce) != 32 || p.ExpiresAt <= 0 || strings.TrimSpace(p.ServerID) == "" || !isSafeKeyID(p.KeyID) {
		return protocol.SignPayload{}, nil, errors.New("invalid approval challenge")
	}
	hello := protocol.HelloReq{
		Type: protocol.TypeHello, Protocol: p.V, KeyID: p.KeyID,
		Program: p.Program, Args: p.Args, Cwd: p.Cwd, StdinSHA256: p.StdinSHA256,
	}
	if err := protocol.ValidateHello(&hello); err != nil {
		return protocol.SignPayload{}, nil, err
	}
	if len(in.StandardInput) > protocol.MaxStdinBytes || crypto.SHA256Hex(in.StandardInput) != p.StdinSHA256 {
		return protocol.SignPayload{}, nil, errors.New("standard input does not match the approval payload")
	}
	canonical, err := protocol.CanonicalSignBytes(p)
	if err != nil {
		return protocol.SignPayload{}, nil, err
	}
	if !bytes.Equal(canonical, in.Payload) {
		return protocol.SignPayload{}, nil, errors.New("approval payload is not canonical")
	}
	return p, canonical, nil
}

func uacPreview(host, program string, args []string) string {
	safe := func(s string) string {
		if strings.ContainsFunc(s, func(r rune) bool { return !unicode.IsPrint(r) }) {
			return strconv.Quote(s)
		}
		return s
	}
	return truncateUTF8(fmt.Sprintf("%s: %s", safe(host), safe(protocol.FormatCommand(program, args))), 240)
}

func truncateUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes || maxBytes < 4 {
		return s
	}
	cut := s[:maxBytes-3]
	for !utf8.ValidString(cut) {
		cut = cut[:len(cut)-1]
	}
	return cut + "..."
}

func generateWrappingSecret() (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	defer crypto.ZeroBytes(raw)
	return hex.EncodeToString(raw), nil
}

func defaultKeyID(keyID string) string {
	if keyID == "" {
		return "default"
	}
	return keyID
}

func isSafeKeyID(keyID string) bool {
	return keyID != "" && keyID != "." && keyID != ".." &&
		filepath.IsLocal(keyID) && !strings.ContainsAny(keyID, `/\`)
}

func challengeTimeout() time.Duration {
	return protocol.DefaultChallengeTTLSeconds * time.Second
}
