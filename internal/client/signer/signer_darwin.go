//go:build darwin

package signer

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/yxd0379/sudo-helper/pkg/crypto"
	"github.com/yxd0379/sudo-helper/pkg/protocol"
)

type darwinSigner struct {
	KeystoreSigner
}

// NewPlatformSigner returns the macOS signer backed by the native approval helper.
func NewPlatformSigner() Signer {
	return &darwinSigner{}
}

// SetupPlatformKeySecret provisions a new wrapping secret for a new local key.
func SetupPlatformKeySecret(keyID string) (string, error) {
	return SetupKeySecret(keyID, false)
}

// SetupKeySecret provisions a Keychain wrapping secret on macOS.
func SetupKeySecret(keyID string, usePassphrase bool) (string, error) {
	if usePassphrase {
		return "", errors.New("--passphrase is not supported on macOS; keys are protected by Keychain and Touch ID")
	}
	helper, err := findTouchIDHelper()
	if err != nil {
		return "", err
	}

	randomSecret := make([]byte, 32)
	if _, err := rand.Read(randomSecret); err != nil {
		return "", err
	}
	defer crypto.ZeroBytes(randomSecret)

	secret := hex.EncodeToString(randomSecret)
	command := exec.Command(helper, "--store-secret", "--account", keyID)
	command.Stdin = strings.NewReader(secret + "\n")
	output, err := command.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("store keychain secret via %s: %w (%s)", helper, err, strings.TrimSpace(string(output)))
	}
	return secret, nil
}

func (s *darwinSigner) ApproveAndSign(request ApprovalRequest, signedPayload []byte) (string, error) {
	helper, err := findTouchIDHelper()
	if err != nil {
		return "", err
	}
	publicKeyText, err := s.PublicKeyB64(request.KeyID)
	if err != nil {
		return "", err
	}
	publicKey, err := crypto.ParsePublicKeyB64(publicKeyText)
	if err != nil {
		return "", fmt.Errorf("load local public key: %w", err)
	}

	input, err := json.Marshal(darwinSigningInput{
		Host:          request.Host,
		Payload:       signedPayload,
		StandardInput: request.StdinBytes,
	})
	if err != nil {
		return "", fmt.Errorf("encode macOS signing request: %w", err)
	}

	approvalTimeout := protocol.DefaultChallengeTTLSeconds * time.Second
	approvalContext, cancelApproval := context.WithTimeout(context.Background(), approvalTimeout)
	defer cancelApproval()

	command := exec.CommandContext(approvalContext, helper, "--sign")
	command.Stdin = bytes.NewReader(input)
	output, err := command.Output()
	if errors.Is(approvalContext.Err(), context.DeadlineExceeded) {
		return "", errors.New("local approval timed out before the command was sent")
	}
	if err != nil {
		var exitError *exec.ExitError
		if errors.As(err, &exitError) {
			if exitError.ExitCode() == 130 {
				return "", ErrCancelled
			}
			return "", fmt.Errorf("macOS approval helper failed (exit %d): %s",
				exitError.ExitCode(), strings.TrimSpace(string(exitError.Stderr)))
		}
		return "", fmt.Errorf("run macOS approval helper: %w", err)
	}

	signature := strings.TrimSpace(string(output))
	if err := crypto.VerifyPayload(publicKey, signedPayload, signature); err != nil {
		return "", fmt.Errorf("macOS approval helper returned an invalid signature: %w", err)
	}
	return signature, nil
}

func findTouchIDHelper() (string, error) {
	if exe, err := os.Executable(); err == nil {
		sibling := filepath.Join(filepath.Dir(exe), "sudo-helper-touchid")
		if info, serr := os.Stat(sibling); serr == nil && !info.IsDir() {
			return sibling, nil
		}
	}
	if p, err := exec.LookPath("sudo-helper-touchid"); err == nil {
		return p, nil
	}
	return "", errors.New("sudo-helper-touchid binary not found alongside sudo-helper or in PATH (run 'make build-darwin-touchid')")
}
