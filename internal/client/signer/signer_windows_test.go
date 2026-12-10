//go:build windows

package signer

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/yxd0379/sudo-helper/pkg/crypto"
	"github.com/yxd0379/sudo-helper/pkg/protocol"
)

func TestDPAPIRoundTripAndEntropyMismatch(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef")
	protected, err := dpapiProtect(secret, dpapiEntropy("default"))
	if err != nil {
		t.Fatalf("dpapiProtect: %v", err)
	}
	if bytes.Equal(protected, secret) {
		t.Fatal("protected bytes must not match plaintext")
	}
	plain, err := dpapiUnprotect(protected, dpapiEntropy("default"))
	if err != nil {
		t.Fatalf("dpapiUnprotect: %v", err)
	}
	if !bytes.Equal(plain, secret) {
		t.Fatalf("round-trip mismatch: got %q, want %q", plain, secret)
	}
	if _, err := dpapiUnprotect(protected, dpapiEntropy("other-key")); err == nil {
		t.Fatal("expected dpapiUnprotect to fail with mismatched key entropy")
	}
}

func TestSDDLAndElevationQuery(t *testing.T) {
	for _, sddl := range []string{wrapDirSDDL, wrapFileSDDL} {
		sd, freeSD, err := parseSDDL(sddl)
		if err != nil || sd == 0 {
			t.Fatalf("parseSDDL(%q) failed: %v", sddl, err)
		}
		freeSD()
	}
	if _, err := isElevated(); err != nil {
		t.Fatalf("isElevated: %v", err)
	}
}

func TestWinWrapPathRejectsTraversal(t *testing.T) {
	for _, bad := range []string{"../evil", `a\b`, "a/b", "..", "."} {
		if _, err := WinWrapPath(bad); err == nil {
			t.Fatalf("WinWrapPath(%q) unexpectedly succeeded", bad)
		}
	}
}

func TestVerifyUACRequestBinding(t *testing.T) {
	stdin := []byte("hello\n")
	payload := protocol.SignPayload{
		V:           protocol.ProtocolVersion,
		ServerID:    "my-server",
		KeyID:       "default",
		Nonce:       base64.StdEncoding.EncodeToString(make([]byte, 32)),
		ExpiresAt:   time.Now().Add(time.Minute).Unix(),
		Program:     "/usr/bin/id",
		Args:        []string{"-u"},
		Cwd:         "/root",
		StdinSHA256: crypto.SHA256Hex(stdin),
	}
	canonical, err := protocol.CanonicalSignBytes(payload)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(uacSignRequest{
		KeyPath: `C:\Users\Test\AppData\Roaming\sudo-helper\keys\default.enc`,
		Input: SigningInput{
			Host:          "my-server",
			Payload:       canonical,
			StandardInput: stdin,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	sha := crypto.SHA256Hex(raw)
	preview := "my-server: /usr/bin/id -u"

	keyPath, parsed, err := verifyUACRequest(raw, sha, preview)
	if err != nil {
		t.Fatalf("verifyUACRequest failed: %v", err)
	}
	if keyPath == "" || parsed.Payload.Program != "/usr/bin/id" {
		t.Fatalf("unexpected parsed result: keyPath=%q program=%q", keyPath, parsed.Payload.Program)
	}
	if _, _, err := verifyUACRequest(raw, "deadbeef", preview); err == nil {
		t.Fatal("expected mismatch on digest")
	}
	if _, _, err := verifyUACRequest(raw, sha, "my-server: /usr/bin/whoami"); err == nil {
		t.Fatal("expected mismatch on preview")
	}
}

func TestFormatUACPreviewUTF8Truncation(t *testing.T) {
	review := NewCommandReview(ApprovalRequest{
		Host:     "vm",
		ServerID: "vm",
		KeyID:    "default",
		Program:  "/usr/bin/echo",
		Args:     []string{strings.Repeat("中", 120)},
	})
	preview := formatUACPreview(review)
	if !utf8.ValidString(preview) {
		t.Fatal("preview must remain valid UTF-8")
	}
	if len(preview) > 240 || !strings.HasSuffix(preview, "...") {
		t.Fatalf("unexpected preview (len=%d): %q", len(preview), preview)
	}
}
