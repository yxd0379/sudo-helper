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
	protected, err := dpapi(procCryptProtectData, secret, dpapiEntropy("default"), dpapiUIForbidden|dpapiLocalMachine)
	if err != nil {
		t.Fatalf("CryptProtectData: %v", err)
	}
	if bytes.Equal(protected, secret) {
		t.Fatal("protected bytes must not match plaintext")
	}
	plain, err := dpapi(procCryptUnprotectData, protected, dpapiEntropy("default"), dpapiUIForbidden)
	if err != nil || !bytes.Equal(plain, secret) {
		t.Fatalf("CryptUnprotectData got (%q, %v), want %q", plain, err, secret)
	}
	if _, err := dpapi(procCryptUnprotectData, protected, dpapiEntropy("other-key"), dpapiUIForbidden); err == nil {
		t.Fatal("expected entropy mismatch to fail")
	}
}

func TestSDDLAndPathSafety(t *testing.T) {
	for _, sddl := range []string{wrapDirSDDL, wrapFileSDDL} {
		sd, freeSD, err := parseSDDL(sddl)
		if err != nil || sd == 0 {
			t.Fatalf("parseSDDL(%q): %v", sddl, err)
		}
		freeSD()
	}
	if _, err := isElevated(); err != nil {
		t.Fatalf("isElevated: %v", err)
	}
	for _, bad := range []string{"../evil", `a\b`, "a/b", "..", "."} {
		if _, err := WinWrapPath(bad); err == nil {
			t.Fatalf("WinWrapPath(%q) unexpectedly succeeded", bad)
		}
	}
}

func TestVerifyUACRequestBindingAndUTF8Preview(t *testing.T) {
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
	raw, err := json.Marshal(uacOpRequest{
		Op:      "sign",
		KeyPath: `C:\Users\Test\AppData\Roaming\sudo-helper\keys\default.enc`,
		Input:   winSigningInput{Host: "my-server", Payload: canonical, StandardInput: stdin},
	})
	if err != nil {
		t.Fatal(err)
	}
	sha := crypto.SHA256Hex(raw)
	preview := "my-server: /usr/bin/id -u"

	if _, _, _, err := verifyUACRequest(raw, sha, preview); err != nil {
		t.Fatalf("verifyUACRequest: %v", err)
	}
	if _, _, _, err := verifyUACRequest(raw, "deadbeef", preview); err == nil {
		t.Fatal("expected digest mismatch to fail")
	}
	if _, _, _, err := verifyUACRequest(raw, sha, "my-server: /usr/bin/whoami"); err == nil {
		t.Fatal("expected preview mismatch to fail")
	}

	long := uacPreview("vm", "/usr/bin/echo", []string{strings.Repeat("中", 120)})
	if !utf8.ValidString(long) || len(long) > 240 || !strings.HasSuffix(long, "...") {
		t.Fatalf("invalid truncated preview (len=%d): %q", len(long), long)
	}
}
