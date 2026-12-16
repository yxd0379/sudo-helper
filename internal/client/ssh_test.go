package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"path/filepath"
	"strings"
	"testing"

	"github.com/yxd0379/sudo-helper/internal/client/signer"
	"github.com/yxd0379/sudo-helper/internal/server"
	"github.com/yxd0379/sudo-helper/pkg/crypto"
	"github.com/yxd0379/sudo-helper/pkg/protocol"
)

type stubSigner struct {
	err error
}

func (s stubSigner) ApproveAndSign(signer.ApprovalRequest, []byte) (string, error) {
	return "", s.err
}

func (s stubSigner) PublicKeyB64(string) (string, error) {
	return "", nil
}

func TestConnectCommandUsesPosixShAndQuotesCustomBin(t *testing.T) {
	def := connectCommand(DefaultRemoteServerBin)
	if !strings.HasPrefix(def, "/bin/sh -c ") {
		t.Fatalf("expected /bin/sh -c wrapper for default command, got %q", def)
	}

	custom := connectCommand("/opt/custom dir/sudo-helper-server")
	if !strings.HasPrefix(custom, "/bin/sh -c ") || !strings.Contains(custom, "/opt/custom dir/sudo-helper-server") {
		t.Fatalf("expected quoted /bin/sh -c wrapper for custom bin, got %q", custom)
	}
}

func TestDecodeStatusResponseHandlesErrors(t *testing.T) {
	errLine, _ := json.Marshal(protocol.ErrorMsg{
		Type:    protocol.TypeError,
		Code:    protocol.ErrServerNotRunning,
		Message: "server is down",
	})
	if _, err := decodeStatusResponse(errLine); err == nil || !strings.Contains(err.Error(), protocol.ErrServerNotRunning) {
		t.Fatalf("expected server error from error envelope, got %v", err)
	}

	okLine, _ := json.Marshal(protocol.StatusResp{
		Type:     protocol.TypeStatusResp,
		Version:  "v0.1.1",
		ServerID: "node-1",
		PID:      4242,
	})
	resp, err := decodeStatusResponse(okLine)
	if err != nil {
		t.Fatalf("decodeStatusResponse valid status: %v", err)
	}
	if resp.Version != "v0.1.1" || resp.ServerID != "node-1" || resp.PID != 4242 {
		t.Fatalf("unexpected decoded status: %+v", resp)
	}
}

func TestRunOverStreamsExitCodesForSignerErrors(t *testing.T) {
	priv, err := crypto.GenerateP256Key()
	if err != nil {
		t.Fatal(err)
	}
	pubB64, err := crypto.EncodePublicKeyB64(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name     string
		err      error
		wantCode int
	}{
		{name: "user_cancelled", err: signer.ErrCancelled, wantCode: 130},
		{name: "missing_helper_or_key", err: errors.New("touchid helper not found"), wantCode: 1},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &server.Config{
				Version:     1,
				ServerID:    "mock-node",
				AllowedUser: "tester",
				Clients: map[string]server.ClientKey{
					"test-key": {PublicKeyB64: pubB64},
				},
				Policy: server.PolicyConfig{Mode: server.PolicyModeAllowSigned},
			}
			h, err := server.NewHandler(cfg, server.NewAuditLogger(filepath.Join(t.TempDir(), "audit.log")))
			if err != nil {
				t.Fatal(err)
			}
			cConn, sConn := net.Pipe()
			defer cConn.Close()
			go h.ServeConn(context.Background(), sConn)

			var progress bytes.Buffer
			code, runErr := RunOverStreams(cConn, cConn, RunOptions{
				Host:     "mock-host",
				KeyID:    "test-key",
				Program:  "/bin/echo",
				Args:     []string{"hi"},
				Signer:   stubSigner{err: tc.err},
				Progress: &progress,
			})
			if runErr == nil {
				t.Fatal("expected error from stubSigner")
			}
			if code != tc.wantCode {
				t.Fatalf("expected exit code %d, got %d (err=%v)", tc.wantCode, code, runErr)
			}
			if !strings.Contains(progress.String(), "Waiting for local approval") ||
				strings.Contains(progress.String(), "Sending the command") {
				t.Fatalf("unexpected progress after rejected approval: %q", progress.String())
			}
		})
	}
}
