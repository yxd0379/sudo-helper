package protocol

import (
	"encoding/hex"
	"errors"
	"fmt"
	"path"
	"strings"
)

const (
	// ProtocolVersion is the wire protocol version between client and server.
	ProtocolVersion = 1

	// DefaultWorkingDirectory is the remote directory when the caller omits cwd.
	DefaultWorkingDirectory = "/"

	// MaxStdinBytes caps buffered stdin sent with a signed execution request (1 MiB).
	MaxStdinBytes = 1 << 20

	// DefaultChallengeTTLSeconds is the lifetime of a single-use nonce.
	DefaultChallengeTTLSeconds = 60
)

// Message types exchanged over NDJSON.
const (
	TypeHello      = "hello"
	TypeChallenge  = "challenge"
	TypeExec       = "exec"
	TypeStdout     = "stdout"
	TypeStderr     = "stderr"
	TypeExit       = "exit"
	TypeError      = "error"
	TypeStatusReq  = "status_req"
	TypeStatusResp = "status_resp"
)

// Standard protocol error codes.
const (
	ErrBadRequest       = "ERR_BAD_REQUEST"
	ErrUnknownKey       = "ERR_UNKNOWN_KEY"
	ErrPolicyDenied     = "ERR_POLICY_DENIED"
	ErrInvalidSignature = "ERR_INVALID_SIGNATURE"
	ErrNonceExpired     = "ERR_NONCE_EXPIRED"
	ErrExecFailed       = "ERR_EXEC_FAILED"
	ErrServerNotRunning = "ERR_SERVER_NOT_RUNNING"
)

// Envelope is used to peek the message type before full decoding.
type Envelope struct {
	Type string `json:"type"`
}

// HelloReq initiates a command execution request.
type HelloReq struct {
	Type        string   `json:"type"`
	Protocol    int      `json:"protocol"`
	KeyID       string   `json:"key_id"`
	Program     string   `json:"program"`
	Args        []string `json:"args"`
	Cwd         string   `json:"cwd"`
	StdinSHA256 string   `json:"stdin_sha256"`
}

// ChallengeResp delivers a one-time nonce to sign.
type ChallengeResp struct {
	Type      string `json:"type"`
	ServerID  string `json:"server_id"`
	Nonce     string `json:"nonce"`
	ExpiresAt int64  `json:"expires_at"`
}

// ExecReq carries the client's signature and optional stdin payload.
type ExecReq struct {
	Type      string `json:"type"`
	Signature string `json:"signature"`
	StdinB64  string `json:"stdin_b64"`
}

// StreamMsg carries a chunk of stdout or stderr output.
type StreamMsg struct {
	Type    string `json:"type"`
	DataB64 string `json:"data_b64"`
}

// ExitMsg signals process completion and exit code.
type ExitMsg struct {
	Type string `json:"type"`
	Code int    `json:"code"`
}

// ErrorMsg reports a structured protocol or execution error.
type ErrorMsg struct {
	Type    string `json:"type"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

// StatusReq queries the running server state.
type StatusReq struct {
	Type string `json:"type"`
}

// StatusResp reports running server metadata and remaining TTL.
type StatusResp struct {
	Type       string `json:"type"`
	Version    string `json:"version,omitempty"`
	ServerID   string `json:"server_id"`
	PID        int    `json:"pid"`
	StartedAt  int64  `json:"started_at"`
	ExpiresAt  int64  `json:"expires_at"`
	IdleUntil  int64  `json:"idle_until"`
	SocketPath string `json:"socket_path"`
}

// EffectiveWorkingDirectory returns the directory where the command starts.
func EffectiveWorkingDirectory(requestedDirectory string) string {
	if requestedDirectory == "" {
		return DefaultWorkingDirectory
	}
	return requestedDirectory
}

// ValidateHello validates incoming request fields and normalizes Args.
func ValidateHello(req *HelloReq) error {
	if req == nil {
		return errors.New("nil hello request")
	}
	if req.Type != TypeHello {
		return fmt.Errorf("unexpected message type %q", req.Type)
	}
	if req.Protocol != ProtocolVersion {
		return fmt.Errorf("unsupported protocol version %d", req.Protocol)
	}
	if strings.TrimSpace(req.KeyID) == "" || containsNul(req.KeyID) {
		return errors.New("invalid key_id")
	}
	if req.Program == "" || !path.IsAbs(req.Program) || containsNul(req.Program) {
		return fmt.Errorf("program must be an absolute path: %q", req.Program)
	}
	if req.Args == nil {
		req.Args = []string{}
	}
	for i, a := range req.Args {
		if containsNul(a) {
			return fmt.Errorf("arg[%d] contains NUL byte", i)
		}
	}
	if req.Cwd != "" && (!path.IsAbs(req.Cwd) || containsNul(req.Cwd)) {
		return fmt.Errorf("cwd must be empty or an absolute path: %q", req.Cwd)
	}
	if len(req.StdinSHA256) != 64 {
		return errors.New("stdin_sha256 must be 64 hex chars")
	}
	if _, err := hex.DecodeString(req.StdinSHA256); err != nil {
		return fmt.Errorf("invalid stdin_sha256 hex: %w", err)
	}
	req.StdinSHA256 = strings.ToLower(req.StdinSHA256)
	return nil
}

func containsNul(s string) bool {
	return strings.IndexByte(s, 0) >= 0
}
