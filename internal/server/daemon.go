package server

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/yxd0379/sudo-helper/pkg/crypto"
	"github.com/yxd0379/sudo-helper/pkg/protocol"
	"github.com/yxd0379/sudo-helper/pkg/version"
)

const challengeReadTimeout = 70 * time.Second

// Handler implements the server-side challenge-response verification and execution protocol.
type Handler struct {
	Config      *Config
	Keys        map[string]*ecdsa.PublicKey
	Nonces      *NoncePool
	Audit       *AuditLogger
	StartedAt   int64
	ExpiresAt   int64
	IdleUntil   func() int64
	OnActivity  func()
	OnExecStart func()
	OnExecEnd   func()
	SocketPath  string
}

// NewHandler builds a Handler and parses all configured client public keys.
func NewHandler(cfg *Config, audit *AuditLogger) (*Handler, error) {
	keys := make(map[string]*ecdsa.PublicKey, len(cfg.Clients))
	for id, ck := range cfg.Clients {
		pub, err := crypto.ParsePublicKeyB64(ck.PublicKeyB64)
		if err != nil {
			return nil, fmt.Errorf("invalid public key for client %q: %w", id, err)
		}
		keys[id] = pub
	}
	return &Handler{
		Config: cfg,
		Keys:   keys,
		Nonces: NewNoncePool(),
		Audit:  audit,
	}, nil
}

// ServeConn handles one client connection (status_req or hello->challenge->exec).
func (h *Handler) ServeConn(ctx context.Context, conn net.Conn) {
	defer conn.Close()
	reader := protocol.NewNDJSONReader(conn)
	writer := protocol.NewNDJSONWriter(conn)

	_ = conn.SetReadDeadline(time.Now().Add(30 * time.Second))
	line, err := reader.NextLine()
	if err != nil {
		return
	}

	var env protocol.Envelope
	if err := json.Unmarshal(line, &env); err != nil {
		_ = writer.Write(protocol.ErrorMsg{Type: protocol.TypeError, Code: protocol.ErrBadRequest, Message: "invalid JSON"})
		return
	}

	if env.Type == protocol.TypeStatusReq {
		idleUntil := int64(0)
		if h.IdleUntil != nil {
			idleUntil = h.IdleUntil()
		}
		_ = writer.Write(protocol.StatusResp{
			Type:       protocol.TypeStatusResp,
			Version:    version.Current(),
			ServerID:   h.Config.ServerID,
			PID:        os.Getpid(),
			StartedAt:  h.StartedAt,
			ExpiresAt:  h.ExpiresAt,
			IdleUntil:  idleUntil,
			SocketPath: h.SocketPath,
		})
		return
	}

	if env.Type != protocol.TypeHello {
		_ = writer.Write(protocol.ErrorMsg{Type: protocol.TypeError, Code: protocol.ErrBadRequest, Message: "expected hello or status_req"})
		return
	}

	var hello protocol.HelloReq
	if err := json.Unmarshal(line, &hello); err != nil {
		_ = writer.Write(protocol.ErrorMsg{Type: protocol.TypeError, Code: protocol.ErrBadRequest, Message: err.Error()})
		return
	}
	if err := protocol.ValidateHello(&hello); err != nil {
		_ = writer.Write(protocol.ErrorMsg{Type: protocol.TypeError, Code: protocol.ErrBadRequest, Message: err.Error()})
		return
	}

	pub, ok := h.Keys[hello.KeyID]
	if !ok {
		_ = h.Audit.Log(AuditEntry{Event: "auth_fail", KeyID: hello.KeyID, Program: hello.Program, Args: hello.Args, Detail: "unknown key_id"})
		_ = writer.Write(protocol.ErrorMsg{Type: protocol.TypeError, Code: protocol.ErrUnknownKey, Message: fmt.Sprintf("unknown key_id %q", hello.KeyID)})
		return
	}

	if err := CheckPolicy(h.Config.Policy, hello.Program); err != nil {
		_ = h.Audit.Log(AuditEntry{Event: "policy_denied", KeyID: hello.KeyID, Program: hello.Program, Args: hello.Args, Detail: err.Error()})
		_ = writer.Write(protocol.ErrorMsg{Type: protocol.TypeError, Code: protocol.ErrPolicyDenied, Message: err.Error()})
		return
	}

	exp := time.Now().Unix() + protocol.DefaultChallengeTTLSeconds
	nonce, err := h.Nonces.Issue(exp)
	if err != nil {
		_ = writer.Write(protocol.ErrorMsg{Type: protocol.TypeError, Code: protocol.ErrExecFailed, Message: "failed to issue nonce"})
		return
	}

	if err := writer.Write(protocol.ChallengeResp{
		Type:      protocol.TypeChallenge,
		ServerID:  h.Config.ServerID,
		Nonce:     nonce,
		ExpiresAt: exp,
	}); err != nil {
		return
	}

	_ = conn.SetReadDeadline(time.Now().Add(challengeReadTimeout))
	execLine, err := reader.NextLine()
	if err != nil {
		return
	}
	_ = conn.SetReadDeadline(time.Time{})

	var execReq protocol.ExecReq
	if err := json.Unmarshal(execLine, &execReq); err != nil || execReq.Type != protocol.TypeExec {
		_ = writer.Write(protocol.ErrorMsg{Type: protocol.TypeError, Code: protocol.ErrBadRequest, Message: "expected exec message"})
		return
	}

	var stdinData []byte
	if execReq.StdinB64 != "" {
		stdinData, err = base64.StdEncoding.DecodeString(execReq.StdinB64)
		if err != nil {
			_ = writer.Write(protocol.ErrorMsg{Type: protocol.TypeError, Code: protocol.ErrBadRequest, Message: "invalid stdin_b64"})
			return
		}
		if len(stdinData) > protocol.MaxStdinBytes {
			_ = writer.Write(protocol.ErrorMsg{Type: protocol.TypeError, Code: protocol.ErrBadRequest, Message: "stdin exceeds max allowed size"})
			return
		}
	}
	if crypto.SHA256Hex(stdinData) != hello.StdinSHA256 {
		_ = h.Audit.Log(AuditEntry{Event: "auth_fail", KeyID: hello.KeyID, Program: hello.Program, Args: hello.Args, Detail: "stdin sha256 mismatch"})
		_ = writer.Write(protocol.ErrorMsg{Type: protocol.TypeError, Code: protocol.ErrBadRequest, Message: "stdin_b64 hash mismatch"})
		return
	}

	if err := h.Nonces.Consume(nonce, time.Now().Unix()); err != nil {
		_ = h.Audit.Log(AuditEntry{Event: "auth_fail", KeyID: hello.KeyID, Program: hello.Program, Args: hello.Args, Detail: err.Error()})
		_ = writer.Write(protocol.ErrorMsg{Type: protocol.TypeError, Code: protocol.ErrNonceExpired, Message: err.Error()})
		return
	}

	signBytes, err := protocol.CanonicalSignBytes(protocol.SignPayload{
		V:           protocol.ProtocolVersion,
		ServerID:    h.Config.ServerID,
		KeyID:       hello.KeyID,
		Nonce:       nonce,
		ExpiresAt:   exp,
		Program:     hello.Program,
		Args:        hello.Args,
		Cwd:         hello.Cwd,
		StdinSHA256: hello.StdinSHA256,
	})
	if err != nil {
		_ = writer.Write(protocol.ErrorMsg{Type: protocol.TypeError, Code: protocol.ErrExecFailed, Message: err.Error()})
		return
	}

	if err := crypto.VerifyPayload(pub, signBytes, execReq.Signature); err != nil {
		_ = h.Audit.Log(AuditEntry{Event: "auth_fail", KeyID: hello.KeyID, Program: hello.Program, Args: hello.Args, Detail: err.Error()})
		_ = writer.Write(protocol.ErrorMsg{Type: protocol.TypeError, Code: protocol.ErrInvalidSignature, Message: "signature verification failed"})
		return
	}

	if h.OnActivity != nil {
		h.OnActivity()
	}
	if h.OnExecStart != nil {
		h.OnExecStart()
	}
	code := Execute(ctx, &hello, stdinData, writer)
	if h.OnExecEnd != nil {
		h.OnExecEnd()
	}
	event := "exec_ok"
	if code != 0 {
		event = "exec_nonzero"
	}
	_ = h.Audit.Log(AuditEntry{
		Event:    event,
		KeyID:    hello.KeyID,
		Program:  hello.Program,
		Args:     hello.Args,
		Cwd:      hello.Cwd,
		ExitCode: &code,
	})
}

// VerifyInstalledRootLayout verifies that binary and config live inside root-owned immutable paths.
func VerifyInstalledRootLayout(installRoot string) error {
	if os.Geteuid() != 0 {
		return errors.New("must run as root (use sudo)")
	}
	if installRoot == "" {
		installRoot = DefaultInstallRoot
	}
	binPath := filepath.Join(installRoot, "bin", "sudo-helper-server")

	exePath, err := os.Executable()
	if err != nil {
		return err
	}
	if realExe, err := filepath.EvalSymlinks(exePath); err == nil {
		exePath = realExe
	}
	if filepath.Clean(exePath) != filepath.Clean(binPath) {
		return fmt.Errorf("refusing to run up from %s; must run from %s", exePath, binPath)
	}
	return verifyInstalledFiles(installRoot)
}

func verifyInstalledFiles(installRoot string) error {
	binDir := filepath.Join(installRoot, "bin")
	configDir := filepath.Join(installRoot, "etc")
	for _, directory := range []string{installRoot, binDir, configDir} {
		if err := VerifyRootOwned(directory, true); err != nil {
			return err
		}
	}
	for _, file := range []string{
		filepath.Join(binDir, "sudo-helper-server"),
		filepath.Join(configDir, "config.json"),
	} {
		if err := VerifyRootOwned(file, false); err != nil {
			return err
		}
	}
	return nil
}

var errDaemonNotRunning = errors.New(protocol.ErrServerNotRunning)

func lockInstallation(installRoot string) (*os.File, error) {
	dir, err := os.Open(installRoot)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(dir.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		dir.Close()
		return nil, err
	}
	return dir, nil
}

func formatLockError(action, path string, err error) error {
	if errors.Is(err, syscall.EWOULDBLOCK) {
		return fmt.Errorf("%s (%s): %w (lock still held by another process; inspect with: sudo lsof %s)", action, path, err, path)
	}
	return fmt.Errorf("%s: %w", action, err)
}

// The parent directory persists across uninstall and reinstall. Locking it
// serializes lifecycle operations even before an installation directory exists.
func lockLifecycle(installRoot string) (*os.File, error) {
	parent := filepath.Dir(installRoot)
	if err := VerifyRootOwned(parent, true); err != nil {
		return nil, err
	}
	deadline := time.Now().Add(15 * time.Second)
	for {
		lock, err := lockInstallation(parent)
		if err == nil {
			return lock, nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) || !time.Now().Before(deadline) {
			return nil, formatLockError("lock server lifecycle", parent, err)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// StartDaemon returns the current socket or starts a single daemon and waits for readiness.
func StartDaemon(installRoot string, ttl, idle time.Duration) (string, error) {
	if installRoot == "" {
		installRoot = DefaultInstallRoot
	}
	if err := VerifyInstalledRootLayout(installRoot); err != nil {
		return "", err
	}
	lifecycleLock, err := lockLifecycle(installRoot)
	if err != nil {
		return "", err
	}
	defer lifecycleLock.Close()

	return startDaemon(installRoot, ttl, idle)
}

// startDaemon is called while the lifecycle lock is held.
func startDaemon(installRoot string, ttl, idle time.Duration) (string, error) {
	if err := verifyInstalledFiles(installRoot); err != nil {
		return "", err
	}

	deadline := time.Now().Add(8 * time.Second)
	var lock *os.File
	for {
		status, err := QueryStatus(installRoot)
		if err == nil {
			return status.SocketPath, nil
		}
		if !errors.Is(err, errDaemonNotRunning) {
			return "", fmt.Errorf("check running daemon: %w", err)
		}
		lock, err = lockInstallation(installRoot)
		if err == nil {
			break
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) || time.Now().After(deadline) {
			return "", formatLockError("wait for daemon startup lock", installRoot, err)
		}
		time.Sleep(50 * time.Millisecond)
	}
	defer lock.Close()

	// A concurrent launcher may have become ready between the probe and the lock.
	if status, err := QueryStatus(installRoot); err == nil {
		return status.SocketPath, nil
	} else if !errors.Is(err, errDaemonNotRunning) {
		return "", fmt.Errorf("check running daemon: %w", err)
	}

	rPipe, wPipe, err := os.Pipe()
	if err != nil {
		return "", err
	}
	defer rPipe.Close()

	devNull, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	if err != nil {
		wPipe.Close()
		return "", err
	}
	defer devNull.Close()

	binPath := filepath.Join(installRoot, "bin", "sudo-helper-server")
	args := []string{
		binPath,
		"__daemon",
		"--root", installRoot,
		"--ttl", ttl.String(),
		"--idle", idle.String(),
	}
	proc, err := os.StartProcess(binPath, args, &os.ProcAttr{
		Dir:   protocol.DefaultWorkingDirectory,
		Env:   []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"},
		Files: []*os.File{devNull, devNull, devNull, wPipe, lock},
		Sys: &syscall.SysProcAttr{
			Setsid: true,
		},
	})
	_ = wPipe.Close()
	if err != nil {
		return "", fmt.Errorf("spawn daemon: %w", err)
	}
	_ = proc.Release()

	_ = rPipe.SetReadDeadline(time.Now().Add(8 * time.Second))
	line, err := bufio.NewReader(rPipe).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", fmt.Errorf("wait daemon ready: %w", err)
	}
	line = strings.TrimSpace(line)
	if strings.HasPrefix(line, "READY ") {
		return strings.TrimPrefix(line, "READY "), nil
	}
	if strings.HasPrefix(line, "ERR ") {
		return "", errors.New(strings.TrimPrefix(line, "ERR "))
	}
	return "", errors.New("daemon exited before reporting ready")
}

func wrapInheritedFD(fd uintptr, name string) *os.File {
	// Descriptors passed via ProcAttr.Files clear FD_CLOEXEC; re-enable it so
	// commands spawned by Execute never inherit daemon pipes or locks.
	syscall.CloseOnExec(int(fd))
	return os.NewFile(fd, name)
}

// RunDaemon executes the background Unix socket server until TTL, idle timeout, or signal.
func RunDaemon(installRoot string, ttl, idle time.Duration) error {
	syscall.CloseOnExec(3)
	syscall.CloseOnExec(4)

	reportReady := func(msg string) {
		f := wrapInheritedFD(3, "ready-pipe")
		if f != nil {
			_, _ = f.WriteString(msg + "\n")
			_ = f.Close()
		}
	}

	if err := VerifyInstalledRootLayout(installRoot); err != nil {
		reportReady("ERR " + err.Error())
		return err
	}
	if installRoot == "" {
		installRoot = DefaultInstallRoot
	}
	lock := wrapInheritedFD(4, "daemon-lock")
	if lock == nil {
		err := errors.New("missing daemon startup lock")
		reportReady("ERR " + err.Error())
		return err
	}
	defer lock.Close()
	lockedDir, lockErr := lock.Stat()
	installedDir, statErr := os.Stat(installRoot)
	if lockErr != nil || statErr != nil || !os.SameFile(lockedDir, installedDir) ||
		syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		err := errors.New("invalid daemon startup lock")
		reportReady("ERR " + err.Error())
		return err
	}
	cfgPath := filepath.Join(installRoot, "etc", "config.json")
	cfg, err := LoadConfig(cfgPath)
	if err != nil {
		reportReady("ERR " + err.Error())
		return err
	}
	_, gid, err := LookupUserIDs(cfg.AllowedUser)
	if err != nil {
		reportReady("ERR " + err.Error())
		return err
	}

	runtimeDir := ResolveRuntimeDir(installRoot, true)
	if err := prepareRuntimeDir(runtimeDir, gid); err != nil {
		reportReady("ERR " + err.Error())
		return err
	}
	runtimeLock, err := lockInstallation(runtimeDir)
	if err != nil {
		reportReady("ERR " + err.Error())
		return err
	}
	defer runtimeLock.Close()

	sockPath := filepath.Join(runtimeDir, "server.sock")
	pidPath := filepath.Join(runtimeDir, "server.pid")
	_ = os.Remove(sockPath)

	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		reportReady("ERR " + err.Error())
		return err
	}
	if err := os.Chown(sockPath, 0, gid); err != nil {
		_ = ln.Close()
		reportReady("ERR " + err.Error())
		return err
	}
	if err := os.Chmod(sockPath, 0660); err != nil {
		_ = ln.Close()
		reportReady("ERR " + err.Error())
		return err
	}
	_ = os.WriteFile(pidPath, []byte(strconv.Itoa(os.Getpid())+"\n"), 0644)

	defer func() {
		_ = ln.Close()
		_ = os.Remove(sockPath)
		_ = os.Remove(pidPath)
	}()

	audit := NewAuditLogger(filepath.Join(installRoot, "log", "audit.log"))
	handler, err := NewHandler(cfg, audit)
	if err != nil {
		reportReady("ERR " + err.Error())
		return err
	}

	now := time.Now()
	handler.StartedAt = now.Unix()
	if ttl > 0 {
		handler.ExpiresAt = now.Add(ttl).Unix()
	}
	handler.SocketPath = sockPath

	idleTracker := newIdleTracker(idle, now)
	handler.IdleUntil = idleTracker.idleUntil
	handler.OnActivity = idleTracker.touch
	handler.OnExecStart = idleTracker.beginExec
	handler.OnExecEnd = idleTracker.endExec

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sigCh)
	_ = audit.Log(AuditEntry{Event: "daemon_up", Detail: fmt.Sprintf("ttl=%s idle=%s sock=%s", ttl, idle, sockPath)})
	reportReady("READY " + sockPath)

	go func() {
		ticker := time.NewTicker(1 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-sigCh:
				_ = audit.Log(AuditEntry{Event: "daemon_down", Detail: "signal"})
				cancel()
				_ = ln.Close()
				return
			case t := <-ticker.C:
				if ttl > 0 && t.Unix() >= handler.ExpiresAt {
					_ = audit.Log(AuditEntry{Event: "daemon_down", Detail: "ttl_expired"})
					cancel()
					_ = ln.Close()
					return
				}
				if idleTracker.expired(t) {
					_ = audit.Log(AuditEntry{Event: "daemon_down", Detail: "idle_expired"})
					cancel()
					_ = ln.Close()
					return
				}
			}
		}
	}()

	var wg sync.WaitGroup
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				break
			}
			continue
		}
		wg.Add(1)
		go func(c net.Conn) {
			defer wg.Done()
			stopClose := context.AfterFunc(ctx, func() { _ = c.Close() })
			defer stopClose()
			handler.ServeConn(ctx, c)
		}(conn)
	}
	wg.Wait()
	return nil
}

type idleTracker struct {
	mu       sync.Mutex
	idle     time.Duration
	deadline time.Time
	active   int
}

func newIdleTracker(idle time.Duration, now time.Time) *idleTracker {
	t := &idleTracker{idle: idle}
	if idle > 0 {
		t.deadline = now.Add(idle)
	}
	return t
}

func (t *idleTracker) touchAt(now time.Time) {
	if t.idle <= 0 {
		return
	}
	t.mu.Lock()
	t.deadline = now.Add(t.idle)
	t.mu.Unlock()
}

func (t *idleTracker) touch() {
	t.touchAt(time.Now())
}

func (t *idleTracker) beginExec() {
	t.mu.Lock()
	t.active++
	t.mu.Unlock()
}

func (t *idleTracker) endExecAt(now time.Time) {
	t.mu.Lock()
	if t.active > 0 {
		t.active--
	}
	if t.idle > 0 {
		t.deadline = now.Add(t.idle)
	}
	t.mu.Unlock()
}

func (t *idleTracker) endExec() {
	t.endExecAt(time.Now())
}

func (t *idleTracker) expired(now time.Time) bool {
	if t.idle <= 0 {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.active > 0 || t.deadline.IsZero() {
		return false
	}
	return now.After(t.deadline)
}

func (t *idleTracker) idleUntil() int64 {
	if t.idle <= 0 {
		return 0
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.active > 0 {
		return time.Now().Add(t.idle).Unix()
	}
	if t.deadline.IsZero() {
		return 0
	}
	return t.deadline.Unix()
}

func prepareRuntimeDir(runtimeDir string, allowedGID int) error {
	if err := os.MkdirAll(runtimeDir, 0750); err != nil {
		return err
	}
	info, err := os.Lstat(runtimeDir)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return fmt.Errorf("runtime dir %s must be a real directory", runtimeDir)
	}
	if err := VerifyRootOwned(runtimeDir, true); err != nil {
		return err
	}
	if err := os.Chown(runtimeDir, 0, allowedGID); err != nil {
		return err
	}
	if err := os.Chmod(runtimeDir, 0750); err != nil {
		return err
	}
	return nil
}

// Connect bridges stdin/stdout to the running Unix socket without requiring root.
func Connect(installRoot string) error {
	if installRoot == "" {
		installRoot = DefaultInstallRoot
	}
	runtimeDir := ResolveRuntimeDir(installRoot, false)
	sockPath := filepath.Join(runtimeDir, "server.sock")
	conn, err := net.DialTimeout("unix", sockPath, 5*time.Second)
	if err != nil {
		return fmt.Errorf("%s: unable to connect to %s (%w)", protocol.ErrServerNotRunning, sockPath, err)
	}
	defer conn.Close()

	errCh := make(chan error, 2)
	go func() {
		_, err := io.Copy(conn, os.Stdin)
		if uc, ok := conn.(*net.UnixConn); ok {
			_ = uc.CloseWrite()
		}
		errCh <- err
	}()
	go func() {
		_, err := io.Copy(os.Stdout, conn)
		errCh <- err
	}()

	err1 := <-errCh
	err2 := <-errCh
	if err2 != nil {
		return err2
	}
	return err1
}

// QueryStatus queries the locally running daemon over its Unix socket.
func QueryStatus(installRoot string) (*protocol.StatusResp, error) {
	if installRoot == "" {
		installRoot = DefaultInstallRoot
	}
	runtimeDir := ResolveRuntimeDir(installRoot, false)
	if err := VerifyRootOwned(runtimeDir, true); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, errDaemonNotRunning
		}
		return nil, err
	}
	sockPath := filepath.Join(runtimeDir, "server.sock")
	conn, err := net.DialTimeout("unix", sockPath, 3*time.Second)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ECONNREFUSED) {
			return nil, fmt.Errorf("%w: %v", errDaemonNotRunning, err)
		}
		return nil, err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		return nil, err
	}

	w := protocol.NewNDJSONWriter(conn)
	if err := w.Write(protocol.StatusReq{Type: protocol.TypeStatusReq}); err != nil {
		return nil, err
	}
	r := protocol.NewNDJSONReader(conn)
	line, err := r.NextLine()
	if err != nil {
		return nil, err
	}
	var resp protocol.StatusResp
	if err := json.Unmarshal(line, &resp); err != nil {
		return nil, err
	}
	if resp.Type != protocol.TypeStatusResp || resp.PID <= 1 || resp.SocketPath != sockPath {
		return nil, errors.New("invalid daemon status")
	}
	return &resp, nil
}

// StopDaemon stops the verified live daemon and waits for it to exit.
func StopDaemon(installRoot string) error {
	if installRoot == "" {
		installRoot = DefaultInstallRoot
	}
	if os.Geteuid() != 0 {
		return errors.New("must run as root (use sudo)")
	}
	lifecycleLock, err := lockLifecycle(installRoot)
	if err != nil {
		return err
	}
	defer lifecycleLock.Close()

	return stopDaemon(installRoot)
}

// stopDaemon is called while the lifecycle lock is held.
func stopDaemon(installRoot string) error {
	runtimeDir := ResolveRuntimeDir(installRoot, false)
	if err := VerifyRootOwned(runtimeDir, true); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	status, err := QueryStatus(installRoot)
	if errors.Is(err, errDaemonNotRunning) {
		return nil
	}
	if err != nil {
		return err
	}
	proc, err := os.FindProcess(status.PID)
	if err != nil {
		return err
	}
	defer proc.Release()
	procExe := fmt.Sprintf("/proc/%d/exe", status.PID)
	exe, err := os.Readlink(procExe)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("verify daemon process: %w", err)
	}
	// An older installer could replace the binary before stopping the daemon.
	executablePath := strings.TrimSuffix(exe, " (deleted)")
	if filepath.Clean(executablePath) != filepath.Join(installRoot, "bin", "sudo-helper-server") {
		return fmt.Errorf("daemon PID %d does not refer to this installation", status.PID)
	}
	if err := proc.Signal(syscall.SIGTERM); err != nil {
		if errors.Is(err, os.ErrProcessDone) || errors.Is(err, syscall.ESRCH) {
			return nil
		}
		return err
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Readlink(procExe); errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err := proc.Signal(syscall.Signal(0)); err != nil {
			if errors.Is(err, os.ErrProcessDone) || errors.Is(err, syscall.ESRCH) {
				return nil
			}
			return err
		}
		time.Sleep(100 * time.Millisecond)
	}
	return fmt.Errorf("daemon PID %d did not stop within five seconds", status.PID)
}
