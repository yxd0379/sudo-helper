package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/yxd0379/sudo-helper/internal/client"
	"github.com/yxd0379/sudo-helper/internal/client/signer"
	"github.com/yxd0379/sudo-helper/pkg/crypto"
	"github.com/yxd0379/sudo-helper/pkg/protocol"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	sub := os.Args[1]
	args := os.Args[2:]
	switch sub {
	case "keygen":
		cmdKeygen(args)
	case "config":
		cmdConfig(args)
	case signer.WinUACSignSubcommand, signer.WinUACStoreSubcommand, signer.WinUACUnwrapSubcommand:
		os.Exit(signer.RunWindowsUACHelper(sub, args))
	case "pubkey":
		cmdPubkey(args)
	case "init-command":
		cmdInitCommand(args)
	case "setup":
		cmdSetup(args)
	case "run":
		cmdRun(args)
	case "status":
		cmdStatus(args)
	case "-h", "--help", "help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand %q\n", sub)
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `Usage: sudo-helper <subcommand> [flags]

Subcommands:
  keygen         Generate an encrypted ECDSA P-256 signing keypair
  pubkey         Print the base64 public key for a key ID
  config         Show or update local client configuration
  setup          Ensure a server is installed, paired and running
  init-command   Print a deployment command using an existing local key
  run            Request signed privileged execution on a remote host
  status         Check if sudo-helper-server is running on a remote host`)
}

func cmdKeygen(args []string) {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	keyID := fs.String("key-id", "default", "Key identifier")
	force := fs.Bool("force", false, "Overwrite existing key")
	passphrase := fs.Bool("passphrase", false, "Use a passphrase instead of Windows UAC + DPAPI")
	_ = fs.Parse(args)

	if err := generateKey(*keyID, *force, *passphrase); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func cmdConfig(args []string) {
	action := "show"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		action = args[0]
		args = args[1:]
	}
	switch action {
	case "show":
		fs := flag.NewFlagSet("config show", flag.ExitOnError)
		keyID := fs.String("key-id", "default", "Key identifier")
		_ = fs.Parse(args)

		path, err := signer.ClientConfigPath()
		if err != nil {
			fmt.Fprintf(os.Stderr, "config failed: %v\n", err)
			os.Exit(1)
		}
		configured, effective, err := signer.WindowsApprovalStatus(*keyID)
		if err != nil {
			fmt.Fprintf(os.Stderr, "config failed: %v\n", err)
			os.Exit(1)
		}
		if configured == "" {
			configured = "(unset)"
		}
		fmt.Printf("config_path:           %s\n", path)
		fmt.Printf("windows.approval_mode: %s (effective for key %q: %s)\n", configured, *keyID, effective)
	case "set":
		fs := flag.NewFlagSet("config set", flag.ExitOnError)
		keyID := fs.String("key-id", "default", "Key identifier to migrate when switching modes")
		_ = fs.Parse(args)
		if fs.NArg() != 2 {
			fmt.Fprintln(os.Stderr, "Usage: sudo-helper config set [--key-id default] windows.approval_mode <uac|passphrase>")
			os.Exit(2)
		}
		setting, value := fs.Arg(0), fs.Arg(1)
		if setting != "windows.approval_mode" {
			fmt.Fprintf(os.Stderr, "unknown config key %q (supported: windows.approval_mode)\n", setting)
			os.Exit(2)
		}
		if err := signer.ConfigureWindowsApprovalMode(value, *keyID); err != nil {
			fmt.Fprintf(os.Stderr, "config set failed: %v\n", err)
			os.Exit(1)
		}
		normalized, _ := signer.ValidateWindowsApprovalMode(value)
		path, _ := signer.ClientConfigPath()
		fmt.Printf("Updated windows.approval_mode=%s (key_id=%s)\nSaved to: %s\n", normalized, *keyID, path)
	default:
		fmt.Fprintln(os.Stderr, "Usage: sudo-helper config <show|set> [flags] [key value]")
		os.Exit(2)
	}
}

func generateKey(keyID string, force, usePassphrase bool) error {
	path, err := signer.KeyPath(keyID)
	if err != nil {
		return fmt.Errorf("resolve key path: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return fmt.Errorf("create key directory: %w", err)
	}
	lock := path + ".lock"
	if err := os.Mkdir(lock, 0700); err != nil {
		return fmt.Errorf("reserve key %q for generation: %w", keyID, err)
	}
	defer os.Remove(lock)
	if !force {
		_, err := os.Lstat(path)
		switch {
		case err == nil:
			return fmt.Errorf("key %q already exists at %s (pass --force to overwrite)", keyID, path)
		case !errors.Is(err, os.ErrNotExist):
			return fmt.Errorf("check key path: %w", err)
		}
	}

	secret, err := signer.SetupKeySecret(keyID, usePassphrase)
	if err != nil {
		return fmt.Errorf("setup secret failed: %w", err)
	}

	priv, err := crypto.GenerateP256Key()
	if err != nil {
		return fmt.Errorf("generate key: %w", err)
	}
	ek, err := crypto.EncryptPrivateKey(keyID, priv, secret)
	if err != nil {
		return fmt.Errorf("encrypt key: %w", err)
	}
	if err := crypto.SaveEncryptedKey(path, ek); err != nil {
		return fmt.Errorf("save key: %w", err)
	}
	fp, _ := crypto.KeyFingerprint(&priv.PublicKey)
	fmt.Printf("Generated key_id=%s (fingerprint=%s)\nSaved to: %s\nPublic key:\n%s\n",
		keyID, fp, path, ek.PublicKeyB64)
	return nil
}

func cmdPubkey(args []string) {
	fs := flag.NewFlagSet("pubkey", flag.ExitOnError)
	keyID := fs.String("key-id", "default", "Key identifier")
	_ = fs.Parse(args)

	s := signer.NewPlatformSigner()
	pub, err := s.PublicKeyB64(*keyID)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		os.Exit(1)
	}
	fmt.Println(pub)
}

func cmdInitCommand(args []string) {
	fs := flag.NewFlagSet("init-command", flag.ExitOnError)
	keyID := fs.String("key-id", "default", "Client key identifier")
	serverID := fs.String("server-id", "", "Server identifier (defaults to host)")
	binPath := fs.String("server-bin", "dist/sudo-helper-server-linux-amd64", "Local compiled Linux server binary path")
	ttl := fs.String("ttl", "4h", "Initial daemon TTL")
	_ = fs.Parse(args)

	if fs.NArg() < 1 {
		fmt.Fprintln(os.Stderr, "Usage: sudo-helper init-command [flags] <ssh-host>")
		os.Exit(2)
	}
	host := fs.Arg(0)

	s := signer.NewPlatformSigner()
	pub, err := s.PublicKeyB64(*keyID)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		os.Exit(1)
	}

	scpCmd, sshCmd, err := client.BuildInitCommands(client.InitCommandOptions{
		Host:          host,
		ServerBinPath: *binPath,
		ServerID:      *serverID,
		KeyID:         *keyID,
		PublicKeyB64:  pub,
		TTL:           *ttl,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		os.Exit(1)
	}
	fmt.Printf("%s && %s\n", scpCmd, sshCmd)
}

func cmdSetup(args []string) {
	fs := flag.NewFlagSet("setup", flag.ExitOnError)
	keyID := fs.String("key-id", "default", "Client key identifier")
	ttl := fs.Duration("ttl", 4*time.Hour, "Initial daemon TTL")
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "Usage: sudo-helper setup [flags] <ssh-host>")
		fs.PrintDefaults()
	}
	_ = fs.Parse(args)
	if fs.NArg() != 1 || *ttl <= 0 {
		fs.Usage()
		os.Exit(2)
	}

	if err := setup(context.Background(), fs.Arg(0), *keyID, *ttl); err != nil {
		fmt.Fprintf(os.Stderr, "setup failed: %v\n", err)
		os.Exit(1)
	}
}

func setup(ctx context.Context, host, keyID string, ttl time.Duration) error {
	fmt.Fprintf(os.Stderr, "Checking the sudo-helper installation on %s…\n", host)
	state, err := client.ProbeInstallation(ctx, host)
	if err != nil {
		return err
	}

	s := signer.NewPlatformSigner()
	pub, err := s.PublicKeyB64(keyID)
	if state.Installed || state.Clients != nil {
		switch {
		case errors.Is(err, os.ErrNotExist):
			return fmt.Errorf("the server is installed on %s, but no local key %q exists (pass --key-id for a registered key or re-install)", host, keyID)
		case err != nil:
			return err
		case pub == "" || state.Clients[keyID].PublicKeyB64 != pub:
			return fmt.Errorf("the server is installed on %s, but its registration for key %q does not match this computer (pass --key-id if using another key)", host, keyID)
		}
		if state.Running {
			fmt.Printf("sudo-helper-server is already running on %s\n", host)
			return nil
		}
		if state.Installed {
			return client.StartInstalled(ctx, host, ttl)
		}
	}

	serverBin, binErr := client.BundledServerBinary(state.Platform)
	if binErr != nil {
		return binErr
	}
	if errors.Is(err, os.ErrNotExist) {
		if err := generateKey(keyID, false, false); err != nil {
			return err
		}
		pub, err = s.PublicKeyB64(keyID)
	}
	if err != nil {
		return err
	}
	return client.Deploy(ctx, client.InitCommandOptions{
		Host:          host,
		ServerBinPath: serverBin,
		KeyID:         keyID,
		PublicKeyB64:  pub,
		TTL:           ttl.String(),
	})
}

func cmdRun(args []string) {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	keyID := fs.String("key-id", "default", "Client key identifier")
	cwd := fs.String("cwd", protocol.DefaultWorkingDirectory, "Remote working directory (absolute path)")
	remoteBin := fs.String("remote-bin", client.DefaultRemoteServerBin, "Remote sudo-helper-server path")
	passStdin := fs.Bool("stdin", false, "Read stdin (up to 1 MiB) and bind its SHA-256 into signature")
	_ = fs.Parse(args)

	rest := fs.Args()
	if len(rest) < 2 {
		fmt.Fprintln(os.Stderr, "Usage: sudo-helper run [flags] <ssh-host> -- <abs-program> [args...]")
		os.Exit(2)
	}
	host := rest[0]
	cmdArgs := rest[1:]
	if cmdArgs[0] == "--" {
		cmdArgs = cmdArgs[1:]
	}
	if len(cmdArgs) == 0 {
		fmt.Fprintln(os.Stderr, "missing remote program path after host")
		os.Exit(2)
	}
	program := cmdArgs[0]
	progArgs := cmdArgs[1:]

	var stdinBytes []byte
	if *passStdin {
		limited := io.LimitReader(os.Stdin, protocol.MaxStdinBytes+1)
		var err error
		stdinBytes, err = io.ReadAll(limited)
		if err != nil {
			fmt.Fprintf(os.Stderr, "read stdin: %v\n", err)
			os.Exit(1)
		}
		if len(stdinBytes) > protocol.MaxStdinBytes {
			fmt.Fprintf(os.Stderr, "stdin exceeds %d bytes\n", protocol.MaxStdinBytes)
			os.Exit(2)
		}
	}

	code, err := client.Run(context.Background(), client.RunOptions{
		Host:            host,
		KeyID:           *keyID,
		Program:         program,
		Args:            progArgs,
		Cwd:             *cwd,
		Stdin:           stdinBytes,
		RemoteServerBin: *remoteBin,
		Signer:          signer.NewPlatformSigner(),
		Progress:        os.Stderr,
	})
	os.Exit(reportRunResult(code, err, host, *remoteBin, *keyID))
}

func reportRunResult(code int, err error, host, remoteBin, keyID string) int {
	switch {
	case errors.Is(err, signer.ErrCancelled):
		fmt.Fprintln(os.Stderr, "sudo-helper: approval cancelled before execution")
		return 130
	case err != nil:
		fmt.Fprintln(os.Stderr, err)
		printSetupHint(err, host, remoteBin, keyID)
		if code == 0 {
			return 1
		}
	case code == 130:
		fmt.Fprintln(os.Stderr, "\nsudo-helper: remote command exited with status 130")
	}
	return code
}

func cmdStatus(args []string) {
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	remoteBin := fs.String("remote-bin", client.DefaultRemoteServerBin, "Remote sudo-helper-server path")
	_ = fs.Parse(args)

	if fs.NArg() < 1 {
		fmt.Fprintln(os.Stderr, "Usage: sudo-helper status [flags] <ssh-host>")
		os.Exit(2)
	}
	host := fs.Arg(0)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	resp, err := client.QueryRemoteStatus(ctx, host, *remoteBin)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		printSetupHint(err, host, *remoteBin, "default")
		os.Exit(1)
	}
	fmt.Printf("running: server_id=%s pid=%d socket=%s expires_at=%s idle_until=%s\n",
		resp.ServerID,
		resp.PID,
		resp.SocketPath,
		time.Unix(resp.ExpiresAt, 0).Format(time.RFC3339),
		time.Unix(resp.IdleUntil, 0).Format(time.RFC3339),
	)
}

func printSetupHint(err error, host, remoteBin, keyID string) {
	if remoteBin != client.DefaultRemoteServerBin || !strings.Contains(err.Error(), protocol.ErrServerNotRunning) {
		return
	}
	executable, err := os.Executable()
	if err != nil {
		executable = "sudo-helper"
	}
	fmt.Fprintln(os.Stderr, "Ask the human operator to run this in their local terminal:")
	if runtime.GOOS == "windows" {
		psQuote := func(value string) string {
			return "'" + strings.ReplaceAll(value, "'", "''") + "'"
		}
		fmt.Fprintf(os.Stderr, "  & %s setup ", psQuote(executable))
		if keyID != "default" {
			fmt.Fprintf(os.Stderr, "--key-id %s ", psQuote(keyID))
		}
		fmt.Fprintf(os.Stderr, "-- %s\n", psQuote(host))
		return
	}
	quote := func(value string) string {
		return "'" + strings.ReplaceAll(value, "'", "'\\''") + "'"
	}
	fmt.Fprintf(os.Stderr, "  %s setup ", quote(executable))
	if keyID != "default" {
		fmt.Fprintf(os.Stderr, "--key-id %s ", quote(keyID))
	}
	fmt.Fprintf(os.Stderr, "-- %s\n", quote(host))
}
