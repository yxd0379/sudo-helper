package main

import (
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/yxd0379/sudo-helper/internal/server"
	"github.com/yxd0379/sudo-helper/pkg/version"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	sub := os.Args[1]
	args := os.Args[2:]
	switch sub {
	case "install":
		cmdInstall(args)
	case "up":
		cmdUp(args)
	case "__daemon":
		cmdDaemon(args)
	case "connect":
		cmdConnect(args)
	case "status":
		cmdStatus(args)
	case "down":
		cmdDown(args)
	case "uninstall":
		cmdUninstall(args)
	case "version", "-v", "--version":
		fmt.Printf("sudo-helper-server %s\n", version.Current())
	case "-h", "--help", "help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand %q\n", sub)
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `Usage: sudo-helper-server <subcommand> [flags]

Subcommands:
  install     Install binary, config, and manifest to /opt/sudo-helper (requires sudo)
  up          Start temporary root daemon with TTL (requires sudo)
  connect     Bridge stdin/stdout to running Unix socket (unprivileged)
  status      Show running daemon status
  down        Stop running daemon (requires sudo)
  uninstall   Remove all installed files using manifest.json (requires sudo)
  version     Print server version`)
}

func cmdInstall(args []string) {
	fs := flag.NewFlagSet("install", flag.ExitOnError)
	user := fs.String("user", "", "SSH username allowed to connect")
	serverID := fs.String("server-id", "", "Server identifier bound in signatures")
	keyID := fs.String("key-id", "default", "Client key identifier")
	pubkey := fs.String("pubkey", "", "Base64 PKIX ECDSA P-256 public key")
	policyMode := fs.String("policy", server.PolicyModeAllowSigned, "Policy mode: allow_signed or allowlist")
	startUp := fs.Bool("up", false, "Immediately start temporary daemon after install")
	ensure := fs.Bool("ensure", false, "Preserve an existing installation and repair missing files")
	ttl := fs.Duration("ttl", 4*time.Hour, "Daemon lifetime when --up is set")
	idle := fs.Duration("idle", 1*time.Hour, "Daemon idle timeout when --up is set")
	_ = fs.Parse(args)

	if *user == "" {
		*user = os.Getenv("SUDO_USER")
	}

	options := server.InstallOptions{
		InstallRoot:  server.DefaultInstallRoot,
		User:         *user,
		ServerID:     *serverID,
		KeyID:        *keyID,
		PublicKeyB64: *pubkey,
		PolicyMode:   *policyMode,
		Ensure:       *ensure,
	}
	if *startUp {
		options.Start = &server.DaemonOptions{TTL: *ttl, Idle: *idle}
	}

	configuration, _, err := server.Install(options)
	if err != nil {
		fmt.Fprintf(os.Stderr, "install failed: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("sudo-helper-server ready in %s (server_id=%s, allowed_user=%s)\n",
		server.DefaultInstallRoot, configuration.ServerID, configuration.AllowedUser)
	if *startUp {
		fmt.Println("sudo-helper-server is running")
	}
}

func cmdUp(args []string) {
	fs := flag.NewFlagSet("up", flag.ExitOnError)
	ttl := fs.Duration("ttl", 4*time.Hour, "Maximum daemon lifetime (0 for no limit)")
	idle := fs.Duration("idle", 1*time.Hour, "Idle timeout (0 for no limit)")
	_ = fs.Parse(args)

	sock, err := server.StartDaemon(server.DefaultInstallRoot, *ttl, *idle)
	if err != nil {
		fmt.Fprintf(os.Stderr, "up failed: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("sudo-helper-server running (socket=%s)\n", sock)
}

func cmdDaemon(args []string) {
	fs := flag.NewFlagSet("__daemon", flag.ExitOnError)
	root := fs.String("root", server.DefaultInstallRoot, "Install root")
	ttl := fs.Duration("ttl", 4*time.Hour, "TTL")
	idle := fs.Duration("idle", 1*time.Hour, "Idle timeout")
	_ = fs.Parse(args)

	if err := server.RunDaemon(*root, *ttl, *idle); err != nil {
		fmt.Fprintf(os.Stderr, "daemon error: %v\n", err)
		os.Exit(1)
	}
}

func cmdConnect(args []string) {
	fs := flag.NewFlagSet("connect", flag.ExitOnError)
	_ = fs.Parse(args)

	if err := server.Connect(server.DefaultInstallRoot); err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		os.Exit(1)
	}
}

func cmdStatus(args []string) {
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	_ = fs.Parse(args)

	resp, err := server.QueryStatus(server.DefaultInstallRoot)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		os.Exit(1)
	}
	ver := resp.Version
	if ver == "" {
		ver = "unknown"
	}
	fmt.Printf("running: version=%s server_id=%s pid=%d socket=%s expires_at=%s idle_until=%s\n",
		ver,
		resp.ServerID,
		resp.PID,
		resp.SocketPath,
		time.Unix(resp.ExpiresAt, 0).Format(time.RFC3339),
		time.Unix(resp.IdleUntil, 0).Format(time.RFC3339),
	)
}

func cmdDown(args []string) {
	fs := flag.NewFlagSet("down", flag.ExitOnError)
	_ = fs.Parse(args)

	if os.Geteuid() != 0 {
		fmt.Fprintln(os.Stderr, "down must run as root (use sudo)")
		os.Exit(1)
	}
	if err := server.StopDaemon(server.DefaultInstallRoot); err != nil {
		fmt.Fprintf(os.Stderr, "down failed: %v\n", err)
		os.Exit(1)
	}
	fmt.Println("sudo-helper-server stopped")
}

func cmdUninstall(args []string) {
	fs := flag.NewFlagSet("uninstall", flag.ExitOnError)
	keepLogs := fs.Bool("keep-logs", false, "Keep /opt/sudo-helper/log/audit.log")
	_ = fs.Parse(args)

	if err := server.Uninstall(server.DefaultInstallRoot, *keepLogs); err != nil {
		fmt.Fprintf(os.Stderr, "uninstall failed: %v\n", err)
		os.Exit(1)
	}
	fmt.Println("sudo-helper-server uninstalled cleanly")
}
