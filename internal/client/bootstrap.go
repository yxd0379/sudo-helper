package client

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// InitCommandOptions configures generation of the tamper-resistant remote deploy+up command.
type InitCommandOptions struct {
	Host          string
	ServerBinPath string
	ServerID      string
	KeyID         string
	PublicKeyB64  string
	TTL           string
	Upgrade       bool
	ensure        bool
}

type initDeployment struct {
	binary      string
	destination string
	script      string
}

// FileSHA256 computes lowercase hex SHA-256 of a local file.
func FileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// BuildInitCommands produces the scp + atomic root-verified install --up commands.
func BuildInitCommands(opts InitCommandOptions) (string, string, error) {
	deploy, err := prepareInitDeployment(opts)
	if err != nil {
		return "", "", err
	}
	copyCommand := fmt.Sprintf("scp -- %s %s", shellSingleQuote(deploy.binary), shellSingleQuote(deploy.destination))
	// Keep the generated command readable. The normal setup path wraps the same
	// script for transport through non-POSIX login shells.
	remoteCommand := "/bin/sh -c " + shellSingleQuote(deploy.script)
	installCommand := fmt.Sprintf("ssh -t -- %s %s", shellSingleQuote(opts.Host), shellSingleQuote(remoteCommand))
	return copyCommand, installCommand, nil
}

func checkSetupHost(host string) error {
	if host == "" || strings.HasPrefix(host, "-") || strings.ContainsAny(host, " \t\r\n/\\") {
		return fmt.Errorf("invalid SSH destination %q", host)
	}
	return nil
}

func prepareInitDeployment(opts InitCommandOptions) (initDeployment, error) {
	if err := checkSetupHost(opts.Host); err != nil {
		return initDeployment{}, err
	}
	if opts.ServerBinPath == "" || opts.PublicKeyB64 == "" {
		return initDeployment{}, fmt.Errorf("server binary and client public key are required")
	}
	if opts.ServerID == "" {
		opts.ServerID = opts.Host
	}
	if opts.KeyID == "" {
		opts.KeyID = "default"
	}
	if opts.TTL == "" {
		opts.TTL = "4h"
	}
	binary, err := filepath.Abs(opts.ServerBinPath)
	if err != nil {
		return initDeployment{}, err
	}
	sum, err := FileSHA256(binary)
	if err != nil {
		return initDeployment{}, fmt.Errorf("hash %s: %w", binary, err)
	}

	staging := "/tmp/sudo-helper-server-" + rand.Text() + ".staging"

	ensureFlag := ""
	if opts.ensure {
		ensureFlag = " --ensure"
	}

	// Execute the verified upload from a root-only directory. The new installer
	// holds the lifecycle lock before it stops or replaces an installed server.
	inner := fmt.Sprintf(`set -eu
if [ ! -d /opt ]; then
    install -d -o root -g root -m 0755 /opt
fi
staging_dir=$(mktemp -d /opt/.sudo-helper-deploy.XXXXXX)
trap 'rm -f "$staging_dir/server"; rmdir "$staging_dir"' EXIT
trap 'exit 1' HUP INT TERM
install -o root -g root -m 0700 %s "$staging_dir/server"
printf '%%s  %%s\n' %s "$staging_dir/server" | sha256sum -c -
"$staging_dir/server" install --user "${SUDO_USER:-}" --server-id %s --key-id %s --pubkey %s --up --ttl %s%s`,
		shellSingleQuote(staging),
		shellSingleQuote(sum),
		shellSingleQuote(opts.ServerID),
		shellSingleQuote(opts.KeyID),
		shellSingleQuote(opts.PublicKeyB64),
		shellSingleQuote(opts.TTL),
		ensureFlag,
	)

	remoteScript := "trap " + shellSingleQuote("rm -f "+shellSingleQuote(staging)) + " EXIT\n" +
		"trap 'exit 1' HUP INT TERM\n" +
		"sudo /bin/sh -c " + shellSingleQuote(inner)
	return initDeployment{
		binary:      binary,
		destination: opts.Host + ":" + staging,
		script:      remoteScript,
	}, nil
}

// Deploy uploads the selected server and hands the sudo prompt directly to the operator's terminal.
func Deploy(ctx context.Context, opts InitCommandOptions) error {
	opts.ensure = !opts.Upgrade
	deploy, err := prepareInitDeployment(opts)
	if err != nil {
		return err
	}

	fmt.Fprintf(os.Stderr, "Uploading the server binary to %s…\n", opts.Host)
	upload := exec.CommandContext(ctx, "scp", "--", deploy.binary, deploy.destination)
	upload.Stdin, upload.Stdout, upload.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := upload.Run(); err != nil {
		return fmt.Errorf("upload server binary: %w", err)
	}

	fmt.Fprintln(os.Stderr, "Enter the remote sudo password in this terminal when prompted.")
	install := exec.CommandContext(ctx, "ssh", "-t", "--", opts.Host, portableRemoteScript(deploy.script))
	install.Stdin, install.Stdout, install.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := install.Run(); err != nil {
		return fmt.Errorf("install and start server: %w", err)
	}
	return nil
}

// Installation describes the remote server without making privileged changes.
type Installation struct {
	Platform      string
	Installed     bool
	Running       bool
	ServerVersion string
	ServerSHA256  string
	Clients       map[string]installedClient
}

type installedClient struct {
	PublicKeyB64 string `json:"public_key_b64"`
}

// ProbeInstallation distinguishes an uninstalled server from a stopped or running one.
func ProbeInstallation(ctx context.Context, host string) (Installation, error) {
	var state Installation
	if err := checkSetupHost(host); err != nil {
		return state, err
	}
	const probeScript = `printf 'sudo-helper-platform %s %s\n' "$(uname -s)" "$(uname -m)"
bin=/opt/sudo-helper/bin/sudo-helper-server
config=/opt/sudo-helper/etc/config.json
manifest=/opt/sudo-helper/etc/manifest.json
if [ -x "$bin" ] && [ -r "$config" ] && [ -r "$manifest" ]; then
    if "$bin" status >/dev/null 2>&1; then
        printf 'sudo-helper-state running\n'
    else
        printf 'sudo-helper-state stopped\n'
    fi
elif [ -e "$bin" ] || [ -e "$config" ] || [ -e "$manifest" ]; then
    printf 'sudo-helper-state incomplete\n'
else
    printf 'sudo-helper-state missing\n'
fi
if [ -x "$bin" ]; then
    ver=$("$bin" version 2>/dev/null | head -n 1 || true)
    printf 'sudo-helper-version %s\n' "$ver"
    if command -v sha256sum >/dev/null 2>&1; then
        sum=$(sha256sum "$bin" 2>/dev/null | awk '{print $1}' || true)
        printf 'sudo-helper-sha256 %s\n' "$sum"
    fi
fi
if [ -e "$config" ]; then
    printf 'sudo-helper-config\n'
    cat "$config"
fi`
	probe := exec.CommandContext(ctx, "ssh", "-T", "-o", "ConnectTimeout=10", "--", host,
		portableRemoteScript(probeScript))
	probe.Stderr = os.Stderr
	out, err := probe.Output()
	if err != nil {
		return state, fmt.Errorf("query remote installation: %w", err)
	}

	return parseProbeOutput(out)
}

func parseProbeOutput(out []byte) (Installation, error) {
	var state Installation
	report, config, _ := strings.Cut(string(out), "\nsudo-helper-config\n")
	var status string
	for _, line := range strings.Split(report, "\n") {
		if value, ok := strings.CutPrefix(line, "sudo-helper-platform "); ok {
			state.Platform = strings.TrimSpace(value)
		}
		if value, ok := strings.CutPrefix(line, "sudo-helper-state "); ok {
			status = strings.TrimSpace(value)
		}
		if value, ok := strings.CutPrefix(line, "sudo-helper-version "); ok {
			ver := strings.TrimSpace(value)
			ver = strings.TrimPrefix(ver, "sudo-helper-server ")
			state.ServerVersion = strings.TrimSpace(ver)
		}
		if value, ok := strings.CutPrefix(line, "sudo-helper-sha256 "); ok {
			state.ServerSHA256 = strings.ToLower(strings.TrimSpace(value))
		}
	}
	switch status {
	case "missing":
		return state, nil
	case "running", "stopped":
		state.Installed = true
		state.Running = status == "running"
	case "incomplete":
		// A verified installer can finish publishing the missing files.
	default:
		return state, fmt.Errorf("remote did not return an installation status")
	}

	if config == "" && !state.Installed {
		return state, nil
	}
	var registration struct {
		Clients map[string]installedClient `json:"clients"`
	}
	if err := json.Unmarshal([]byte(config), &registration); err != nil {
		return state, fmt.Errorf("read remote client registration: %w", err)
	}
	state.Clients = registration.Clients
	return state, nil
}

// NeedsServerUpgrade reports whether an installed remote server binary differs from the local build.
func NeedsServerUpgrade(state Installation, clientVersion, localServerSHA256 string) bool {
	if !state.Installed {
		return false
	}
	if state.ServerVersion == "" || state.ServerVersion != clientVersion {
		return true
	}
	if localServerSHA256 != "" && state.ServerSHA256 != "" && !strings.EqualFold(state.ServerSHA256, localServerSHA256) {
		return true
	}
	return false
}

// Keep the command sent through the login shell on a single line. In
// particular, tcsh rejects literal line breaks inside a quoted argument.
func portableRemoteScript(script string) string {
	const interpreter = `script=$(printf %s "$1" | base64 -d) || exit 1; exec /bin/sh -c "$script"`
	encoded := base64.StdEncoding.EncodeToString([]byte(script))
	return "/bin/sh -c " + shellSingleQuote(interpreter) + " sh " + encoded
}

// BundledServerBinary selects the packaged binary for a detected Linux platform.
func BundledServerBinary(platform string) (string, error) {
	var filename string
	switch platform {
	case "Linux x86_64", "Linux amd64":
		filename = "sudo-helper-server-linux-amd64"
	case "Linux aarch64", "Linux arm64":
		filename = "sudo-helper-server-linux-arm64"
	default:
		return "", fmt.Errorf("unsupported remote platform %q (need Linux amd64 or arm64)", platform)
	}
	exe, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("locate bundled binaries: %w", err)
	}
	binary := filepath.Join(filepath.Dir(exe), filename)
	info, err := os.Stat(binary)
	if err != nil {
		return "", fmt.Errorf("locate bundled server binary: %w", err)
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("bundled server binary is not a regular file: %s", binary)
	}
	return binary, nil
}

// StartInstalled starts an existing installation through the user's SSH terminal.
func StartInstalled(ctx context.Context, host string, ttl time.Duration) error {
	if err := checkSetupHost(host); err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, "ssh", "-t", "--", host,
		"sudo "+DefaultRemoteServerBin+" up --ttl "+shellSingleQuote(ttl.String()))
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("start installed server: %w", err)
	}
	return nil
}

func shellSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
