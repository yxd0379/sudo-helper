# sudo-helper Setup Guide

## Install the local Skill

Choose the prebuilt Skill archive for the computer running the agent. Extract it into the agent's Skill directory. The archive has a top-level `sudo-helper/` folder.

```sh
mkdir -p "$HOME/.agents/skills"
tar -xzf sudo-helper-skill-darwin-arm64.tar.gz -C "$HOME/.agents/skills"
```

Use your agent's configured Skill directory in place of `~/.agents/skills/` when it differs.

For a source checkout, run `make build-skill && make install-skill`. Building requires Go 1.24 or later. On macOS it also requires the Xcode command-line tools. To build a release archive for the local platform, run `make package-skill`.

On Windows, build `sudo-helper.exe` and the Linux server binaries (`CGO_ENABLED=0`), then install the Skill with PowerShell:

```powershell
.\scripts\install-skill.ps1
```

## Install and start the remote server

Set `skill_dir` to the absolute installed Skill folder and `ssh_host` to the target SSH alias. Give the user this command with both values substituted so they can paste it into their local terminal.

```sh
"$skill_dir/bin/sudo-helper" setup "$ssh_host"
```

On first use, `setup` detects the remote Linux architecture, creates a local signing key if needed, uploads the matching server binary, and registers the public key. Enter your remote sudo password when SSH prompts. The daemon starts for four hours by default.

Run the same command after expiry, reboot, or an interrupted first install. It completes missing files and reuses the registered key and configuration when present. A running daemon is reused and keeps its original expiry. If the current key differs from the registered one, `setup` stops and leaves the registration in place.

Run `sudo-helper setup --help` with the installed CLI for options such as `--ttl` or `--key-id`. To inspect the deployment script, use `sudo-helper init-command` with an existing key and server binary.

## Desktop approval

The CLI launches its approval helper on the machine running the client. On macOS, the helper shows the request in an AppKit window, then asks for Touch ID or macOS owner authentication. The Keychain may prompt for access to `com.sudohelper.keywrap` the first time a particular helper build uses it. Choosing Always Allow authorizes that Keychain access. Each remote command still requires its own approval. Command runners that are sandboxed or headless may need their standard graphical access permission. From an interactive terminal on the laptop, run the command normally.

On Windows, local approval mode is stored in `%APPDATA%\sudo-helper\config.json` (`windows.approval_mode`):

- `"uac"` (default for new keys): each approval triggers a single native Windows UAC (`runas`) prompt whose command line includes a digest-bound command preview, unlocking the admin-only DPAPI wrapping key stored under `%ProgramData%\sudo-helper\keys` with no passphrase required. Run from a standard (non-elevated) terminal so Windows presents the UAC consent screen; if the shell is already elevated, the CLI falls back to an explicit confirmation dialog so commands are never approved silently.
- `"passphrase"`: each approval opens the native Windows Security (`CredUI`) dialog showing the command review and prompting for the key passphrase.

Inspect or switch modes at any time without changing the ECDSA public key or remote server registration:

```powershell
sudo-helper.exe config show
sudo-helper.exe config set windows.approval_mode uac
sudo-helper.exe config set windows.approval_mode passphrase
```

If a Windows agent runner executes inside an isolated desktop session where local windows cannot reach the user's interactive desktop, run the CLI directly from your own terminal.

In managed Codex on macOS, use `exec_command` with `sandbox_permissions: "require_escalated"` for the `run` call when available. Explain that this is for the local review window and Touch ID. Keep the same background command session while the user responds. If the runner cannot open a desktop window, let the user invoke the CLI from their own terminal.

The CLI reports when it is connecting, waiting for local approval, and sending the approved command. If approval times out, the CLI stops before sending the command.

## Use the CLI directly

```sh
"$skill_dir/bin/sudo-helper" run "$ssh_host" -- /usr/bin/id -u
"$skill_dir/bin/sudo-helper" status "$ssh_host"
```

Commands start in the remote filesystem root (`/`) by default. Place `--cwd /absolute/path` before the SSH alias to use a different working directory.

Place `--stdin` before the SSH alias to pass input to the command.

```sh
printf 'hello\n' | "$skill_dir/bin/sudo-helper" run --stdin "$ssh_host" -- /usr/bin/sha256sum
```

## Uninstall the remote server

```sh
ssh -t "$ssh_host" 'sudo /opt/sudo-helper/bin/sudo-helper-server uninstall'
```

Uninstall waits for the daemon to stop and removes the managed files. It validates `/opt/sudo-helper/etc/manifest.json` when present. For an incomplete installation without a manifest, it uses the fixed set of installer-owned paths. Add `--keep-logs` to the remote `uninstall` command to retain the audit log.

Use `down` to stop the daemon and keep the installation.

```sh
ssh -t "$ssh_host" 'sudo /opt/sudo-helper/bin/sudo-helper-server down'
```
