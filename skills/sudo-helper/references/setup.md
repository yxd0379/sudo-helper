# sudo-helper Setup Guide

## Install the local Skill

Choose the prebuilt Skill archive for the computer running the agent. Extract it into the agent's Skill directory. The archive has a top-level `sudo-helper/` folder.

```sh
mkdir -p "$HOME/.agents/skills"
tar -xzf sudo-helper-skill-darwin-arm64.tar.gz -C "$HOME/.agents/skills"
```

Use your agent's configured Skill directory in place of `~/.agents/skills/` when it differs.

For a source checkout, run `make build-skill && make install-skill`. Building requires Go 1.24 or later. On macOS it also requires the Xcode command-line tools. To build a release archive for the local platform, run `make package-skill`.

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

## Upgrade and release deployment

When updating `sudo-helper` locally—either by extracting a newer release archive into `~/.agents/skills/` or running `make build-skill && make install-skill` from a source checkout—re-run `setup` from your laptop terminal:

```sh
"$skill_dir/bin/sudo-helper" setup "$ssh_host"
```

`setup` checks the remote `/opt/sudo-helper/bin/sudo-helper-server` version and SHA-256 against the bundled server binary. When the remote binary is outdated or unversioned (and your registered key matches), `setup` automatically uploads the new server binary, stops the old daemon, preserves existing `clients` and `policy` in `config.json`, replaces the server binary, and starts the updated daemon.

To verify the versions after upgrading:

```sh
"$skill_dir/bin/sudo-helper" version
"$skill_dir/bin/sudo-helper" status "$ssh_host"
```

For packaging a release archive locally, run `make test && make package-skill` (builds `dist/sudo-helper-skill-<platform>-<arch>.tar.gz`).

## Troubleshooting stale installation locks (pre-v0.1.1 upgrades)

Servers older than the FD-leak fix (for example `v0.1.0`) did not set `FD_CLOEXEC` on the inherited `daemon-lock` descriptor (FD 4). If a backgrounded child process (such as `bindfs`) was started by that older server and the host has **not** rebooted since, `setup`, `up`, and `uninstall` will fail with:

```text
resource temporarily unavailable
```

To clear the stale lock on that remote host before running `setup`:

1. Inspect which process still holds `/opt/sudo-helper`:
   ```sh
   sudo lsof /opt/sudo-helper
   ```
2. Either stop/unmount the listed holder (for example `sudo umount <mountpoint>` for `bindfs`) and run `sudo /opt/sudo-helper/bin/sudo-helper-server uninstall`, **or** move the locked directory aside so `setup` can create a fresh inode:
   ```sh
   sudo mv /opt/sudo-helper /opt/sudo-helper.locked.bak
   ```
   (If you moved the directory aside, remove `/opt/sudo-helper.locked.bak` after the holder exits or the host reboots.)
3. Re-run `"$skill_dir/bin/sudo-helper" setup "$ssh_host"` from your laptop. Once upgraded, `RunDaemon` marks inherited descriptors `FD_CLOEXEC` so child processes no longer retain the installation lock.

## Uninstall the remote server

```sh
ssh -t "$ssh_host" 'sudo /opt/sudo-helper/bin/sudo-helper-server uninstall'
```

Uninstall waits for the daemon to stop and removes the managed files. It validates `/opt/sudo-helper/etc/manifest.json` when present. For an incomplete installation without a manifest, it uses the fixed set of installer-owned paths. Add `--keep-logs` to the remote `uninstall` command to retain the audit log.

Use `down` to stop the daemon and keep the installation.

```sh
ssh -t "$ssh_host" 'sudo /opt/sudo-helper/bin/sudo-helper-server down'
```
