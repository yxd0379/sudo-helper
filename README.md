# sudo-helper

**Approve remote `sudo` commands from your laptop without giving your agent a sudo password.**

<p>
  <a href="go.mod"><img src="https://img.shields.io/badge/Go-1.24%2B-00ADD8?style=flat-square&logo=go&logoColor=white" height="20" alt="Go 1.24+"></a>
  <a href="go.mod"><img src="https://img.shields.io/badge/Dependencies-stdlib%20only-2EA44F?style=flat-square" height="20" alt="Zero Dependencies"></a>
  <a href="#how-security-guarantees-work"><img src="https://img.shields.io/badge/Client-macOS%20%7C%20Linux%20%7C%20Windows-555555?style=flat-square" height="20" alt="Client Platforms"></a>
  <a href="#quick-start"><img src="https://img.shields.io/badge/Server-Linux%20x86__64%20%7C%20arm64-FCC624?style=flat-square&logo=linux&logoColor=black" height="20" alt="Server Platform"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue?style=flat-square" height="20" alt="License: MIT"></a>
</p>

`sudo-helper` lets AI coding agents (Claude Code, Codex, Antigravity, etc.) request privileged commands on remote Linux servers over SSH. Every execution requires out-of-band human review and cryptographic approval on your own device before the remote server runs anything.

[Architecture](#architecture) · [Quick Start](#quick-start) · [Protocol](#protocol--execution-sequence) · [Security](#how-security-guarantees-work) · [Setup Guide](skills/sudo-helper/references/setup.md) · [Windows 中文指南](docs/windows-guide.md)

---

## Why `sudo-helper`?

| Approach | Agent never handles sudo password | No `sudoers` / PAM edits | No permanent daemon | Per-command approval (WYSIWYS) | Cross-platform |
| :--- | :---: | :---: | :---: | :---: | :---: |
| Give the agent the sudo password | ❌ | ✅ | ✅ | ⚠️ Wrapper only | ⚠️ |
| `NOPASSWD` in `/etc/sudoers` | ✅ | ❌ | ✅ | ❌ | ✅ |
| `Secretive` + `pam-ssh-agent` | ✅ | ❌ (PAM `.so`) | ✅ | ❌ (generic SSH auth) | ❌ (macOS only) |
| **`sudo-helper`** | ✅ | ✅ | ✅ (`--ttl`) | ✅ | ✅ (macOS / Linux / Win) |

---

## Quick Start

Use macOS, Linux, or Windows and an SSH alias for a Linux host where you have sudo access.

1. **Install the prebuilt Skill.** Download the archive for your laptop from the [latest release](https://github.com/yxd0379/sudo-helper/releases/latest). This example uses Apple silicon. Run these commands from the folder containing the download.

   ```sh
   mkdir -p "$HOME/.agents/skills"
   tar -xzf sudo-helper-skill-darwin-arm64.tar.gz -C "$HOME/.agents/skills"
   ```

   The archive includes the Skill, local CLI, and binaries for both supported Linux server architectures. [Other Skill directories and source builds](skills/sudo-helper/references/setup.md#install-the-local-skill)

2. **Set up the remote host.** Substitute your SSH alias and run this in your own local terminal:

   ```sh
   "$HOME/.agents/skills/sudo-helper/bin/sudo-helper" setup my-server
   ```

   One command installs or repairs the server, starts a stopped server, or reports that it is already running. If the remote `sudo` prompt appears, enter the server password in this terminal. Run the same command after a reboot or when the session expires.

## Usage

Ask your coding agent to run a privileged command on the SSH host—for example:

> “Use `sudo-helper` on `my-server` to run `/usr/bin/id -u`.”

Inspect the exact command, host, working directory, and optional `stdin` preview in the local prompt. Approve each request with Touch ID or your platform's local authentication. When macOS first asks to let `sudo-helper-touchid` access its login Keychain item, it is asking for permission to unlock the local signing key. [Desktop approval and CLI examples](skills/sudo-helper/references/setup.md#desktop-approval)

<p>
  <img src="docs/macos-command-review.png" width="530" alt="sudo-helper reviewing the remote host and command before approval">
  <img src="docs/macos-touch-id-prompt.png" width="269" alt="macOS Touch ID prompt for the reviewed sudo-helper command">
</p>

### Windows Approval Modes

On Windows, `sudo-helper.exe` is a zero-dependency native binary (`CGO_ENABLED=0`) offering two configurable modes in `%APPDATA%\sudo-helper\config.json` (`windows.approval_mode`) — switchable at any time without changing your ECDSA public key or remote server registration ([中文详细教程与原理解析](docs/windows-guide.md)):

| Mode | Experience | Security Boundary |
| :--- | :--- | :--- |
| **`uac`** *(default)* | **No passphrase** — a single native Windows UAC prompt per command | Wrapping key is DPAPI-encrypted under `%ProgramData%\sudo-helper\keys` with an admin-only DACL; non-elevated agents cannot read it without UAC |
| **`passphrase`** | **Passphrase required** — native Windows Security (`CredUI`) dialog with full command & `stdin` preview | Stronger defense: no auto-unwrapped key on disk; private key only unlocks with your passphrase (PBKDF2 + AES-256-GCM) |

```powershell
sudo-helper.exe config show
sudo-helper.exe config set windows.approval_mode uac         # no passphrase, single UAC prompt
sudo-helper.exe config set windows.approval_mode passphrase  # passphrase required, higher security
```

<p>
  <img src="docs/windows-uac.png" width="380" alt="Windows UAC approval prompt (no passphrase mode)">
  <img src="docs/windows-passphrase.png" width="380" alt="Windows Security CredUI prompt (passphrase mode)">
</p>

---

## Architecture

![sudo-helper Architecture](docs/architecture.svg)

---

## Protocol & Execution Sequence

Every remote execution goes through a **Challenge-Response** handshake bound to the exact command vector (`program`, `args`, `cwd`, `stdin_sha256`), target `server_id`, and a 32-byte single-use `nonce`:

```mermaid
sequenceDiagram
    autonumber
    actor Human
    participant Agent
    participant CLI as sudo-helper
    participant Prompt as Auth Prompt
    participant Bridge as connect Process
    participant Server as server daemon

    Note over Human,Server: Phase 0 — Human activates temporary session (types sudo once)
    Human->>CLI: sudo-helper setup host
    CLI->>Server: Install if missing and ensure the daemon is running
    Server-->>Human: Listening on /run/sudo-helper/server.sock

    Note over Agent,Server: Phase 1 — Request & single-use challenge
    Agent->>CLI: sudo-helper run host -- /usr/bin/systemctl restart nginx
    CLI->>Bridge: ssh -T host ".../sudo-helper-server connect"
    CLI->>Server: hello { key_id, program, args, cwd, stdin_sha256 }
    Server->>Server: Validate key_id & policy
    Server-->>CLI: challenge { server_id, nonce, expires_at }

    Note over CLI,Prompt: Phase 2 — Out-of-band approval (WYSIWYS)
    CLI->>Prompt: Canonical SignPayload
    Prompt->>Human: Show host, cwd, command & stdin preview
    Human->>Prompt: Touch ID / Passphrase
    Prompt-->>CLI: ECDSA P-256 signature

    Note over CLI,Server: Phase 3 — Verify & execute
    CLI->>Server: exec { signature, stdin_b64 }
    Server->>Server: Verify stdin_sha256, consume nonce, verify ECDSA
    Server->>Server: execve(program, argv) + log to audit.log
    Server-->>CLI: stdout / stderr chunks + exit code
    CLI-->>Agent: Output & exit code
```

---

## How Security Guarantees Work

1. **sudo authentication stays with the operator.** Enter the server password in your own terminal when remote `sudo` requests it. The encrypted SSH connection carries your input to that server. Daily command approval uses the local signing key.
2. **Temporary daemon.** Setup installs only the files needed to manage the session. When `--ttl` (default `4h`) or `--idle` (default `1h`) expires, or when you run `down`, the daemon exits and removes its socket. Approved commands run as root and can make lasting changes.
3. **Anti-TOCTOU Root Installation**: On first setup, the installer copies the upload into a root-owned staging directory, verifies its SHA-256 checksum, then installs and starts the server. Normal SSH users and remote agents cannot replace or modify `/opt/sudo-helper/bin/sudo-helper-server` or `/opt/sudo-helper/etc/config.json`.
4. **Out-of-Band Human Approval**: Approvals never read from `stdin`, preventing an agent from piping `yes` or a passphrase into the CLI.
   - **macOS**: The hardened native helper shows the host, working directory, command and input preview. After local authentication, it unlocks the key in its own process and returns the signature for the reviewed request.
   - **Linux**: Uses `pinentry`, `zenity`, `kdialog`, or direct `/dev/tty` fallback.
   - **Windows**: Configurable via `config.json` (`windows.approval_mode`): `"uac"` approves each command with a single native Windows UAC prompt unlocking an admin-only DPAPI-protected wrapping key (`%ProgramData%\sudo-helper\keys`), while `"passphrase"` prompts for the key passphrase via Windows Security (`CredUI`). Switch seamlessly with `sudo-helper.exe config set windows.approval_mode <uac|passphrase>`.
5. **What You See Is What You Sign (WYSIWYS)**: The signature covers `{ v, server_id, key_id, nonce, expires_at, program, args, cwd, stdin_sha256 }`. Changing a single argument, forwarding a signature to a different server, or replaying a captured message fails verification.
6. **No Shell Injection**: Remote execution calls `execve` directly with `program` + `argv[]` and a sanitized `PATH`—never `/bin/sh -c`.

---

## Repository Layout

```text
sudo-helper/
├── Makefile                        # Cross-compilation & native helper build
├── go.mod                          # Zero external dependencies (Go stdlib only)
├── pkg/
│   ├── protocol/                   # NDJSON messages & canonical signing payload
│   └── crypto/                     # ECDSA P-256 sign/verify & PBKDF2+AES-GCM keystore
├── cmd/
│   ├── sudo-helper-server/         # Linux server CLI (install/up/connect/status/down/uninstall)
│   └── sudo-helper/                # Cross-platform client CLI (setup/init-command/run/status)
├── internal/
│   ├── server/                     # Config, manifest, daemon, nonce pool, policy, execve, audit
│   └── client/                     # SSH bridge, bootstrap generator, OS out-of-band signers
├── native/darwin-touchid/          # Minimal Objective-C Touch ID + CommandReviewPanel helper
├── skills/sudo-helper/             # Agent Skill & setup reference
└── scripts/                        # Skill installer & local smoke test scripts
```

## License

[MIT](LICENSE)
