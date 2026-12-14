# `sudo-helper` Windows 客户端使用与设计指南

> **让 AI Agent 安全调用远程 Linux `sudo`：零外部依赖的 Windows 原生客户端，通过一份极简配置，在“无密码单次 UAC 弹窗”与“有密码更安全防护”之间自由切换。**

---

## 1. 背景与设计动机

当开发者在 Windows 上使用 AI 编程助手（Claude Code、Codex、Antigravity 等）排查或运维远程 Linux 服务器时，往往面临一个经典矛盾：

- **直接交出密码或配置 `NOPASSWD`**：Agent 可以在无人察觉的情况下执行任意高危 `root` 命令，失去最后一道人工防线；
- **每次手动启动脚本弹窗并输入复杂口令**：在高频开发调试时体验割裂，且普通桌面弹窗缺乏与操作系统的权限边界隔离。

`sudo-helper` 的 Windows 客户端基于**纯 Go 标准库**（`CGO_ENABLED=0`、无第三方依赖、单文件 `sudo-helper.exe`）实现，直接对接 Windows 原生安全能力（**UAC**、**DPAPI**、**NTFS 受保护 ACL**、**Windows 安全中心 `CredUI`**），把选择权交给用户：

- 日常高频运维，选 **无密码模式（`uac`）**：只弹一次系统原生 UAC 窗口，点“是”即可完成签名执行；
- 核心生产环境，选 **有密码模式（`passphrase`）**：每次在 Windows 安全中心核对命令并输入本地私钥口令，提供更强的安全隔离。

两种模式统一由 `%APPDATA%\sudo-helper\config.json` 管理，支持**一键双向切换**，过程中自动在本地重新封装私钥，**ECDSA 公钥与远程服务器配对信息完全不变**。

---

## 2. 两种审批模式对比：如何选择？

| 对比维度 | 模式一：`uac`（无密码 · 仅单次弹窗，默认） | 模式二：`passphrase`（有密码 · 更高安全） |
| :--- | :--- | :--- |
| **审批交互** | 仅弹出 **1 次 Windows 原生 UAC 弹窗**，点击“是”即通过，无需敲密码 | 弹出 **Windows 安全中心 (`CredUI`)** 窗口，核对目标与命令后输入口令 |
| **密钥保护方式** | 随机 32 字节封装密钥经本机 **DPAPI** 加密，存放在 `%ProgramData%\sudo-helper\keys\<key>.wrap`，ACL 仅允许 `SYSTEM` 与 `Administrators` 访问 | 不保存任何可自动解包的封装密钥；私钥仅由用户口令经 PBKDF2-SHA256（60 万次）+ AES-256-GCM 加密 |
| **核心安全边界** | **操作系统提权边界**：普通权限的终端或 AI Agent 无法读取 `.wrap` 文件，必须经过 UAC 安全桌面人工放行 | **记忆知识边界**：即使当前终端已被提权为管理员或电脑短时离开视线，没有口令仍无法解密签名 |
| **适用场景** | 本地开发机、测试/实验服务器，追求流畅的一键审批体验 | 生产核心节点、多人共用主机，或需要每次二次确认并输入口令的高敏场景 |

---

## 3. 核心流程详解

无论使用哪种模式，客户端与远端 Linux 服务端之间的密码学协议保持一致：每次执行都会先向服务端申请一个**32 字节一次性随机数（`nonce`）与 60 秒挑战（`challenge`）**，并将 `{ server_id, key_id, nonce, expires_at, program, args, cwd, stdin_sha256 }` 规范化后再做 ECDSA P-256 签名，杜绝重放与参数篡改。

### 3.1 模式一：无密码单次 UAC 流程（`windows.approval_mode = "uac"`）

适合追求便捷与顺滑体验的场景：整个审批过程**无需输入密码，只弹一次原生 UAC 窗口**。

```mermaid
sequenceDiagram
    autonumber
    actor User as 用户
    participant Agent as AI Agent / 普通终端
    participant CLI as sudo-helper.exe (普通权限)
    participant UAC as Windows UAC (安全桌面)
    participant Helper as 提权子进程 (__win-uac)
    participant Server as Linux sudo-helper-server

    Agent->>CLI: run my-server -- /usr/bin/id
    CLI->>Server: hello { key_id, program, args, cwd, stdin_sha256 }
    Server-->>CLI: challenge { server_id, nonce, expires_at }

    CLI->>UAC: ShellExecuteExW("runas")<br/>附带 --preview 与 --sha256
    UAC->>User: 弹出系统原生 UAC 审批窗口
    User->>UAC: 点击「是」（展开详细信息可核对命令）
    UAC->>Helper: 启动高完整性提权进程

    Helper->>Helper: 校验提权令牌 & SHA-256 摘要 & 预览一致
    Helper->>Helper: 拒绝符号链接，DPAPI 解包 .wrap，签名并擦除内存
    Helper-->>CLI: 返回 ECDSA 签名
    CLI->>CLI: 使用本地公钥验签
    CLI->>Server: exec { signature, stdin_b64 }
    Server-->>Agent: 返回 root 执行输出与退出码
```

<p align="center">
  <img src="windows-uac.png" alt="Windows UAC 审批弹窗" width="420">
</p>

**关键安全设计说明：**
1. **防普通进程绕过**：`.wrap` 文件位于 `%ProgramData%\sudo-helper\keys\`，创建时即写入受保护的 NTFS DACL `D:P(A;;FA;;;SY)(A;;FA;;;BA)`，普通权限下的 AI Agent 根本无法读取该文件。
2. **命令行防掉包绑定**：发起 UAC 时会将请求文件的 `--sha256` 以及 `--preview "my-server: /usr/bin/id"` 写入不可变的 UAC 命令行参数；用户在 UAC 中展开 **“显示更多详细信息”** 即可看到目标主机和命令，提权子进程会严格核对摘要与预览完全一致后才签名。
3. **管理员终端兜底防静默执行**：如果你是在**管理员 PowerShell** 中执行命令，Windows 会自动跳过 UAC 弹窗；此时客户端会自动切换为一次高完整性确认框（默认按钮为“否”），确保任何情况下都不会在无确认时静默执行远程 `root` 命令。

---

### 3.2 模式二：有密码更安全流程（`windows.approval_mode = "passphrase"`）

适合高敏服务器与更高安全诉求的场景：不存储 `.wrap` 封装文件，每次执行都在 **Windows 安全中心** 界面审阅命令并输入口令后才解锁私钥。

```mermaid
sequenceDiagram
    autonumber
    actor User as 用户
    participant Agent as AI Agent / 终端
    participant CLI as sudo-helper.exe
    participant CredUI as Windows 安全中心 (CredUI)
    participant Server as Linux sudo-helper-server

    Agent->>CLI: run my-server -- /usr/bin/id
    CLI->>Server: hello { key_id, program, args, cwd, stdin_sha256 }
    Server-->>CLI: challenge { server_id, nonce, expires_at }

    CLI->>CredUI: CredUIPromptForWindowsCredentialsW<br/>展示 Host / Key ID / Cwd / Command / Stdin 预览
    CredUI->>User: 弹出原生 Windows 安全中心窗口
    User->>CredUI: 核对命令内容并输入密钥口令
    CredUI-->>CLI: 返回口令（不经 stdin，Agent 无法注入）

    CLI->>CLI: PBKDF2 + AES-256-GCM 解密 .enc 私钥并签名
    CLI->>CLI: 立即清零口令缓冲区与私钥内存
    CLI->>Server: exec { signature, stdin_b64 }
    Server-->>Agent: 返回 root 执行输出与退出码
```

<p align="center">
  <img src="windows-passphrase.png" alt="Windows 安全中心口令弹窗" width="420">
</p>

**关键安全设计说明：**
1. **严格带外输入（Out-of-Band）**：口令通过系统 `CredUI` 窗口采集，永远不读取 `stdin`，Agent 无法通过管道自动灌入密码。
2. **完整所见即所签（WYSIWYS）**：弹窗正文直接展示目标主机、工作目录、完整命令及 `stdin` 摘要预览；点“取消”直接中止并返回退出码 `130`。
3. **内存及时清零**：无论是原生 `CredUI` 分配的认证缓冲还是解包出的 UTF-16 口令与 ECDSA 私钥，签名完成后立即覆写清零并释放。

---

## 4. 快速上手教程（PowerShell）

### 前置条件
- Windows 10 / 11（系统内置 OpenSSH `ssh` / `scp`）；
- 已在 `%USERPROFILE%\.ssh\config` 中配置好目标 Linux 服务器的 SSH 别名（下文统一以 `my-server` 为例）。

### 第一步：安装 Skill 与二进制

在仓库根目录执行 PowerShell 安装脚本（需提前备好 `dist\sudo-helper.exe` 以及两个 Linux 服务端二进制）：

```powershell
.\scripts\install-skill.ps1
```

默认会原子安装到 `%USERPROFILE%\.agents\skills\sudo-helper\`。下文以 `$cli` 指代 `sudo-helper.exe` 路径：

```powershell
$cli = "$HOME\.agents\skills\sudo-helper\bin\sudo-helper.exe"
```

### 第二步：首次配对并启动远端服务端

打开一个**普通（非管理员）PowerShell** 窗口执行：

```powershell
& $cli setup -- my-server
& $cli status my-server
```

- 首次运行会自动生成本地 ECDSA P-256 密钥（默认采用 `uac` 模式），上传对应架构的 Linux 服务端并提示你输入一次远程 `sudo` 密码；
- 看到 `running: server_id=my-server ...` 即表示临时守护进程已就绪（默认 4 小时过期、空闲 1 小时自动退出）。

### 第三步：通过 `config` 查看与切换模式

客户端配置文件固定存放在 `%APPDATA%\sudo-helper\config.json`，结构极简：

```json
{
  "windows": {
    "approval_mode": "uac"
  }
}
```

使用内置 `config` 子命令即可查看或一键切换模式：

```powershell
# 查看配置文件路径与当前生效模式
& $cli config show

# 切换为「无密码 · 单次 UAC 弹窗」模式
& $cli config set windows.approval_mode uac

# 切换为「有密码 · Windows 安全中心口令」模式
& $cli config set windows.approval_mode passphrase
```

> **无缝迁移机制**：
> - 从 `passphrase` 切到 `uac`：输入一次旧口令，随后通过一次 UAC 将随机封装密钥写入 `%ProgramData%\sudo-helper\keys\default.wrap`；
> - 从 `uac` 切到 `passphrase`：在 Windows 安全中心设置新口令，随后通过一次 UAC 解包重新加密并自动删除 `.wrap`；
> - 两种方向都**保持 ECDSA 公钥完全不变**，无需重新配置远程服务器。

### 第四步：执行远程特权命令验证

```powershell
# 1. 基础特权验证（返回 uid=0(root)）
& $cli run my-server -- /usr/bin/id

# 2. 携带标准输入验证（自动将 stdin SHA-256 绑定进签名）
"hello`n" | & $cli run --stdin my-server -- /usr/bin/sha256sum
```

---

## 5. 常见问题与使用建议

- **为什么在管理员 PowerShell 里没有看到 UAC 蓝黄盾弹窗？**
  Windows 对已经具备管理员权限的进程调用 `runas` 时会直接放行而不弹 UAC。为了防止静默执行，客户端会自动降级为一次高完整性确认弹窗。日常使用时请从**普通（非管理员）终端**调用，即可体验标准 UAC 审批。
- **在隔离桌面沙盒的 AI Agent 里调用没有弹窗怎么办？**
  如果某些 Agent 的命令执行器运行在隔离的 Windows 桌面会话（非交互桌面）中，本地桌面窗口无法跨越会话边界显示。此时直接按 Agent 提示在你的本地 PowerShell 中执行该命令即可。
- **如果我有多把密钥怎么办？**
  `config show` 与 `config set` 均支持 `--key-id <name>` 参数（默认为 `default`），可针对指定密钥单独查看或迁移。
