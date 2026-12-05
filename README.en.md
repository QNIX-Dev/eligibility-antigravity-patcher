<h1 align="center">🚀 agy-manager</h1>
<p align="center">
  <b>A lightweight, powerful environment manager for Antigravity developer tools (location restriction bypass on Windows, Linux & macOS — x64 and arm64; account profiles on Windows and macOS, IDE profiles on Linux; live quota monitoring on Windows)</b>
</p>

<p align="center">
  <a href="README.md">Русский</a> | <b>English</b>
</p>

<p align="center">
  <a href="https://microsoft.com/windows"><img src="https://img.shields.io/badge/OS-Windows-0078D6?style=flat-square&logo=data%3Aimage%2Fsvg%2Bxml%3Bbase64%2CPHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAyNCAyNCI%2BPHBhdGggZmlsbD0iI2ZmZiIgZD0iTTAgMGgxMXYxMUgwem0xMyAwaDExdjExSDEzek0wIDEzaDExdjExSDB6bTEzIDBoMTF2MTFIMTN6Ii8%2BPC9zdmc%2B" alt="OS - Windows"></a>
  <a href="https://www.linux.org"><img src="https://img.shields.io/badge/OS-Linux-FCC624?style=flat-square&logo=linux&logoColor=white" alt="OS - Linux"></a>
  <a href="https://www.apple.com/macos"><img src="https://img.shields.io/badge/OS-macOS-000000?style=flat-square&logo=apple&logoColor=white" alt="OS - macOS"></a>
  <a href="https://en.wikipedia.org/wiki/AArch64"><img src="https://img.shields.io/badge/Arch-x64_%7C_arm64-4B5563?style=flat-square" alt="Arch - x64 | arm64"></a>
  <a href="https://python.org"><img src="https://img.shields.io/badge/Python-3.8%2B-3776AB?style=flat-square&logo=python&logoColor=white" alt="Python - 3.8+"></a>
  <a href="https://github.com/QNIX-Dev/eligibility-antigravity-patcher"><img src="https://img.shields.io/badge/Core_Deps-None-brightgreen?style=flat-square" alt="Core Dependencies - None"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-yellow?style=flat-square" alt="License - MIT"></a>
</p>

---

## 📌 Table of Contents

- [✨ Features](#features)
- [🚀 Quick Start](#quick-start)
- [🔓 Location Restriction Bypass](#bypass)
- [👥 Account Profiles & Quota Monitoring](#accounts)
- [🔍 How it Works (Technical Details)](#details)
- [⚠️ Caveats & Warnings](#warnings)
- [📄 License](#license)

---

## <a id="features"></a>✨ Features

`agy-manager` combines essential tools for a seamless development experience in the Antigravity ecosystem:

- 🔓 **Location Restriction Bypass:** Disable local availability blockers ("not available in your location") across all core components (CLI, Manager, IDE, and the IDE extension).
- 👥 **Account Profiles & Live Quota Monitoring:** Safely store and switch profiles offline (Windows), run isolated desktop app profiles concurrently (macOS), plus monitor real-time model quotas (5-hour and weekly windows for Gemini, Claude, and GPT).
- 🎨 **Interactive TUI Dashboard:** Convenient terminal interface built with `rich` and `questionary` for managing patches and profiles, featuring an automatic live quota summary table right on the home screen.
- ⚡ **Zero-Dependency Core:** All scriptable CLI commands (patching, profile switching, and quota inspection) run purely on Python's standard library with no external dependencies required.
- 🛡️ **Safe & Reversible:** The patcher requires exactly one original or patched signature inside PE/ELF/Mach-O executable sections, verifies the backup and every write, and rolls back automatically on failure. Original files are kept as `*.agybak`; on macOS, the `.app` signature state is also saved in a sibling `*.app.agysignbak` directory.
- ⚙️ **Smart Autodetect:** Dynamically scans registry keys, system PATH, environment variables, Scoop paths, standard Linux installation prefixes (such as `/opt`, `~/.local/share`, etc.), and macOS `.app` bundles (`/Applications`, `~/Applications`) to automatically locate installations.
- 🧬 **Version- & Arch-Robust Patching:** Locates instruction signatures using regex patterns rather than brittle static file offsets, and carries per-architecture signatures (x86-64 and aarch64) so the same patch works on Intel and ARM builds alike.
- 🔐 **Signed Signature Updates:** The `signatures` command downloads an RSA-3072/SHA-256 signed manifest with signatures for new builds, verifies it, and stores it in a local cache. Verified signatures take priority over built-ins, and any error automatically falls back to the built-in set.

---

## <a id="quick-start"></a>🚀 Quick Start

### 1. Clone the repository and enter the directory

```bash
git clone https://github.com/QNIX-Dev/eligibility-antigravity-patcher.git
cd eligibility-antigravity-patcher
```

### 2. Choose execution mode

#### Option A: Standalone runtime (Windows / Linux)

Every GitHub Release publishes verified, dependency-free runtimes. On Linux (x64 and arm64):

```bash
curl -fsSL https://raw.githubusercontent.com/QNIX-Dev/eligibility-antigravity-patcher/main/scripts/install.sh | sh
agy-manager status
```

On Windows PowerShell:

```powershell
irm https://raw.githubusercontent.com/QNIX-Dev/eligibility-antigravity-patcher/main/scripts/install.ps1 | iex
agy-manager status
```

The installers download the latest release asset and verify it against `SHA256SUMS`. Linux installs to `~/.local/bin` by default (override with `AGY_MANAGER_INSTALL_DIR`); Windows installs to `%LOCALAPPDATA%\agy-manager\bin` and adds it to the user `PATH`.

---

#### Option B: Interactive TUI (Recommended)

Launches the complete terminal dashboard with live patch status reports and quota monitoring for managing both patches and profiles:

1. **Install dependencies:**
   ```bash
   pip install -r requirements.txt
   ```
2. **Launch agy-manager:**
   ```bash
   python manager.py
   ```

*(Supports arrow-key navigation, spacebar multi-selection, and Enter key confirmations).*

---

#### Option C: Scriptable CLI (No Dependencies)

Runs purely on the Python Standard Library (no installation required). Ideal for automation or direct execution from standard terminals.

| Command | Action |
| :--- | :--- |
| `python manager.py status` | Scan and display the patch status of all applications. |
| `python manager.py patch` | Patch all detected applications. |
| `python manager.py restore` | Revert all changes and restore original files. |
| `python manager.py patch <cli\|manager\|ide\|extension>` | Patch only the specified applications. |
| `python manager.py signatures update` | Download and verify the signed signature manifest (optional; built-ins are used on failure). |
| `python manager.py signatures status` | Show the active signature source, versions, and downloaded gate count. |
| `python manager.py accounts <scope> <action> [options]` | Manage account profiles (Windows, macOS, and IDE profiles on Linux) and inspect quotas (details below). |

> [!TIP]
> If your application is installed in a custom directory, you can override automatic detection by passing the path manually:
> ```bash
> python manager.py --path-cli "D:\CustomTools\agy.exe" patch cli
> # Or for the extension backend:
> python manager.py --path-extension "D:\CustomTools\agy.exe" patch extension
> ```

> [!NOTE]
> On macOS, binary patching, restoration, and rollbacks use atomic file replacement instead of in-place writes to signed executables. Write permissions to the containing directory are required. If `Operation not permitted` persists even with `sudo`, macOS App Management may be blocking changes. Open **System Settings → Privacy & Security → App Management**, grant access to your terminal (or editor), restart it, and retry (`sudo` does not grant macOS privacy permissions). Close Antigravity before patching and restart it afterward.
>
> **macOS signing runs automatically:** the patcher applies changes, creates ad-hoc signatures for modified Mach-O binaries (`agy` and `language_server`), signs the outer `.app` bundle, and validates the result via `codesign`. On success, `com.apple.quarantine` is recursively removed from the selected applications so Gatekeeper permits execution. The `*.app.agysignbak` directories preserve original signatures for full restoration via `restore`.

> [!WARNING]
> **Electron and Library Validation on macOS.** The app's signing flags and entitlements are inspected before patch writes. If Library Validation is enabled without an exception, the patcher stops: ad-hoc signing removes the main executable's Team ID and may make it incompatible with the Electron Framework signature. Failure to read signing metadata or entitlements also stops the patch. To explicitly allow libraries with other or no signatures in the selected app, use:
> ```bash
> python manager.py --macos-disable-library-validation patch ide
> ```
> The flag applies only to `patch`/`menu` on macOS and adds `com.apple.security.cs.disable-library-validation=true` only to the selected Electron `.app`'s main executable, when needed. Other entitlements, the identifier, signing flags, and Hardened Runtime are preserved; frameworks and helpers are not re-signed. Entitlements are read back and checked after signing; failure triggers rollback. `restore` returns the original signature and entitlements from `*.app.agysignbak` after the last patched target is restored. To repair an already patched copy, rerun the CLI patch command with the flag.
>
> The exception weakens library loading checks for this executable only, rather than globally. Successful `codesign --verify` confirms the signature but does not guarantee that the app launches. Test patching, launching, and subsequent restoration on a separate `.app` copy; full launch validation requires macOS.

#### Typical Workflow

1. Close Antigravity, the CLI, and the IDE before modifying files.
2. Refresh the signed manifest, especially after updating the applications:
   ```bash
   python manager.py signatures update
   ```
3. Check which applications were found and their current state:
   ```bash
   python manager.py status
   ```
4. Patch all detected applications or only the selected ones:
   ```bash
   python manager.py patch
   # or: python manager.py patch cli manager extension
   ```
5. Launch the application and verify sign-in.
6. To restore the originals:
   ```bash
   python manager.py restore
   ```

If an application reports `unknown`, is not found, or its signature does not match, nothing is written. Update the application to the latest version, run `signatures update`, and check again.

#### Signature Updates

The patcher can receive new signatures without updating the script itself. `signatures.json` is signed with RSA-3072/SHA-256; before use, the signature, schema, targets, architectures, and every regular-expression gate are validated.

```bash
python manager.py signatures status          # built-in or downloaded signatures
python manager.py signatures update          # download and verify the manifest from GitHub
python manager.py signatures update ./signatures.json   # import a local signed manifest
python manager.py signatures verify ./signatures.json   # verify signature and schema only
python manager.py signatures clear           # remove the cache and return to built-ins
```

The downloaded manifest is cached at `~/.config/eligibility-antigravity-patcher/signatures.json` (Windows: `%APPDATA%`, macOS: `~/Library/Application Support`). Verified signatures are layered over the built-ins: the patcher tries the downloaded gate first and falls back to the built-in gate when it does not match. A bad signature, malformed JSON, unknown schema, or ambiguous match never writes to a binary — the safe built-in path is used. To refresh before patching, use:

```bash
python manager.py --update-signatures patch
```

The manifest source can be overridden for local testing or a corporate mirror:

```bash
AGY_MANAGER_SIGNATURES=/path/to/signatures.json python manager.py status   # local cache
AGY_MANAGER_SIGNATURES=off python manager.py patch                        # built-in signatures only
AGY_MANAGER_SIGNATURES_URL=https://example.com/signatures.json python manager.py signatures update
```

The interactive menu exposes the same action as **Update signatures**. Automatic manifest generation from official builds and signing are implemented by `tools/signatures.py` and `tools/refresh_signatures.py`; the ready workflow lives in `.github/workflows/signatures.yml`. The private signing key is never stored in the repository — CI receives it through the `SIGNATURE_SIGNING_KEY` secret.

---

## <a id="bypass"></a>🔓 Location Restriction Bypass

The patcher neutralizes local eligibility checks and directs each client into its corresponding success path.

> [!NOTE]
> The changes affect client-side decision logic only. This utility **does not** create server-side entitlements, bypass server authentication, or unlock paid features: model and feature availability still depends on server responses.

### Supported Targets

| Target | Application | Patch Vector | Detection Marker |
| :---: | :--- | :--- | :--- |
| **`cli`** | **Antigravity CLI** (`agy` / `agy.exe`) | Binary-patches `agy` / `agy.exe` to neutralize the local `hasValidAuth` gate and select the `eligible` path. | `agy` / `agy.exe` |
| **`manager`** | **Antigravity Manager** (Electron) | Binary-patches the Go backend `language_server` / `language_server.exe` to neutralize the `hasValidAuth` gate and select the success path. | `resources/bin/language_server` / `resources/bin/language_server.exe` |
| **`ide`** | **Antigravity IDE** (VS Code) | Patches the minified `main.js` to neutralize the local auth gate and select the shortened authentication path. | `resources/app/out/main.js` |
| **`extension`** | **Antigravity Extension** (Extension) | Binary-patches the extension's Go backend `agy` (`--hub`) to neutralize the `hasValidAuth` gate and select the success path. | `.gemini/bin/agy` / `.gemini/bin/agy.exe` |

> [!NOTE]
> **Platform Support:** The `cli`, `manager`, `ide`, and `extension` patches support Windows, Linux, and macOS. The `cli` patch carries separate x64 and arm64 machine-code signatures and automatically selects the one matching the executable architecture. The `manager` patch follows the same model: its x64 signature covers Windows (including Windows-on-ARM, where the x64 backend runs under emulation), Linux x64, and Intel macOS, while its dedicated arm64 signature covers Linux arm64 and Apple Silicon macOS. The `ide` patch modifies JavaScript and therefore uses one architecture-independent signature across all platforms. The `extension` patch reuses the same verified x64 and arm64 backend signatures as `manager`.
>
> On Linux, autodetection scans standard installation prefixes (`/opt`, `/usr/share`, `/usr/lib`, `~/.local/share`, `~/.local/bin`), XDG directories (`XDG_DATA_HOME`, `XDG_DATA_DIRS`), Flatpak/Snap locations, `~/.local/opt`, and the launcher directories of `antigravity` and `antigravity-ide` in `PATH`; for `extension`, it also scans `~/.gemini/bin/`. Set `ANTIGRAVITY_HOME` or `AGY_HOME` to add a custom installation root, or specify an exact executable using `--path-cli`, `--path-manager`, `--path-ide`, or `--path-extension`. On macOS, it scans `.app` bundles under `/Applications` and `~/Applications` (the binaries live inside `Contents/Resources/`); after patching, signatures are refreshed from the inside out and the shared bundle is signed only after all selected targets. Ensure the applications are closed before patching. IDE account profiles also work on Linux: the active IDE state is read from its XDG configuration database and saved profiles are stored atomically with owner-only permissions under `$XDG_STATE_HOME/agy-manager` (default: `~/.local/state/agy-manager`). CLI + Manager account switching still depends on Windows Credential Manager, and Windows account management/quota tracking uses Credential Manager.

---

## <a id="accounts"></a>👥 Account Profiles & Quota Monitoring

Enables seamless multi-account workflows without browser-based re-authentication: on Windows via fast offline session switching and quota monitoring; on macOS via isolated desktop application profiles; on Linux via saved and switchable IDE profiles.

### macOS: Independent Desktop Profiles

On **Apple Silicon (Antigravity 2.19.1)**, you can run multiple application windows with different Google accounts simultaneously. Each profile gets a dedicated, locally signed app copy (`~650 MB`) with isolated window state, settings, history, and a private credential file under `~/.gemini/agy-profile-<hash>`.

```bash
python manager.py accounts manager create work     # Create a new isolated profile
python manager.py accounts manager open work       # Launch profile window (sign into your account)
python manager.py accounts manager list            # List existing profiles
python manager.py accounts manager repair work     # Update profile to the latest isolation format
```

> [!TIP]
> - **Management:** Create, launch, and update profiles via the CLI commands above or through the interactive menu (**Manage accounts**). Run without `sudo`.
> - **Isolation:** Profiles reside in `~/Library/Application Support/agy-manager/profiles/`. Credentials and conversation history are fully isolated from the main app.
> - **Updating Legacy Profiles:** If a profile was created before credential isolation, quit its window and run `repair <name>` to refresh the binary without losing projects or conversations.

### Windows Management Scopes
Sessions are isolated into two independent scopes:
1. **CLI + Manager + Extension** (share a common credential stored in Windows Credential Manager).
2. **IDE** (uses its own authorization keys in the SQLite database `state.vscdb` inside VS Code).

This separation avoids database locking conflicts, lets you query quotas, and switch accounts for different tools independently.

### Real-Time Quota Monitoring (Windows)
The quota inspection engine communicates directly with Google's internal quota service (`retrieveUserQuotaSummary`) using only Python's standard library:
- **Tracked Model Groups:** 5-hour and weekly windows for the **Gemini Models** group (`5h` / `weekly`) and third-party **Claude and GPT models** (`5h` / `weekly`).
- **Color-Coded Status:** Normal quota is green, low remaining quota (20% or less) is highlighted in yellow, and exhausted limits (`0% [RATE-LIMITED]`) are shown in red. Disabled buckets display `unavailable`, and unsupported windows display `no data`.
- **Unsaved Session Support:** If an active session has not yet been saved under a profile name, it appears as **Current · unsaved** — saving a profile is not required to view quotas. If the active login matches a saved profile, only that profile's row appears, marked with an active indicator (`●`).
- **Safety and Autonomy:** Quota queries are strictly read-only, use the account's existing OAuth session, and refresh expired tokens in memory when needed without modifying stored credentials on disk or switching the active account. Failure of one account is isolated and does not hide data for others.

### Usage in the Interactive Menu (TUI)
The interactive TUI runs via `python manager.py` (or `python manager.py menu`) in fullscreen mode with scroll support (**PgUp/PgDn**) and responsive terminal redraws:
1. **Startup Quota Summary (Windows):** Automatically queries quotas for all saved profiles and active logins, displaying summary tables directly on the dashboard.
2. **Refresh Quotas (Windows):** The **Refresh quotas** option in the main menu updates quota data across both scopes on demand.
3. **Account Management (Manage accounts):**
   - **Windows:** choose scope (**CLI + Manager + Extension** or **IDE**) to view quota tables and perform actions (**Check usage / quota**, **Save current login as…**, **Switch to…**, **Rename…**, **Sign out locally**, **Remove…**).
   - **macOS:** list, create, launch, and repair (`repair`) isolated desktop profiles.

### Usage via the Command Line (CLI)

- **macOS (desktop profiles):** `python manager.py accounts manager <create|open|list|repair> [name]`
- **Windows (sessions & quotas):** `python manager.py accounts <cli-manager|ide> <action> [options]`

> [!NOTE]
> The `cli-manager` scope encompasses CLI, Manager, and Extension, which share the same login credential.

| Action (Windows) | Example Command | Description |
| :--- | :--- | :--- |
| `usage [name]` | `python manager.py accounts cli-manager usage` | Detailed quota breakdown (percentages, reset timers) for all profiles or a specific profile. |
| `list` (or `ls`) | `python manager.py accounts cli-manager list` | List saved profiles for the chosen scope with an active indicator (`●`). |
| `save <name>` | `python manager.py accounts cli-manager save work` | Save the current active session under the specified name. |
| `use <name>` (or `switch`) | `python manager.py accounts cli-manager use personal` | Switch to a saved profile. |
| `logout` | `python manager.py accounts cli-manager logout` | Sign out locally (to sign into another account). |
| `rename <old> <new>` | `python manager.py accounts cli-manager rename work personal` | Rename a saved profile. |
| `rm <name>` | `python manager.py accounts cli-manager rm work` | Remove a saved profile. |
| `current` (or `who`) | `python manager.py accounts cli-manager current` | Print the name of the current active profile. |

---

## <a id="details"></a>🔍 How it Works (Technical Details)

<details>
<summary>🛠️ <b>CLI Patch (`agy.exe` Go Binary)</b></summary>

At startup, the CLI reads the `hasValidAuth` field (the byte at offset `+8`) of the AuthResult returned by the server. The result selects either the `eligible` path or the local "Eligibility Check" screen.

1. **x64 builds:** The patcher scans for the unique gate signature in `handleAuthResult`: `test rcx,rcx` → `je` (eligible) → `cmp byte ptr [rcx+8],0` → `jne` (eligible) → `mov rax,rcx` → `nop` → `call IneligibilityFromResult` → spills of `rax`, `rbx`, and `rcx` to `[rsp+0xe0]`, `[rsp+0xe8]`, and `[rsp+0xf0]`. The instruction layout is verified against CLI 1.5.24 for Linux x64 and CLI 1.4.0 for Windows, Linux (glibc and musl), and macOS; only the call displacement varies, and previous x64 layouts are not retained. The similar `rax` check inside `IneligibilityFromResult` only controls the error text and is left untouched.
2. Without the patch, a zero `hasValidAuth` execution falls through and prints the error. The patch rewrites `cmp byte ptr [rcx+8],0` to `test rcx,rcx` (+`NOP`): since `rcx` is non-null here, the `jne` jump always selects the “eligible” branch.
3. The local gate consequently selects the `eligible` path during both initial login and subsequent CLI runs; the server response and global product configuration remain unchanged.
4. **arm64 builds** (Windows, Linux, and macOS) contain the outer check: `cbnz x1,error` → `cbz x0,eligible` → `ldrb w2,[x0,#8]` → `tbnz w2,#0,eligible` → `bl failure_builder` → `stp x0,x1,[sp,#0xe8]` → `stp x2,x3,[sp,#0xf8]` → `stp x4,x5,[sp,#0x108]` → `stp x6,x7,[sp,#0x118]`. The signature is verified against CLI 1.4.0 for Windows, Linux (glibc and musl), and macOS ARM64: the gate bytes match apart from the Windows call displacement. The patch replaces the flag load with `mov w2,#1`, so the existing `tbnz` always selects the eligible branch. The `MultiGate` class automatically selects the x64 or arm64 signature; previous ARM64 layouts are not retained.
</details>

<details>
<summary>📦 <b>Manager Patch (`language_server.exe` Go Backend)</b></summary>

The Electron Manager communicates with a local Go backend `language_server.exe` via connect-rpc. The `hasValidAuth` verdict (the byte at offset `+8` of the AuthResult) is decided in a single root location — the `authclient.(*PersonalAuthValidator).Validate` function.

1. **x64 builds:** The patcher finds the validator's unique gate signature: `cmp byte ptr [rax+8],0` → `je` (skips the success path) → `mov rdx,[rsp+0x78]` → `mov [rax+0x60],rdx` → `mov rdx,[rsp+0x80]` → `mov [rax+0x68],rdx`. The context instructions are fixed; only the branch displacement may vary. The signature is verified against Manager 2.38.0 for Linux x64.
   The same instruction sequence is verified in the x64 agy 1.5.24 hub backend and reused by the `extension` target without maintaining duplicate signatures.
2. The check and jump are overwritten with `mov byte ptr [rax+8],1` + `NOP`: the flag is forced to `true` and the conditional jump is removed, so execution continues along the success path.
3. This validator's result is returned by `GetAuthStatus` and used by the login routine, so both locations receive the same forced-success verdict during initial login and subsequent restarts.
4. **arm64 builds** (Linux arm64 and Apple Silicon macOS) contain the same gate in AArch64 code: `ldrb w3,[x0,#8]` → `tbz w3,#0,skip` → `ldp x3,x4,[sp,#0x80]` → `stp x3,x4,[x0,#0x60]`. The patch rewrites `ldrb;tbz` into `mov w3,#1 ; strb w3,[x0,#8]`, forcing the flag to `true`, removing the conditional jump, and continuing along the success path. The signature fixes the current context instructions and allows only the branch displacement to vary. The `MultiGate` class automatically selects the x64 or arm64 signature.
5. **Profile credential isolation (macOS ARM64):** Matches the fallback token constructor in backend 2.19.1: `adrp/add x3` → `mov x4,#29` → `stp x3,x4` → `filepath.Join`. The target address is resolved via Mach-O segments, the original literal is validated and replaced with the 28-byte profile filename, and the length instruction is changed to `mov x4,#28`. Duplicate or unsupported signatures safely abort before modification.
</details>

<details>
<summary>🧩 <b>Extension Patch (`agy --hub` Go Backend)</b></summary>

The Google Antigravity extension runs the downloaded `agy` binary with `--hub` and serves its UI from a local HTTP server. The web UI invokes the `Login` and `GetAuthStatus` connect-rpc endpoints, verifies `authResult.hasValidAuth`, and displays an eligibility failure screen if the account is marked ineligible.

1. **x64 builds:** The patcher locates the verified validator gate in `authclient.(*PersonalAuthValidator).Validate`: `cmp byte ptr [rax+8],0` → `je` → `mov rdx,[rsp+0x78]` → `mov [rax+0x60],rdx` → `mov rdx,[rsp+0x80]` → `mov [rax+0x68],rdx`. Surrounding context instructions remain untouched.
2. The comparison and jump are overwritten with `mov byte ptr [rax+8],1` + `NOP` + `NOP`: the validity flag is forced to `true` and execution proceeds down the success path.
3. As a result, both `Login` and `GetAuthStatus` deliver a forced-success verdict directly to the hub UI, independent of the standard CLI's terminal gate.
4. **Architecture support:** The target is architecture-aware and uses the same x64 and arm64 signatures as Manager. The layout was verified on `agy` 1.5.24 for Linux x64/arm64, macOS x64/arm64, and Windows x64/arm64.
</details>

<details>
<summary>💻 <b>IDE Patch (`main.js` VS Code Hack)</b></summary>

1. The script parses the minified entrypoint `resources/app/out/main.js` using regular expressions.
2. It looks for the minified auth branch pattern: `resetIsTierGCPTos\(\),this\.[A-Za-z_\$0-9]+\.isGoogleInternal`.
3. Replaces it with `resetIsTierGCPTos(),true`, so only this check always selects the shortened internal authentication path; the global `isGoogleInternal` setting remains disabled.
4. Clears VS Code's system bytecode caches (`CachedData` and `Code Cache/js`) to apply modifications instantly.
</details>

<details>
<summary>👥 <b>Account Profile & Quota Manager (Session Storage & Live Monitoring)</b></summary>

Profile switching is fully offline and does not call standard logout endpoints (which would revoke tokens on the server).

1. **Storage Separation:** CLI + Manager + Extension tokens reside in Windows Credential Manager under `gemini:antigravity`. IDE tokens are read from the VS Code global SQLite DB `state.vscdb` (under `antigravityUnifiedStateSync.*` keys).
2. **Secure Persistence:** On `save`, Windows stores encoded credentials in Credential Manager under unique prefixed names: `agy-manager:account:cli-manager:<name>` or `agy-manager:account:ide:<name>`. On Linux, IDE profiles are stored as owner-only (`0600`) JSON files under `$XDG_STATE_HOME/agy-manager` (default: `~/.local/state/agy-manager`); writes are atomic.
3. **Blob Size Limit Bypass:** generic credentials in Credential Manager are limited to 2560 bytes, but the IDE's JSON state can exceed 8 KB. IDE profiles are automatically sharded into 2000-byte pieces and stored as indexed entries (`.../<index>`).
4. **Syncing and Lock Prevention:** Before writing a new profile, the active session is automatically synced to preserve any rotated session keys.
5. **Live Quotas:** The client request and response schema were verified in Windows x64 CLI 1.2.16/1.2.17 and Manager 2.19.1. The patcher queries Google's `v1internal:retrieveUserQuotaSummary` endpoint using only the standard library, refreshing an expired OAuth token in memory when needed. Saved IDE credits/status snapshots are not used as live quota data. This internal API can change; unsupported responses are reported without inventing quota values.
6. **macOS Profile Isolation:** Each profile gets a dedicated app copy with private user data and a unique token file (`~/.gemini/agy-profile-<hash>`). Helper executables receive the required entitlements and local ad-hoc signatures.
</details>

<details>
<summary>🍎 <b>macOS Code Signing & Library Validation</b></summary>

The patcher fully automates the signing pipeline and entitlement management required to run modified applications on macOS:

1. **Signing Order:** Binary patches are applied and verified first, followed by ad-hoc Mach-O signing (`agy` and `language_server`), and finally the outer `.app` bundle is signed inside-out. Each step is validated with `codesign --verify`; any failure triggers an immediate rollback.
2. **Quarantine Removal:** Upon successful signing, `com.apple.quarantine` is recursively stripped from the target `.app` (using Python APIs or the built-in `/usr/bin/xattr`), preventing Gatekeeper from blocking the modified bundle.
3. **Electron & Library Validation:** Signing flags and entitlements are preflight-checked before writing. When Library Validation is active, ad-hoc signing drops the Team ID and conflicts with the Electron Framework. The `--macos-disable-library-validation` flag injects `com.apple.security.cs.disable-library-validation=true` into the main executable's entitlements while preserving Hardened Runtime and existing entitlements.
4. **Backup & Rollback:** Original signing metadata and entitlements are saved in the sibling `*.app.agysignbak` directory. Running `restore` reinstates the original bundle signature once the last patched target is restored.
</details>

<details>
<summary>🔐 <b>Signed Signature Manifest</b></summary>

`signatures.json` contains records with `target` / `platform` / `arch` / `sig` / `patched` / `fix` / `offset`. The `sig` and `patched` fields are base64-encoded byte regex patterns, and `fix` is the replacement byte sequence. The signature covers canonical JSON without the `signature` field (sorted keys, compact separators) using RSA-3072 PKCS#1 v1.5 / SHA-256. The public key is embedded in `manager.py`.

1. **Loading:** `signatures update` reads an HTTPS URL or a local file, verifies the size limit (4 MiB), JSON, signature, schema, targets, architectures, platforms, offset, and regex compilability. Only then does an atomic replace update the local cache.
2. **Priority:** Each target builds a `MultiGate` from entries matching the current platform. `LayeredGate` tries the downloaded gate first and falls back to the built-in gate only on `SignatureNotFound`. `SignatureAmbiguous` never falls back: ambiguity always means a safe refusal without writing.
3. **Generation:** `tools/signatures.py build` extracts gates from pristine binaries and can structurally discover new x64 Manager/CLI layouts. `tools/refresh_signatures.py` downloads official Antigravity builds, checks published SHA-512 values, runs patch/status/restore on temporary copies, merges entries, and signs the manifest.
4. **CI:** `.github/workflows/signatures.yml` verifies the signature and test suite on every change, and on a schedule or manual run refreshes the manifest and commits it when the `SIGNATURE_SIGNING_KEY` secret is configured. The private key is never stored in the repository.
</details>

---

## <a id="warnings"></a>⚠️ Caveats & Warnings

- **Version Compatibility:** The patcher is only guaranteed to work on the **latest** versions of the applications. It relies on binary signatures tied to specific builds, so on older versions it may fail to locate the required instructions and simply do nothing — the status will show as `unknown` and no file is modified (a safe no-op). Update the app to the latest version if this happens.
- **Signature Updates:** `python manager.py signatures update` fetches signatures for a new build without updating the script. Use only manifests with a valid signature; if the cache is corrupt or the network fails, the patcher automatically uses the built-in signatures.
- **Updates Overwrite Patches:** Updating any of the applications will overwrite the modified binaries. Re-apply the changes by running `python manager.py patch` again.
- **File Locks & Running Processes:** Make sure all target applications in the corresponding scope (CLI, Manager, IDE, or the editor with the extension) are completely closed before patching or switching profiles. Otherwise, the OS will block file writes, or the active process may overwrite the restored database credentials from its in-memory cache.
- **Token Security:** Credentials and profiles are stored in Windows Credential Manager and the local SQLite database; Linux IDE profiles use owner-only files under `$XDG_STATE_HOME/agy-manager`. Quota checks send access tokens only to Google's quota service and refresh tokens only to Google's OAuth service over HTTPS. Tokens and raw service responses are never printed, redirects are refused, and refreshed credentials are not written back to the saved or active login. No credentials are sent to third-party services.
- **Terms of Service:** Modifying proprietary client-side binaries might violate the applications' Terms of Service (ToS). This project is intended solely for educational purposes—use it at your own risk.

---

## <a id="license"></a>📄 License

Distributed under the MIT License. See [LICENSE](LICENSE) for details.
