<h1 align="center">🚀 agy-manager</h1>
<p align="center">
  <b>A lightweight, powerful environment manager for Antigravity developer tools (location restriction bypass on Windows, Linux & macOS — x64 and arm64; multi-account profiles on Windows and macOS; live quota monitoring on Windows)</b>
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
  - [⚡ New Unified Sign-In (Antigravity 2.40+ / CLI 1.6+)](#unified-login)
- [👥 Account Profiles & Quota Monitoring](#accounts)
- [🔍 How it Works (Technical Details)](#details)
- [⚠️ Caveats & Warnings](#warnings)
- [📄 License](#license)

---

## <a id="features"></a>✨ Features

`agy-manager` combines essential tools for a seamless development experience in the Antigravity ecosystem:

- 🔓 **Location Restriction Bypass:** Disable local availability blockers ("not available in your location") across all core components (CLI, App, IDE, and the IDE extension).
- 👥 **Account Profiles & Live Quota Monitoring:** Safely store and switch profiles offline (Windows), run isolated desktop app profiles concurrently (macOS), plus monitor real-time model quotas (5-hour and weekly windows for Gemini, Claude, and GPT).
- 🎨 **Interactive TUI Dashboard:** Convenient terminal interface built with `rich` and `questionary` for managing patches and profiles, featuring an automatic live quota summary table right on the home screen.
- ⚡ **Zero-Dependency Core:** All scriptable CLI commands (patching, profile switching, and quota inspection) run purely on Python's standard library with no external dependencies required.
- 🛡️ **Safe & Reversible:** The patcher requires exactly one original or patched signature inside PE/ELF/Mach-O executable sections, verifies the backup and every write, and rolls back automatically on failure. Original files are kept as `*.agybak`; on macOS, the `.app` signature state is also saved in a sibling `*.app.agysignbak` directory.
- ⚙️ **Smart Autodetect:** Dynamically scans registry keys, system PATH, environment variables, Scoop paths, standard Linux installation prefixes (such as `/opt`, `~/.local/share`, etc.), and macOS `.app` bundles (`/Applications`, `~/Applications`) to automatically locate installations.
- 🧬 **Version- & Arch-Robust Patching:** Locates instruction signatures using regex patterns rather than brittle static file offsets, and carries per-architecture signatures (x86-64 and aarch64) so the same patch works on Intel and ARM builds alike.

---

## <a id="quick-start"></a>🚀 Quick Start

### 1. Clone the repository and enter the directory

```bash
git clone https://github.com/QNIX-Dev/eligibility-antigravity-patcher.git
cd eligibility-antigravity-patcher
```

### 2. Choose execution mode

#### Option A: Interactive TUI (Recommended)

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

#### Option B: Scriptable CLI (No Dependencies)

Runs purely on the Python Standard Library (no installation required). Ideal for automation or direct execution from standard terminals.

| Command | Action |
| :--- | :--- |
| `python manager.py status` | Scan and display the patch status of all applications. |
| `python manager.py patch` | Patch all detected applications. |
| `python manager.py restore` | Revert all changes and restore original files. |
| `python manager.py patch <cli\|app\|ide\|extension>` | Patch only the specified applications. |
| `python manager.py accounts <scope> <action> [options]` | Manage account profiles (Windows & macOS) and inspect quotas (details below). |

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

---

## <a id="bypass"></a>🔓 Location Restriction Bypass

The patcher neutralizes local eligibility checks and directs each client into its corresponding success path.

> [!NOTE]
> The changes affect client-side decision logic only. This utility **does not** create server-side entitlements, bypass server authentication, or unlock paid features: model and feature availability still depends on server responses.

### <a id="unified-login"></a>⚡ Important: New Unified Sign-In (Antigravity 2.40+ / CLI 1.6+)

> [!IMPORTANT]
> Starting with **Antigravity 2.40+** and **CLI 1.6+**, the built-in sign-in button uses the new unified-session flow (`unifiedLoginFlow`). Right after obtaining the OAuth token, the client queries Google's server for a license/plan (`license_required`) and rejects region-blocked accounts **before** the classic `PersonalAuthValidator.Validate` gate ever runs.

`agy-manager` addresses this at two levels:

1. **Secondary binary patch (primary solution):** for `cli`, `app`, and `extension` (x64 and arm64), the patcher automatically disables unified login: in `app`/`extension`/`cli` via `authclient.unifiedLoginEnabled`, and in `cli` by additionally flipping every inlined `cli/env/env.IsOnOrDefault("AGY_UNIFIED_LOGIN", true)` call site to `default=false`. Built-in sign-in across all clients then falls back to the classic OAuth flow handled by the patched eligibility gate (explicit `AGY_UNIFIED_LOGIN=1` still works if needed).
   - If you already patched with an older version of `agy-manager`, simply run `git pull` and `python manager.py patch` again — the manager detects the missing gates and applies only what is missing while keeping your original `.agybak` intact.
   - Older builds without those symbols safely skip the optional gates.
2. **External sign-in flow (fallback):** [`python manager.py accounts cli-app login`](#login) (and **Sign in with Google** in the TUI) performs the classic Google OAuth flow directly from `manager.py` and writes the classic credential slot. It serves as a fallback in case Google removes the classic flow from in-app sign-in in future builds, and works on headless/SSH machines.

### Supported Targets

| Target | Application | Patch Vector | Detection Marker |
| :---: | :--- | :--- | :--- |
| **`cli`** | **Antigravity CLI** (`agy` / `agy.exe`) | Binary-patches `agy` / `agy.exe` to neutralize the local `hasValidAuth` gate (`eligible` path) and disable `unifiedLoginEnabled` on newer builds. | `agy` / `agy.exe` |
| **`app`** | **Antigravity App** (Electron / WSL Remote) | Binary-patches the Go backend `language_server` / `language_server.exe` to neutralize the `hasValidAuth` gate (success path) and disable `unifiedLoginEnabled` on newer builds. | `resources/bin/language_server` / `resources/bin/language_server.exe` / `~/.antigravity-server/bin/<version>/language_server` |
| **`ide`** | **Antigravity IDE** (VS Code) | Patches the minified `main.js` to neutralize the local auth gate and select the shortened authentication path. | `resources/app/out/main.js` |
| **`extension`** | **Antigravity Extension** (Extension) | Binary-patches the extension's Go backend `agy` (`--hub`) to neutralize the `hasValidAuth` gate (success path) and disable `unifiedLoginEnabled` on newer builds. | `.gemini/bin/agy` / `.gemini/bin/agy.exe` |

> [!NOTE]
> **Platform Support:** The `cli`, `app`, `ide`, and `extension` patches support Windows, Linux, and macOS. The `cli` patch carries separate x64 and arm64 machine-code signatures and automatically selects the one matching the executable architecture. The `app` patch follows the same model: its x64 signature targets Windows x64, Linux x64, and Intel macOS, while its dedicated arm64 signature targets Windows ARM64, Linux arm64, and Apple Silicon macOS. The App signatures are verified against 2.40.0 builds for Windows, Linux, and macOS on both architectures; selection follows the backend's architecture rather than the operating system's. The `ide` patch modifies JavaScript and therefore uses one architecture-independent signature across all platforms. The `extension` patch reuses the verified App x64 and ARM64 gates, confirmed against the agy 1.5.30 backend (Windows x64 and macOS ARM64). Extension startup and native macOS signing still require verification.
>
> On Linux, autodetection scans standard installation prefixes (such as `/opt`, `/usr/share`, `/usr/lib`, `~/.local/share`, `~/.local/bin`, and the launcher directories of `antigravity` and `antigravity-ide` in `PATH`), and for `app` also discovers the WSL Remote backend under `~/.antigravity-server/bin/<version>/language_server` (selecting the newest version when no native App install is present). On macOS, it scans `.app` bundles under `/Applications` and `~/Applications` (the binaries live inside `Contents/Resources/`); after patching, signatures are refreshed from the inside out and the shared bundle is signed only after all selected targets. For `extension`, autodetection scans `~/.gemini/bin/`, ignoring `PATH`. For non-standard locations, specify the executable paths manually via command line options (e.g., `--path-cli` or `--path-extension`). Ensure the applications are closed before patching to prevent file locking issues. Account management and quota tracking (`accounts`) support Windows login snapshots; macOS supports isolated desktop profiles. `accounts cli-app login` works on Windows, Linux, and macOS (macOS Keychain sign-in has not yet been runtime-verified on macOS).

> CLI autodetection prioritizes `agy` from `PATH`, even when another installation was modified more recently. Other paths serve as fallbacks; an explicit `--path-cli` takes precedence over autodetection.

> When the CLI is installed through Homebrew on macOS or as a Linux distribution package (for example, CachyOS), `agy` may be a shell wrapper. The manager reads recognized static wrappers without executing them and resolves the referenced binary (from the same Caskroom version directory on macOS, or an ELF executable on Linux such as `/usr/lib/antigravity-cli/agy`). If a wrapper is not recognized or the binary is missing, the wrapper remains blocked: specify the actual binary with `--path-cli`. The manager never patches the wrapper itself.

> The `patched` status only means that a modified signature was recognized in a local file. It does not confirm app startup, account access, or quota retrieval; scanning does not perform those checks.

---

## <a id="accounts"></a>👥 Account Profiles & Quota Monitoring

Enables seamless multi-account workflows without browser-based re-authentication: on Windows via fast offline session switching and quota monitoring; on macOS via isolated desktop application profiles. A Google sign-in performed by the patcher itself (`login`, Windows, Linux, and macOS) serves the accounts that the in-app sign-in of 2.40+ refuses.

### macOS: Independent Desktop Profiles

On **Apple Silicon (Antigravity 2.19.1)**, you can run multiple application windows with different Google accounts simultaneously. Each profile gets a dedicated, locally signed app copy (`~650 MB`) with isolated window state, settings, history, and a private credential file under `~/.gemini/agy-profile-<hash>`.

```bash
python manager.py accounts app create work     # Create a new isolated profile
python manager.py accounts app open work       # Launch profile window (sign into your account)
python manager.py accounts app list            # List existing profiles
python manager.py accounts app repair work     # Update profile to the latest isolation format
```

> [!TIP]
> - **Management:** Create, launch, and update profiles via the CLI commands above or through the interactive menu (**Manage accounts**). Run without `sudo`.
> - **Isolation:** Profiles reside in `~/Library/Application Support/agy-manager/profiles/`. Credentials and conversation history are fully isolated from the main app.
> - **Updating Legacy Profiles:** If a profile was created before credential isolation, quit its window and run `repair <name>` to refresh the binary without losing projects or conversations.

### Windows Management Scopes
Sessions are isolated into two independent scopes:
1. **CLI + App + Extension** (share a common credential stored in Windows Credential Manager).
2. **IDE** (uses its own authorization keys in the SQLite database `state.vscdb` inside VS Code).

This separation avoids database locking conflicts, lets you query quotas, and switch accounts for different tools independently.

### Real-Time Quota Monitoring (Windows)
The quota inspection engine communicates directly with Google's internal quota service (`daily-cloudcode-pa.googleapis.com/v1internal:retrieveUserQuotaSummary`) using only Python's standard library:
- **Tracked Model Groups:** 5-hour and weekly windows for the **Gemini Models** group (`5h` / `weekly`) and third-party **Claude and GPT models** (`5h` / `weekly`).
- **Color-Coded Status:** Normal quota is green, low remaining quota (20% or less) is highlighted in yellow, and exhausted limits (`0% [RATE-LIMITED]`) are shown in red. Disabled buckets display `unavailable`, and unsupported windows display `no data`.
- **Unsaved Session Support:** If an active session has not yet been saved under a profile name, it appears as **Current · unsaved** — saving a profile is not required to view quotas. If the active login matches a saved profile, only that profile's row appears, marked with an active indicator (`●`).
- **Safety and Autonomy:** Quota queries are strictly read-only, use the account's existing OAuth session, and refresh expired tokens in memory when needed without modifying stored credentials on disk or switching the active account. Failure of one account is isolated and does not hide data for others.

### Usage in the Interactive Menu (TUI)
The interactive TUI runs via `python manager.py` (or `python manager.py menu`) in fullscreen mode with scroll support (**PgUp/PgDn**) and responsive terminal redraws:
1. **Startup Quota Summary (Windows):** Automatically queries quotas for all saved profiles and active logins, displaying summary tables directly on the dashboard.
2. **Refresh Quotas (Windows):** The **Refresh quotas** option in the main menu updates quota data across both scopes on demand. On macOS and Linux, this option is hidden and the dashboard explains that quota monitoring is available on Windows only.
3. **Account Management (Manage accounts):**
   - **Windows:** choose scope (**CLI + App + Extension** or **IDE**) to view quota tables and perform actions (**Check usage / quota**, **Save current login as…**, **Switch to…**, **Rename…**, **Sign in with Google** for **CLI + App + Extension**, **Sign out locally**, **Remove…**).
   - **macOS:** sign in with Google (**Sign in with Google (CLI + App + Extension)**), plus list, create, launch, and repair (`repair`) isolated desktop profiles.

### Usage via the Command Line (CLI)

- **macOS (desktop profiles):** `python manager.py accounts app <create|open|list|repair> [name]`
- **Windows (sessions & quotas):** `python manager.py accounts <cli-app|ide> <action> [options]`
- **Windows, Linux, and macOS (sign-in):** `python manager.py accounts cli-app login [--no-browser] [--port <port>] [--timeout <seconds>]`

> [!NOTE]
> The `cli-app` scope encompasses CLI, App, and Extension, which share the same login credential.

| Action (Windows) | Example Command | Description |
| :--- | :--- | :--- |
| `usage [name]` | `python manager.py accounts cli-app usage` | Detailed quota breakdown (percentages, reset timers) for all profiles or a specific profile. |
| `list` (or `ls`) | `python manager.py accounts cli-app list` | List saved profiles for the chosen scope with an active indicator (`●`). |
| `save <name>` | `python manager.py accounts cli-app save work` | Save the current active session under the specified name. |
| `use <name>` (or `switch`) | `python manager.py accounts cli-app use personal` | Switch to a saved profile. |
| `logout` | `python manager.py accounts cli-app logout` | Sign out locally (to sign into another account). |
| `rename <old> <new>` | `python manager.py accounts cli-app rename work personal` | Rename a saved profile. |
| `rm <name>` | `python manager.py accounts cli-app rm work` | Remove a saved profile. |
| `current` (or `who`) | `python manager.py accounts cli-app current` | Print the name of the current active profile. |
| `login` | `python manager.py accounts cli-app login` | Sign in with Google outside the app and store the classic credential (Windows, Linux, and macOS). See [Sign in with Google](#login). |

### <a id="login"></a>Sign In With Google From the Patcher

Antigravity 2.40+ defaults to its *unified session* sign-in flow, whose plan lookup refuses accounts blocked by the location check (`license_required`, “Your current account is not eligible…”). The current binary patch for `cli`, `app`, and `extension` automatically disables `authclient.unifiedLoginEnabled` so in-app sign-in returns to the classic flow handled by the patched `PersonalAuthValidator.Validate`. The `login` command remains available for headless/SSH setups and as an external fallback that performs `language_server`'s classic personal Google sign-in (public installed-app client, PKCE, loopback callback) and stores the credential directly:

| Platform | Classic credential written by `login` |
| :--- | :--- |
| Windows | Credential Manager entry `gemini:antigravity` (shared by CLI + App + Extension); the unified-session slot and marker are cleared |
| macOS | macOS Keychain entry (`service="gemini"`, `account="antigravity"`, stored in `zalando/go-keyring` format via `/usr/bin/security -i`); the `antigravity-unified` slot and unified-session marker are cleared. With `AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1`, writes both file slots: `~/.gemini/jetski-standalone-oauth-token` (App / Extension) and `~/.gemini/antigravity-cli/antigravity-oauth-token` (CLI) |
| Linux | Both classic file slots (mode 0600): `~/.gemini/jetski-standalone-oauth-token` (App / Extension / `language_server`) and `~/.gemini/antigravity-cli/antigravity-oauth-token` (CLI `agy` 1.6+); previous token and unified-session files in both directories are kept as `*.agybak-<timestamp>` |

```bash
python manager.py accounts cli-app login                 # opens the browser
python manager.py accounts cli-app login --no-browser    # prints the URL for another machine's browser
python manager.py accounts cli-app login --port 41769 --timeout 600
```

> [!NOTE]
> - Close Antigravity first (the token is cached in memory while it runs) and `(re)start` it afterwards. Each target (`cli`, `app`, `extension`) still needs its own patch.
> - **Headless machines (an SSH remote):** run with `--no-browser`, open the printed URL in any browser, sign in, then paste the address the browser was redirected to (`http://127.0.0.1:<port>/auth/callback?...`) or just the code into the prompt. The machine must be able to reach `accounts.google.com` and `oauth2.googleapis.com`.
> - The existing login is replaced: a saved profile is kept, an unsaved one is not. On Linux the previous token file and the unified-session files are kept as `*.agybak-<timestamp>`.
> - Tokens are never printed, only a masked e-mail. The stored format is the one App 2.41.1 accepts in both slots; the CLI and the extension share the same credential store but were not individually runtime-tested. Linux desktop installs read the keyring instead of the file; macOS Keychain storage matches `zalando/go-keyring`'s format but still requires live macOS runtime verification.

---

## <a id="details"></a>🔍 How it Works (Technical Details)

<details>
<summary>🛠️ <b>CLI Patch (`agy.exe` Go Binary)</b></summary>

At startup, the CLI reads the `hasValidAuth` field (the byte at offset `+8`) of the AuthResult returned by the server. The result selects either the `eligible` path or the local "Eligibility Check" screen.

1. **x64 builds:** The patcher resolves `backend.(*ServerBackend).handleAuthResult.func1` and `backend.IneligibilityFromResult` via the embedded Go symbol table (`gopclntab`) and scans only that function body: `test reg,reg` → `[nop*]` → `je` (eligible) → `cmp byte ptr [reg+8],0` → `[nop*]` → `jne` (eligible) → `[mov rax,reg]` → `[nop*]` → `call IneligibilityFromResult`. It verifies that `je` and `jne` target the same `eligible` branch and that `call` resolves directly to `IneligibilityFromResult`, without pinning trailing stack spill offsets and while skipping compiler alignment `NOP`s (Intel JCC erratum padding). Verified against CLI 1.5.30 for Windows, Linux (glibc and musl), and macOS, and against CLI 1.5.32 for Linux x64. The similar check inside `IneligibilityFromResult` is left untouched.
2. Without the patch, a zero `hasValidAuth` execution falls through and prints the error. The patch rewrites `cmp byte ptr [reg+8],0` to `test reg,reg` (+`NOP`): since `reg` is non-null here, the `jne` jump always selects the “eligible” branch.
3. The local gate consequently selects the `eligible` path during both initial login and subsequent CLI runs; the server response and global product configuration remain unchanged.
4. **arm64 builds** (Windows, Linux, and macOS) locate the same gate inside `handleAuthResult.func1` via `gopclntab`: `cbz xB,eligible` → `ldrb wF,[xB,#8]` → `tbnz wF,#0,eligible` → `[mov x0,xB]` → `bl IneligibilityFromResult` (verifying matching `cbz`/`tbnz` targets and the exact `bl` target). The patch replaces the flag load with `mov wF,#1` for the compiler-allocated register, so the existing `tbnz` always selects the eligible branch. Verified against CLI 1.5.30 for Windows, Linux (glibc and musl), and macOS ARM64, and against CLI 1.5.32 for macOS ARM64; `MultiGate` automatically selects the x64 or arm64 scanner.
5. **Disabling unified login (`authclient.unifiedLoginEnabled` and `cli/env/env.IsOnOrDefault`):** On builds containing `authclient.unifiedLoginEnabled`, the patcher resolves it via `gopclntab`, verifies the `AGY_UNIFIED_LOGIN` literal and the `os.Getenv` → `strings.TrimSpace` → `strings.ToLower` call chain, and rewrites the stack-split prologue to return `false` immediately (`xor eax,eax ; ret ; nop` on x64, `mov w0,#0 ; ret` on arm64). On CLI 1.6+ builds, it additionally resolves `cli/env/env.IsOnOrDefault` via `gopclntab`, verifies every call passing the 17-byte `AGY_UNIFIED_LOGIN` literal (leaving other flags such as `AGY_ENABLE_SHARED_SERVER` and `AGY_CLI_HIDE_LOGO` untouched), and flips the `defaultVal` constant from `true` to `false` (`mov ecx, 1` → `mov ecx, 0` on x64; `orr/movz x2/w2, #1` → `mov x2, xzr` on arm64, or `bl env.IsOnOrDefault` → `mov w0, #0` when the ARM64 compiler hoists and shares `x2=1` with an intervening flag store such as `strb w2, [sp, #imm]`) in place without shifting call offsets or GC stack maps. On Android `arm64` ELF builds, `gopclntab` resolution also decodes `SHT_ANDROID_RELA` (`APS2`) packed relocations to locate `firstmoduledata.text` past the CRT prologue. Verified against CLI 1.6.1 x64, Linux ARM64 CLI 1.6.2, and Android ARM64 CLI 1.6.4 (47 call sites each). Older builds without these symbols safely skip the optional gates; mixed states or unrecognized call encodings safely abort.
</details>

<details>
<summary>📦 <b>App Patch (`language_server.exe` Go Backend)</b></summary>

The Electron Antigravity App communicates with a local Go backend `language_server.exe` via connect-rpc. The `hasValidAuth` verdict (the byte at offset `+8` of the AuthResult) is decided in a single root location — the `authclient.(*PersonalAuthValidator).Validate` function.

1. **x64 builds:** The patcher locates `authclient.(*PersonalAuthValidator).Validate` via `gopclntab` and finds the unique gate inside it: `cmp byte ptr [reg+8],0` → `[nop*]` → `je` (skips the success path) → `mov tmp,[rsp+disp]` → `mov [reg+0x60],tmp`. Matching is resilient to register allocation, stack displacements (`disp8`/`disp32`), and compiler alignment `NOP`s before `je` (such as `66 90` in agy 1.6.6/1.6.7). Verified against App 2.40.0 (Windows, Linux, and macOS x64) and agy 1.5.30 / 1.6.6 / 1.6.7.
2. The check and jump are overwritten with `mov byte ptr [reg+8],1` + `NOP`: the flag is forced to `true` and the conditional jump is removed, so execution continues along the success path.
3. This validator's result is returned by `GetAuthStatus` and used by the login routine, so both locations receive the same forced-success verdict during initial login and subsequent restarts.
4. **arm64 builds** (Windows ARM64, Linux arm64, and Apple Silicon macOS) locate the same gate inside `authclient.(*PersonalAuthValidator).Validate` via `gopclntab`: `ldrb wF,[xB,#8]` → `tbz wF,#0,skip` → `ldp/ldr [sp,#imm]` → `stp/str [xB,#0x60]`. The patch rewrites `ldrb;tbz` into `mov wF,#1 ; strb wF,[xB,#8]` for the compiler-allocated registers, independent of stack frame offsets. Verified against App 2.40.0 (Windows, Linux, and macOS ARM64) and agy 1.5.30 (Windows, Linux glibc/musl, macOS ARM64); `MultiGate` automatically selects the x64 or arm64 scanner.
5. **Disabling unified login (`authclient.unifiedLoginEnabled`):** On 2.40+ builds carrying `authclient.unifiedLoginEnabled`, the patcher also resolves it via `gopclntab`, verifies `AGY_UNIFIED_LOGIN` and `os.Getenv` → `strings.TrimSpace` → `strings.ToLower`, and rewrites the entry to return `false` (`xor eax,eax ; ret ; nop` on x64, `mov w0,#0 ; ret` on arm64), keeping in-app sign-in on the classic `PersonalAuthValidator.Validate` path. Older builds without this symbol safely skip the secondary gate.
6. **Profile credential isolation (macOS ARM64):** Matches the fallback token constructor in backend 2.19.1: `adrp/add x3` → `mov x4,#29` → `stp x3,x4` → `filepath.Join`. The target address is resolved via Mach-O segments, the original literal is validated and replaced with the 28-byte profile filename, and the length instruction is changed to `mov x4,#28`. Duplicate or unsupported signatures safely abort before modification.
</details>

<details>
<summary>🧩 <b>Extension Patch (`agy --hub` Go Backend)</b></summary>

The Google Antigravity extension runs the downloaded `agy` binary with `--hub` and serves its UI from a local HTTP server. The web UI invokes the `Login` and `GetAuthStatus` connect-rpc endpoints, verifies `authResult.hasValidAuth`, and displays an eligibility failure screen if the account is marked ineligible.

1. **x64 builds:** The target reuses the App `gopclntab` scanner for `authclient.(*PersonalAuthValidator).Validate`: `cmp byte ptr [reg+8],0` → `[nop*]` → `je` → `mov tmp,[rsp+disp]` → `mov [reg+0x60],tmp` (independent of register allocation, stack displacement, and compiler alignment `NOP`s before `je`). Verified against agy 1.5.30 (Windows, Linux glibc/musl, and macOS x64) and agy 1.6.6 / 1.6.7 (Windows x64).
2. The comparison and jump are overwritten with `mov byte ptr [reg+8],1` + `NOP`: the validity flag is forced to `true` and execution proceeds down the success path.
3. As a result, both `Login` and `GetAuthStatus` deliver a forced-success verdict directly to the hub UI, independent of the standard CLI's terminal gate.
4. **ARM64 builds:** The target reuses the App `gopclntab` scanner for AArch64: `ldrb wF,[xB,#8]` → `tbz wF,#0,skip` → `ldp/ldr [sp,#imm]` → `stp/str [xB,#0x60]`. Replacing `ldrb;tbz` with `mov wF,#1 ; strb wF,[xB,#8]` sets the flag and continues along the success path regardless of register allocation or stack offset. Temporary copies of all official agy 1.5.30 ARM64 builds (Windows, Linux glibc/musl, macOS ARM64) passed unique match checks, patch/status/restore, pristine-backup checks, and combined CLI/Extension patching; restored SHA-256 matches the original. These checks ran on Windows; extension startup and native macOS signing have not yet been verified.
5. **Disabling unified login (`authclient.unifiedLoginEnabled`):** On builds carrying `authclient.unifiedLoginEnabled`, the same `gopclntab` gate (returning `false` on x64/arm64) is applied as in CLI and App.
6. **Running `agy --hub` from the standalone CLI binary:** The `cli` and `extension` targets are intentionally separated — `cli` patches the terminal CLI flow, while `extension` patches the embedded `agy --hub` validator (`PersonalAuthValidator.Validate`). If you launch `agy --hub` directly from the standalone CLI binary (for example `~/.local/bin/agy`), also patch it with `python manager.py --path-extension <path-to-agy> patch extension` — the pristine `.agybak` backup is preserved.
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

1. **Storage Separation:** CLI + App + Extension tokens reside in Windows Credential Manager under `gemini:antigravity` or `gemini:antigravity-unified` (tracked via Antigravity 2.41+'s `~/.gemini/antigravity-unified-session` slot marker). IDE tokens are read from the VS Code global SQLite DB `state.vscdb` (under `antigravityUnifiedStateSync.*` keys).
2. **Secure Persistence:** On `save`, active credentials are read, encoded, and saved back to Windows Credential Manager under unique prefixed names: `agy-manager:account:cli-app:<name>` or `agy-manager:account:ide:<name>`.
3. **Blob Size Limit Bypass:** generic credentials in Credential Manager are limited to 2560 bytes, but the IDE's JSON state can exceed 8 KB. IDE profiles are automatically sharded into 2000-byte pieces and stored as indexed entries (`.../<index>`).
4. **Syncing and Lock Prevention:** Before writing a new profile, the active session is automatically synced to preserve any rotated session keys.
5. **Live Quotas:** The client request and response schema were verified in Windows x64 CLI 1.5.28 and App 2.39.0. The patcher queries Google's `daily-cloudcode-pa.googleapis.com/v1internal:retrieveUserQuotaSummary` endpoint with the `aidev_client` User-Agent header using only the standard library, refreshing an expired OAuth token in memory when needed (for 2.41+ unified sessions, the public `codeassistclient.UnifiedOAuthConfig` client is extracted from the local binary via `gopclntab`). Saved IDE credits/status snapshots are not used as live quota data. This internal API can change; unsupported responses are reported without inventing quota values.
6. **macOS Profile Isolation:** Each profile gets a dedicated app copy with private user data and a unique token file (`~/.gemini/agy-profile-<hash>`). Helper executables receive the required entitlements and local ad-hoc signatures.
7. **Google Sign-In (`login`):** Requests the classic scope set of `language_server` (including `aicode`, without which `SignOutMissingAICodeScope` drops a stored token) with PKCE and a loopback callback, exchanges the code at Google's token endpoint through the same no-redirect, redacting transport as the quota client, and stores `{"token": {access_token, token_type, refresh_token, expiry, expires_in}, "auth_method": "consumer", "id_token_email"}` — no `unified` flag, no `writer_id`. On macOS, it writes through `/usr/bin/security -i` (over `stdin`, never passing tokens in process arguments) with `zalando/go-keyring`'s `go-keyring-base64:` prefix, then clears the `antigravity-unified` slot and `~/.gemini/antigravity-unified-session` marker. In file mode (Linux, or macOS with `AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1`), temporary files are staged, `fsync`ed, and set to mode `0600` before atomically replacing both classic slots — `~/.gemini/jetski-standalone-oauth-token` (App / Extension) and `~/.gemini/antigravity-cli/antigravity-oauth-token` (CLI 1.6+), keeping prior token files and unified siblings in both directories as `*.agybak-<timestamp>` and clearing the shared `~/.gemini/antigravity-unified-session` marker. The callback listener validates `state` and never logs the request line.
</details>

<details>
<summary>🍎 <b>macOS Code Signing & Library Validation</b></summary>

The patcher fully automates the signing pipeline and entitlement management required to run modified applications on macOS:

1. **Signing Order:** Binary patches are applied and verified first, followed by ad-hoc Mach-O signing (`agy` and `language_server`), and finally the outer `.app` bundle is signed inside-out. Each step is validated with `codesign --verify`; any failure triggers an immediate rollback.
2. **Quarantine Removal:** Upon successful signing, `com.apple.quarantine` is recursively stripped from the target `.app` (using Python APIs or the built-in `/usr/bin/xattr`), preventing Gatekeeper from blocking the modified bundle.
3. **Electron & Library Validation:** Signing flags and entitlements are preflight-checked before writing. When Library Validation is active, ad-hoc signing drops the Team ID and conflicts with the Electron Framework. The `--macos-disable-library-validation` flag injects `com.apple.security.cs.disable-library-validation=true` into the main executable's entitlements while preserving Hardened Runtime and existing entitlements.
4. **Backup & Rollback:** Original signing metadata and entitlements are saved in the sibling `*.app.agysignbak` directory. Running `restore` reinstates the original bundle signature once the last patched target is restored.
</details>

---

## <a id="warnings"></a>⚠️ Caveats & Warnings

- **Version Compatibility:** The patcher is only guaranteed to work on the **latest** versions of the applications. It relies on binary signatures tied to specific builds, so on older versions it may fail to locate the required instructions and simply do nothing — the status will show as `unknown` and no file is modified (a safe no-op). Update the app to the latest version if this happens.
- **Updates Overwrite Patches:** Updating any of the applications will overwrite the modified binaries. Re-apply the changes by running `python manager.py patch` again.
- **File Locks & Running Processes:** Make sure all target applications in the corresponding scope (CLI, App, IDE, or the editor with the extension) are completely closed before patching or switching profiles. Otherwise, the OS will block file writes, or the active process may overwrite the restored database credentials from its in-memory cache.
- **Token Security:** Credentials and profiles are stored in Windows Credential Manager and the local SQLite database. Quota checks send access tokens only to Google's quota service and refresh tokens only to Google's OAuth service over HTTPS. Tokens and raw service responses are never printed, redirects are refused, and refreshed credentials are not written back to the saved or active login. No credentials are sent to third-party services. `login` sends the authorization code only to Google's OAuth service over HTTPS, from a listener bound to `127.0.0.1`.
- **Terms of Service:** Modifying proprietary client-side binaries might violate the applications' Terms of Service (ToS). This project is intended solely for educational purposes—use it at your own risk.

---

## <a id="license"></a>📄 License

Distributed under the MIT License. See [LICENSE](LICENSE) for details.
