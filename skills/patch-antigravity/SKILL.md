---
name: patch-antigravity
description: Patch Antigravity Manager, CLI, IDE, or Extension to bypass location restrictions. Use after installing or updating Antigravity.
---

You are patching the Antigravity application using the `agy-manager` patcher bundled with this plugin at `"${CLAUDE_PLUGIN_ROOT}/manager.py"`.

## Steps

1. Locate a usable Python 3.8+ interpreter:
   - On macOS / Linux: check `python3`, then `python`.
   - On Windows: check `py -3`, then `python`, then `python3`.
   - Verify the candidate runs and is Python 3.8+ (for example, `<python> -c "import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)"`).
   - If no usable Python 3.8+ interpreter is found, **stop** and report a clear diagnostic: explain that `agy-manager` requires Python 3.8+ on `PATH` and tell the user how to install it (`https://www.python.org/downloads/`, `brew install python` on macOS, their Linux package manager, or `winget install Python.Python.3` on Windows).

2. Run status to detect installed targets and their current patch state (always quoting `"${CLAUDE_PLUGIN_ROOT}/manager.py"` so paths with spaces work):
   ```
   <python> "${CLAUDE_PLUGIN_ROOT}/manager.py" status
   ```

3. Inspect the output:
   - If the target shows `unpatched` → proceed to patch.
   - If the target shows `patched` → inform the user it is already patched and stop.
   - If the target shows `not found` → inform the user the application was not detected and suggest using `--path-<target>` to specify the path manually.

4. Run the normal patch command **without** `--macos-disable-library-validation`:
   To patch a specific target (`cli`, `manager`, `ide`, or `extension`):
   ```
   <python> "${CLAUDE_PLUGIN_ROOT}/manager.py" patch <target>
   ```
   To patch all detected targets at once:
   ```
   <python> "${CLAUDE_PLUGIN_ROOT}/manager.py" patch
   ```
   Never silently add `--macos-disable-library-validation` to either individual-target or patch-all commands.

5. If patching fails on macOS with a Library Validation diagnostic (for example, `Electron Library Validation would reject bundled frameworks after ad-hoc signing` asking to rerun with `--macos-disable-library-validation`):
   - Show the diagnostic to the user.
   - Explain the trade-off clearly: ad-hoc signing removes the main executable's Team ID so macOS Electron Library Validation rejects bundled frameworks; passing `--macos-disable-library-validation` adds `com.apple.security.cs.disable-library-validation=true` only to the main executable's entitlements (preserving other entitlements, identifier, signing flags, and Hardened Runtime, without re-signing frameworks or helpers), which permits that executable to load libraries with other or no signatures.
   - Ask the user for **explicit opt-in** before retrying with `--macos-disable-library-validation`. Only if the user explicitly confirms, run:
     ```
     <python> "${CLAUDE_PLUGIN_ROOT}/manager.py" --macos-disable-library-validation patch <target>
     ```

6. Run status again and confirm all targeted applications show `patched`:
   ```
   <python> "${CLAUDE_PLUGIN_ROOT}/manager.py" status
   ```

7. Report the result:
   - On success: tell the user to restart Antigravity for changes to take effect.
   - On failure: show the full error output and suggest checking if the app is closed (or macOS App Management permissions if `Operation not permitted` occurs).

## Notes

- Backups are created automatically as `*.agybak` and (on macOS) `*.app.agysignbak`.
- To revert: use `/antigravity-patcher:restore-antigravity`.
- If the app was updated, patches are overwritten — just run `/antigravity-patcher:patch-antigravity` again.
- `--macos-disable-library-validation` only modifies the main executable's entitlements when explicitly requested; it does not affect other frameworks or helpers.
