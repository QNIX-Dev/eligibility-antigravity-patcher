---
name: restore-antigravity
description: Restore Antigravity Manager, CLI, IDE, or Extension to their original unpatched state. Use this after a failed patch, before uninstalling, or to revert changes.
---

You are restoring the Antigravity application to its original state using the `agy-manager` patcher bundled with this plugin at `"${CLAUDE_PLUGIN_ROOT}/manager.py"`.

## Steps

1. Locate a usable Python 3.8+ interpreter:
   - On macOS / Linux: check `python3`, then `python`.
   - On Windows: check `py -3`, then `python`, then `python3`.
   - Verify the candidate runs and is Python 3.8+ (for example, `<python> -c "import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)"`).
   - If no usable Python 3.8+ interpreter is found, **stop** and report a clear diagnostic: explain that `agy-manager` requires Python 3.8+ on `PATH` and tell the user how to install it (`https://www.python.org/downloads/`, `brew install python` on macOS, their Linux package manager, or `winget install Python.Python.3` on Windows).

2. Run status to show the current patch state of all detected targets (always quoting `"${CLAUDE_PLUGIN_ROOT}/manager.py"` so paths with spaces work):
   ```
   <python> "${CLAUDE_PLUGIN_ROOT}/manager.py" status
   ```

3. If all targets already show `unpatched` or `not found`, inform the user there is nothing to restore and stop.

4. Run the restore command:
   ```
   <python> "${CLAUDE_PLUGIN_ROOT}/manager.py" restore
   ```

5. Run status again and confirm all previously patched targets now show `unpatched`:
   ```
   <python> "${CLAUDE_PLUGIN_ROOT}/manager.py" status
   ```

6. Report the result clearly:
   - On success: tell the user the original files have been restored and Antigravity should be restarted.
   - On failure: show the full error output. Remind the user that backup files (`*.agybak` and `*.app.agysignbak` on macOS) must be present for restoration to work. If they were deleted manually, restoration is not possible.

## Notes

- On macOS, `restore` also reinstates the original bundle signature from `*.app.agysignbak`.
- Backup files are created automatically when patching. If the app was updated after patching, the backups may be for an older version.
- After restoring, re-patching is possible at any time with `/antigravity-patcher:patch-antigravity`.
