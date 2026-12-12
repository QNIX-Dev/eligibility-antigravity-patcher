---
name: status-antigravity
description: Check the current patch status of all detected Antigravity applications (CLI, Manager, IDE, Extension). Use this to see what is patched, unpatched, or not found before deciding to patch or restore.
---

You are checking the patch status of Antigravity applications using the `agy-manager` patcher bundled with this plugin at `"${CLAUDE_PLUGIN_ROOT}/manager.py"`.

## Steps

1. Locate a usable Python 3.8+ interpreter:
   - On macOS / Linux: check `python3`, then `python`.
   - On Windows: check `py -3`, then `python`, then `python3`.
   - Verify the candidate runs and is Python 3.8+ (for example, `<python> -c "import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)"`).
   - If no usable Python 3.8+ interpreter is found, **stop** and report a clear diagnostic: explain that `agy-manager` requires Python 3.8+ on `PATH` and tell the user how to install it (`https://www.python.org/downloads/`, `brew install python` on macOS, their Linux package manager, or `winget install Python.Python.3` on Windows).

2. Run (always quoting `"${CLAUDE_PLUGIN_ROOT}/manager.py"` so paths with spaces work):
   ```
   <python> "${CLAUDE_PLUGIN_ROOT}/manager.py" status
   ```

3. Present the results clearly for each target:
   - `patched` — the application has been patched successfully.
   - `unpatched` — the application is installed but not yet patched. Suggest running `/antigravity-patcher:patch-antigravity`.
   - `not found` — the application was not detected automatically. Mention that a custom path can be provided via `--path-<target>` if it is installed in a non-standard location.

4. If all detected targets are unpatched, suggest `/antigravity-patcher:patch-antigravity`.
5. If all detected targets are patched, confirm everything is in order.
6. If some are patched and some are not, highlight the difference and suggest patching the remaining ones.
