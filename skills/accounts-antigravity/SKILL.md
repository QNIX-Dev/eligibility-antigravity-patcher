---
name: accounts-antigravity
description: Manage Antigravity account profiles and check quota usage. On Windows, switch between saved CLI/Manager/Extension and IDE sessions, inspect live model quotas, save or remove profiles. On macOS, create, launch, list, and repair isolated desktop profiles.
---

You are managing Antigravity account profiles using the `agy-manager` patcher bundled with this plugin at `"${CLAUDE_PLUGIN_ROOT}/manager.py"`.

## Prerequisites

Before running any command below, locate a usable Python 3.8+ interpreter:
- On macOS / Linux: check `python3`, then `python`.
- On Windows: check `py -3`, then `python`, then `python3`.
- Verify the candidate runs and is Python 3.8+ (for example, `<python> -c "import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)"`).
- If no usable Python 3.8+ interpreter is found, **stop** and report a clear diagnostic: explain that `agy-manager` requires Python 3.8+ on `PATH` and tell the user how to install it (`https://www.python.org/downloads/`, `brew install python` on macOS, their Linux package manager, or `winget install Python.Python.3` on Windows).

Always quote `"${CLAUDE_PLUGIN_ROOT}/manager.py"` so paths with spaces work.

Start by asking the user what they want to do. Use the platform and the options below to guide them.

## macOS: Isolated Desktop Profiles

Each profile is an isolated copy of the Antigravity app with its own credentials, settings, and conversation history.

| Goal | Command |
| :--- | :--- |
| List existing profiles | `<python> "${CLAUDE_PLUGIN_ROOT}/manager.py" accounts manager list` |
| Create a new profile | `<python> "${CLAUDE_PLUGIN_ROOT}/manager.py" accounts manager create <name>` |
| Launch a profile window | `<python> "${CLAUDE_PLUGIN_ROOT}/manager.py" accounts manager open <name>` |
| Repair an outdated profile | `<python> "${CLAUDE_PLUGIN_ROOT}/manager.py" accounts manager repair <name>` |

Ask the user for the profile name when needed. After running any command, show the output and explain the result.

## Windows: Session Switching and Quota Monitoring

There are two independent scopes:
- **`cli-manager`** covers the CLI, Manager, and Extension (shared credential).
- **`ide`** covers the Antigravity IDE (separate VS Code database).

Ask the user which scope they want to work with before proceeding.

| Goal | Command |
| :--- | :--- |
| Check live quota usage | `<python> "${CLAUDE_PLUGIN_ROOT}/manager.py" accounts <scope> usage` |
| List saved profiles | `<python> "${CLAUDE_PLUGIN_ROOT}/manager.py" accounts <scope> list` |
| Show active profile | `<python> "${CLAUDE_PLUGIN_ROOT}/manager.py" accounts <scope> current` |
| Save current session | `<python> "${CLAUDE_PLUGIN_ROOT}/manager.py" accounts <scope> save <name>` |
| Switch to a saved profile | `<python> "${CLAUDE_PLUGIN_ROOT}/manager.py" accounts <scope> use <name>` |
| Rename a profile | `<python> "${CLAUDE_PLUGIN_ROOT}/manager.py" accounts <scope> rename <old> <new>` |
| Remove a profile | `<python> "${CLAUDE_PLUGIN_ROOT}/manager.py" accounts <scope> rm <name>` |
| Sign out locally | `<python> "${CLAUDE_PLUGIN_ROOT}/manager.py" accounts <scope> logout` |

### Quota display guide

When showing quota results, explain the color coding to the user:
- **Green** — quota is healthy.
- **Yellow** — less than 20% remaining.
- **Red / RATE-LIMITED** — quota is exhausted; the model is temporarily unavailable.
- **unavailable** — that quota bucket is not enabled on this account.

## Notes

- Switching profiles is fully offline; it does not call any logout endpoints or revoke tokens on the server.
- On Windows, make sure all Antigravity applications in the relevant scope are closed before switching profiles to avoid file locking or in-memory cache overwrites.
- If a quota check fails for one account, results for other accounts are still shown.
