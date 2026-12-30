# Unattended runs and alerts

`tools/foundation/runs.py` runs an agent on a timer and says truthfully whether an alert reached a phone. The project
supplies its prompts, its `ALLOWED` tool list, its schedule and the name of each person's standing session.

## Rules the module enforces

1. A run is `claude -p` under `--permission-mode dontAsk` with a fixed `--allowedTools` list. Each command of a loop,
   pipe, `&&` or `;` is matched on its own: the call passes when all are allowed, so an entry also allows combinations
   of what is listed. One command that is not allowed, or a redirect to a file, refuses the whole call. Do not fix a
   denial by widening the list (loosening limits is the owner's decision). Tell the run its limits up front with
   `limits_text(examples)` through `--append-system-prompt`, and name allowed commands as examples.
2. `run_claude` drops `ANTHROPIC_*`, `CLAUDE_CODE_USE_*`, `CLAUDECODE`, `CLAUDE_CONFIG_DIR` and `ENABLE_CLAUDEAI_MCP_SERVERS` from the environment (a
   run uses the login; pass `config=` for a non-default profile). It loads only `--setting-sources project`, not the
   answers saved in `settings.local.json`, and
   only the MCP servers of `mcp_config` (`--strict-mcp-config`): `ALLOWED` is fixed only when nothing else widens it.
   A project whose `ALLOWED` names account connectors (claude.ai ones) may pass `strict_mcp=False`, but that loads
   EVERY MCP source (all account connectors and the user's and project's `.mcp.json` servers, which run code), not just
   the named ones. Connectors load only when `strict_mcp=False`, the account has them connected and
   `ENABLE_CLAUDEAI_MCP_SERVERS` is not inherited as false (it is dropped, so the account default applies). Adding `"user"` to `setting_sources` brings the user's allow rules and hooks as well as deny rules,
   so `ALLOWED` is then no longer fixed. Each is a loosening: the owner decides, and the project records why.
   The user's own settings do not load, so the project's `.claude/settings.json` must carry its deny rules and guard
   hook. At its time limit the whole process group ends (TERM, then KILL); the result file is mode 0600 and the status
   is 124. It also ends when the runner gets Ctrl-C, TERM or HUP (in its main thread). A run cut short by its budget or an error exits 1:
   `failed(out)` says why, and also finds a full disk, which exits 0.
   While a sealed bundle is unlocked on this computer, in any project, no run starts (status 75, `failed(out)` says so, the
   result names the folder), and `send()` returns without `reached`: the plain files lie open until it is locked. The same while the list of
   approvals of a project, which says where to look, is damaged. A project whose `<PREFIX>_CONFIG` is not a folder in `~/.config` is not
   looked at from the others: do not move that folder on a computer with unattended runs.
3. After every run, record `permission_denials(out)` (the tool, and the command, file or address). A denial is a prompt or allow list to fix, not noise.
4. An alert is delivered only when `send()` returns `ok`: the receiving session's own transcript shows
   `PushNotification` answered "Mobile push requested" with no error. `reached` without `ok` means the message arrived
   but no phone push was confirmed: usually Remote Control is inactive in that session (`/remote-control`). The first push
   of exactly the alert's words after the notice decides (a message that adds to them or changes them does not count);
   a later success never rescues an earlier failure. Two notices with the same words cannot be told apart: the push that
   one of them caused can be counted for the other.
5. Alert text passes through a model to a lock screen: no names, values, codes or dates; one `Push: ` marker, last.
6. Wait once per silent session per run (`send(..., wait=0)` for the rest), so one dead session does not hold up the
   others. A session name is checked against `SESSION_NAME`, the SendMessage call must name exactly that session, and an
   empty `Push:` is refused. The name must match exactly: "Name [ref]" counts as not reached.
7. Test delivery end to end after any change to sessions, accounts or this module, and tell the person to confirm the
   phone got it.

## A project provides

- `ALLOWED` (tool patterns) and the text of `limits_text(...)`.
- The prompt of each run, its budget and its schedule (render launchd or systemd units from data; never hand-edit).
- The session name for each person (`send(config, session, ...)` takes it as given) and where each person's login lives.
- A standing instruction to each receiving session to call `PushNotification` with exactly the words after the last
  `Push: ` of an alert. `send()` says so in a line before the marker, but a message from another session is not an
  instruction by itself.
- A gate before the run (the project's checks) and a save after it.
