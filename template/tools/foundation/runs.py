"""Unattended agent runs and alerts that reach a phone.

A project supplies its own prompts, its ALLOWED tool list, its schedule and the name of each person's standing session;
this module runs `claude -p` safely and says truthfully whether an alert reached a phone. Lessons built in:

- A run is told its tool limits up front (`limits_text`), because agents wrap allowed commands in loops, pipes and
  redirects, and one part that is not allowed refuses the whole call. Never fix that by widening the allow list.
- An alert counts as delivered only when the receiving session's own transcript shows PushNotification answered
  "Mobile push requested" without an error. "The message was sent" proves nothing: a session without Remote Control
  swallowed alerts for weeks.
"""

import contextlib
import datetime
import json
import os
import re
import signal
import subprocess
import threading
import time
from pathlib import Path
from typing import NamedTuple

from tools.foundation import seal

# Bounded wait for the receiving session to finish its turn and call PushNotification: 90 s covers a busy turn; an
# idle session, or an immediate failure such as Remote Control inactive, returns as soon as the tool_result lands.
CONFIRM_WAIT = 90
CONFIRM_POLL = 1
SILENT = "no PushNotification confirmation within wait"
PUSH_CONFIRMED = "Mobile push requested"
RC_INACTIVE = "Remote Control inactive"
OTHER_WORDS = "the session pushed other words than the alert's"
PUSH_ASK = "Call PushNotification with exactly the words after the last `Push: `, nothing added or changed."  # sent with each alert
RUN_LIMIT = 4 * 3600  # seconds one claude run may take
UNLOCKED = "a bundle is unlocked on this computer"  # then no agent starts, in any project: it could read the plain files
UNKNOWN = "nobody can tell whether a bundle is unlocked on this computer"  # nor then
GRACE = 5  # seconds between TERM and KILL for a run that hit its limit
SESSION_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9 '_.-]{0,80}")  # a session's name, safe inside the sender's prompt
# A run uses the login, not an API key or another provider, does not inherit another session's identity, and does not
# inherit the switch that changes which account connectors load.
DROP_ENV = re.compile(r"ANTHROPIC_|CLAUDE_CODE_USE_|CLAUDECODE$|CLAUDE_CONFIG_DIR$|ENABLE_CLAUDEAI_MCP_SERVERS$")


def clean_env(env=None):
    return {k: v for k, v in (os.environ if env is None else env).items() if not DROP_ENV.match(k)}


@contextlib.contextmanager
def _on_stop(handler):
    """Give TERM and HUP (a stopped timer job, a closed terminal) to `handler`: by default they end this process at once, which would leave
    claude running without a time limit. One that the caller handles or ignores (nohup) stays as it is."""
    main = threading.current_thread() is threading.main_thread()  # Python lets no other thread set a handler
    ours = [s for s in (signal.SIGTERM, signal.SIGHUP) if main and signal.getsignal(s) == signal.SIG_DFL]
    try:
        for s in ours:
            signal.signal(s, handler)
        yield
    finally:
        for s in ours:
            signal.signal(s, signal.SIG_DFL)


def _run(cmd, timeout, **kw):
    """subprocess.run that, on the time limit (or when this process is told to stop), ends the whole process group (claude's children
    too): TERM, a short grace, then KILL even when the leader already exited (a child may ignore TERM). Raises TimeoutExpired as run
    does, and SystemExit after TERM or HUP."""
    stopped, running = 0, False

    def stop(signum, _frame):
        nonlocal stopped
        stopped = 128 + signum
        if running:  # else it is still starting: there is no process group to end yet
            raise SystemExit(stopped)

    with _on_stop(stop), subprocess.Popen(cmd, start_new_session=True, **kw) as proc:
        try:
            running = True
            if stopped:
                raise SystemExit(stopped)
            out, err = proc.communicate(timeout=timeout)
        except BaseException:  # the run has its own session: nothing else would stop it
            running = False  # a TERM or HUP from here on does not cut this short
            with contextlib.suppress(ProcessLookupError, PermissionError):
                os.killpg(proc.pid, signal.SIGTERM)
            try:
                with contextlib.suppress(subprocess.TimeoutExpired):
                    proc.communicate(timeout=GRACE)
            finally:  # Ctrl-C does not skip it
                with contextlib.suppress(ProcessLookupError, PermissionError):
                    os.killpg(proc.pid, signal.SIGKILL)
            with contextlib.suppress(subprocess.TimeoutExpired):  # a child that left the group may hold the pipes open
                proc.communicate(timeout=GRACE)
            if stopped:
                raise SystemExit(stopped) from None
            raise
    return subprocess.CompletedProcess(cmd, proc.returncode, out, err)


def limits_text(examples):
    """What to tell every unattended run (--append-system-prompt) so it does not ask for what dontAsk denies.
    `examples`: two or three allowed commands, in backticks."""
    return (
        f"Unattended run: a Bash call must be exactly one allowed command, such as {examples}, with no for or while "
        "loop, pipe, &&, ; or redirect: make one call per item. Read files with Read, Glob and Grep, never cat, rg or "
        "cut. A denied call is not retried another way."
    )


def run_result(out):
    """The run's JSON result (claude -p --output-format json) as a dict, or None when unreadable or not an object."""
    try:
        got = json.loads(Path(out).read_text())
    except (OSError, ValueError):
        return None
    return got if isinstance(got, dict) else None


def failed(out):
    """Why a run's JSON result says it did not finish ("" when it did). The exit status alone does not say why, and a run
    that filled the disk exits 0."""
    if (got := run_result(out)) is None:
        return "no result"
    if re.search(r"No space left on device|ENOSPC", str(got.get("result") or "")):
        return "disk full"  # it ran, but what it wrote never reached the records
    subtype = got.get("subtype", "success")
    if subtype == "success":  # a refused login or a rate limit (401, 429) is an error with this subtype
        return "error" if got.get("is_error") else ""
    return str(subtype or "error")


def permission_denials(out):
    """The tool calls a run was denied, as (tool name, short command, file or address) pairs: a run that was refused
    something it needed is a prompt or an allow list to fix, not noise. Empty when the result is unreadable."""
    denied = (run_result(out) or {}).get("permission_denials")
    if not isinstance(denied, list):
        return []
    found = []
    for item in denied:
        if isinstance(item, dict):
            given = item.get("tool_input") if isinstance(item.get("tool_input"), dict) else {}
            what = next((given[k] for k in ("command", "file_path", "notebook_path", "path", "url") if given.get(k)), "")
            found.append((str(item.get("tool_name", "")), str(what)[:120]))
    return found


def held_back():
    """(why, what to do) while no agent may start, else None."""
    try:
        unlocked = seal.unlocked_here()
    except seal.SealError as e:
        return UNKNOWN, str(e)
    return (UNLOCKED, f"make lock first: {', '.join(map(str, unlocked))}") if unlocked else None


def run_claude(claude, prompt, allowed, limits, cwd, out, budget="5", env=None, timeout=RUN_LIMIT,
               setting_sources="project", mcp_config=None, config=None, strict_mcp=True):
    """One unattended `claude -p` run in `cwd`, its JSON result written (mode 0600) to `out`. Returns the exit status,
    124 on the time limit (the run's own, not its scheduler unit's; its child processes end too), 75 when none was started
    because a bundle is, or may be, unlocked on this computer (`failed(out)` says so, the result names the folder or the damaged file).
    `allowed` is a fixed list only when nothing else widens it, so settings and MCP servers are chosen here, not
    inherited: only `setting_sources` load (the project's settings carry its guard hook; the user's own do not), and
    only the servers in `mcp_config` (a JSON file path, or None for none). Because the user's own settings do not load,
    the project's .claude/settings.json must carry its deny rules and guard hook. `config`: the login's config dir
    (CLAUDE_CONFIG_DIR) for a non-default profile; it is never inherited from `env`. `strict_mcp=False` loads EVERY
    MCP source (all the account's connectors and any user or project .mcp.json server, which runs code), not only the
    ones `allowed` names: use it only when the project accepts that. `setting_sources` containing "user" also brings
    the user's allow rules and hooks, not just deny rules, so `allowed` is then no longer the whole story."""
    if prompt.startswith("-"):
        raise ValueError("a prompt must not start with '-'")
    cmd = [claude, "-p", prompt, "--permission-mode", "dontAsk", "--allowedTools", *allowed,
           "--setting-sources", setting_sources, *(["--strict-mcp-config"] if strict_mcp else []),
           *(["--mcp-config", str(mcp_config)] if mcp_config else []),
           "--append-system-prompt", limits, "--output-format", "json", "--max-budget-usd", str(budget),
           "--no-session-persistence"]  # fmt: skip
    env = clean_env(env)
    if config:
        env["CLAUDE_CONFIG_DIR"] = str(config)
    with open(os.open(out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
        if held := held_back():
            json.dump({"subtype": held[0], "is_error": True, "result": held[1]}, f)
            return 75
        try:
            return _run(cmd, timeout, cwd=cwd, env=env, stdin=subprocess.DEVNULL, stdout=f).returncode
        except subprocess.TimeoutExpired:
            return 124


class Sent(NamedTuple):
    """Outcome of send(): ok only when the transcript confirms PushNotification requested the mobile push."""

    ok: bool
    reached: bool = False  # the message reached the session's inbox, whatever happened after
    why: str = ""

    def __bool__(self):
        return self.ok


def unconfirmed_note(why):
    if why == OTHER_WORDS:
        return f"reached, but the push was not confirmed ({why}: it must push them unchanged)"
    hint = (
        f"{RC_INACTIVE}: run /remote-control in that session"
        if why == RC_INACTIVE
        else "run /remote-control in that session if Remote Control is inactive"
    )
    return f"reached, but the push was not confirmed ({hint})"


def send(config, session, text, claude, state_dir, wait=None):
    """Send `text` to the session named `session` under `config`'s account (None: the default login) and wait for that
    session's transcript to confirm PushNotification requested the mobile push. The text also goes in a notice file
    under `state_dir`/notices, a record. The receiving session pushes the words after the last `Push: ` in `text`,
    without the space around them, and is told so in a line before the marker; only a push of exactly those words
    confirms. They must not be empty."""
    if not SESSION_NAME.fullmatch(session):
        raise ValueError(f"not a session name: {session!r}")
    head, cue, push = text.rpartition(" Push: ")
    push = push.strip()
    if not cue or not push or "Push: " in push:  # a later marker: the session would push only what follows it
        return Sent(False, False, "the text needs one ` Push: `, then the words for the phone")
    notices = Path(state_dir) / "notices"
    notices.mkdir(mode=0o700, parents=True, exist_ok=True)
    notices.chmod(0o700)
    slug = re.sub(r"[^A-Za-z0-9_-]", "_", session)
    for n in range(100):  # two notices in the same microsecond: the next name
        notice = notices / f"{datetime.datetime.now():%Y-%m-%dT%H%M%S%f}{f'-{n}' if n else ''}-{slug}.txt"
        try:
            fd = os.open(notice, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            continue
        break
    else:
        return Sent(False)
    with open(fd, "w") as f:
        f.write(f"{text}\n")
    if held := held_back():
        return Sent(False, False, held[0])
    env = clean_env()
    if config:
        env["CLAUDE_CONFIG_DIR"] = str(config)
    said = f"{head} {PUSH_ASK} Notice file: {notice}.{cue}{push}"
    prompt = (
        f'Call SendMessage once, to the session named exactly "{session}", with exactly this text, then stop:\n{said}'
    )
    since = time.time() - 1
    try:
        done = _run(
            [claude, "-p", prompt, "--permission-mode", "dontAsk", "--allowedTools", "SendMessage",
             "--setting-sources", "", "--strict-mcp-config",
             "--output-format", "stream-json", "--verbose", "--max-budget-usd", "1", "--no-session-persistence"],
            300, cwd=notices, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True,
        )  # fmt: skip
    except (OSError, subprocess.TimeoutExpired):
        return Sent(False)
    if not took(done.stdout.splitlines(), session):
        return Sent(False)
    return wait_push(Path(config) if config else Path.home() / ".claude", notice, push, since, wait)


def wait_push(config_dir, notice, push, since, wait=None):
    """Poll `config_dir`/projects/*/*.jsonl changed since `since` for PushNotification confirmation after `notice`."""
    notice_str = str(notice)
    deadline = time.monotonic() + (CONFIRM_WAIT if wait is None else wait)
    while True:
        candidates, said = [], SILENT
        for p in Path(config_dir).glob("projects/*/*.jsonl"):
            with contextlib.suppress(OSError):
                mtime = p.stat().st_mtime
                if mtime >= since:
                    candidates.append((mtime, p))
        candidates.sort(reverse=True)
        for _, path in candidates:
            status, why = transcript_push(path, notice_str, push)
            if status == "confirmed":
                return Sent(True, True)
            if status == "failed":
                return Sent(False, True, why)
            said = why or said  # still pending: the exact push may yet come
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return Sent(False, True, said)
        time.sleep(min(CONFIRM_POLL, remaining))


def _result_text(content):
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return " ".join(p.get("text", "") for p in content if isinstance(p, dict))
    return str(content or "")


def _json(line):
    with contextlib.suppress(ValueError):
        return json.loads(line)


def _parts(line):
    """(event type, its content parts) of one line of a transcript or of a stream-json output; no parts for anything else."""
    event = _json(line)
    message = event.get("message") if isinstance(event, dict) else None
    content = message.get("content") if isinstance(message, dict) else None
    if not isinstance(content, list):
        return None, []
    return event.get("type"), [p for p in content if isinstance(p, dict)]


def _calls(kind, parts, tool):
    """(id, input) of every call of `tool` among an assistant event's parts."""
    return [(p["id"], p["input"]) for p in parts if kind == "assistant" and p.get("type") == "tool_use" and p.get("name") == tool
            and isinstance(p.get("id"), str) and isinstance(p.get("input"), dict)]


def _results(kind, parts, ids):
    """The results, among a user event's parts, of the calls with these ids."""
    return [p for p in parts if kind == "user" and p.get("type") == "tool_result" and isinstance(p.get("tool_use_id"), str)
            and p["tool_use_id"] in ids]


def transcript_push(path, notice_str, push):
    """What a session transcript says of the first PushNotification of exactly the words `push` after `notice_str`: other
    pushes, and any later one of these words, say nothing about this notice (a later success must not rescue an
    earlier failure). Returns ('confirmed', ''), ('failed', why), ('pending', '' or OTHER_WORDS) or ('absent', '')."""
    if not push:
        return ("absent", "")  # a push with no words delivers nothing
    seen_notice, call, pushed = False, None, False
    escaped = notice_str.replace("/", "\\/")
    try:
        with Path(path).open(encoding="utf-8", errors="replace") as f:
            for line in f:
                if not seen_notice:
                    seen_notice = (notice_str in line or escaped in line) and _json(line) is not None
                    continue
                kind, parts = _parts(line)
                if call is None:
                    calls = _calls(kind, parts, "PushNotification")
                    pushed = pushed or bool(calls)
                    call = next((i for i, given in calls if str(given.get("message", "")).strip() == push), None)
                for part in _results(kind, parts, {call}):
                    text = _result_text(part.get("content"))
                    if not part.get("is_error") and PUSH_CONFIRMED in text:
                        return ("confirmed", "")
                    return ("failed", RC_INACTIVE if RC_INACTIVE in text else "push not sent")
    except OSError:
        return ("absent", "")
    return ("pending" if seen_notice else "absent", OTHER_WORDS if pushed and call is None else "")


def took(lines, session):
    """Whether the sender's stream-json `lines` show SendMessage called with `to` exactly `session` and that same call's
    result saying the message reached the session's inbox. Another call's success, or one to another session, is not it,
    and neither is a name with a ref ("Name [ab12]")."""
    calls = set()
    for line in lines:
        kind, parts = _parts(line)
        calls |= {i for i, given in _calls(kind, parts, "SendMessage") if given.get("to") == session}
        if any(not p.get("is_error") and re.search(r'\\*"success\\*"\s*:\s*true', json.dumps(p.get("content")))
               for p in _results(kind, parts, calls)):
            return True
    return False
