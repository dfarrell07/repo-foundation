"""Value-shape scan of plain text (shared engine file: change it in repo-foundation).

Two parts that share this module:
- `scan_text(text)` and `scan_files(root, paths)`: advisory scan of committed plain text for values that look like secrets or
  personal numbers; it only guesses from shape and its callers warn, never fail.
- `scan_message(raw, words, root)`: the commit-msg hook's scan of a commit message, which is published with the history. It refuses
  a secret-shaped value on any line, and a sealed word on the kept lines (a path into a folder of unsealed data (by shape), the
  approval store, a path to an identity or key file, a word from policy.toml `[scan] words` or the untracked
  .git/info/scan-words). Findings name the kind and the line, never the matched text.
Standard library only."""

import fnmatch
import re
import subprocess
import tomllib
from pathlib import Path

AGE_SECRET = re.compile(r"AGE-SECRET-KEY-1[A-Z0-9]{8,}")  # an age secret key, as age-keygen prints it

TEXT_SUFFIXES = (".md", ".yml", ".yaml", ".toml", ".txt", ".json")

SHAPES = (
    ("an age secret key", re.compile(r"AGE-SECRET-KEY-", re.I)),
    ("a long base64 run", re.compile(r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/]{40,}={0,2}(?![A-Za-z0-9+/=_-])")),
    ("a long hex run", re.compile(r"(?<![0-9A-Za-z])[0-9a-fA-F]{32,}(?![0-9A-Za-z])")),
    ("a social-security-like number", re.compile(r"(?<![\d-])\d{3}-\d{2}-\d{4}(?![\d-])")),
    ("a phone-like number", re.compile(r"(?<![\w.-])(?:\+?\d{1,2}[ .-])?\(?\d{3}\)?[ .-]\d{3}[ .-]\d{4}(?![\w-])")),
    ("an IBAN-like number", re.compile(r"(?<![A-Za-z0-9])[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){3,7}(?: ?[A-Z0-9]{1,3})?(?![A-Za-z0-9])")),
)


def scan_text(text):
    """The kinds of secret-looking value in `text`, each once, in a fixed order."""
    return [name for name, rx in SHAPES if rx.search(text)]


def secret_key_files(root):
    """Repo-relative files under `root` (the tracked ones; every file of an exported copy that has no .git) that hold an age
    secret key. A hard failure wherever it is: a published secret key is lost for good."""
    tracked = tracked_paths(root)
    if tracked is None:
        tracked = {p.relative_to(root).as_posix() for p in Path(root).rglob("*") if p.is_file() and not p.is_symlink()}
    out = []
    for p in sorted(tracked):
        path = Path(root) / p
        try:
            if path.is_symlink() or not path.is_file() or path.stat().st_size > 20 * 1024 * 1024:
                continue
            if AGE_SECRET.search(path.read_bytes().decode("latin-1")):
                out.append(p)
        except OSError:
            continue
    return out


def scan_files(root, paths):
    """`path: looks like <kind>` lines for the repo-relative text `paths` under `root`."""
    out = []
    for p in paths:
        if not p.lower().endswith(TEXT_SUFFIXES):
            continue
        try:
            text = (Path(root) / p).read_text(errors="replace")
        except OSError:
            continue
        out += [f"{p}: looks like {kind}" for kind in scan_text(text)]
    return out


# Commit messages (the commit-msg hook): shapes with few false positives in prose, so not the advisory SHAPES above (a git
# commit id is a long hex run). Run on every line of the message, comment lines and lines after a scissors line included: with
# `git commit -m/-F` git keeps those lines in the message.
MESSAGE_SHAPES = (
    ("a private key block", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY")),
    ("an age secret key or plugin identity", re.compile(r"AGE-(?:SECRET-KEY|PLUGIN-[A-Z0-9]+)-1[A-Z0-9]{8,}")),
    ("an AWS access key id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("a GitHub token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})")),
    ("a Slack token", re.compile(r"\bxox[abeprs]-[A-Za-z0-9-]{10,}")),
    # 20 or more key characters with a digit and a letter among them: `sk-learn-pipeline-helpers` in prose has no digit
    ("an API key (sk-...)", re.compile(r"\bsk-(?:(?:ant|proj)-)?(?=[A-Za-z0-9_-]*\d)(?=[A-Za-z0-9_-]*[A-Za-z])[A-Za-z0-9_-]{20,}")),
    ("a JSON web token", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")),
    ("a credential in a URL", re.compile(r"\b[a-z][a-z0-9+.-]*://[^\s/:@]+:[^\s/@]{3,}@")),
)

# Sealed words. Not matched as free text (a branch `private/topic`, a URL with /private/, `identity.py` are prose): a path is a
# whole whitespace-separated word that has the shape of a path into a folder of unsealed data (`<units_dir>/<name>/unlocked/...`, or
# one that starts with unlocked/, private/ or originals/) or into such a folder that exists, or the shape of a path to an
# identity or key file. The approval store is the engine's own fixed folder.
DENIED_DIRS = ("unlocked", "private", "originals")
KEY_FILE_PATTERNS = ("identity*", "*.key", "*.pem")
def approval_store(root):
    """The approval store's folder, `.config/<project name>` (policy.toml [repo] name), as a pattern for a commit message."""
    try:
        with open(Path(root) / "policy.toml", "rb") as f:
            name = tomllib.load(f).get("repo", {}).get("name")
    except (OSError, ValueError):
        name = None
    name = name or (Path(root).resolve().name.lower() if root is not None else "")
    return re.compile(rf"(?<![\w.-])\.config/{re.escape(name)}(?:/|\b)") if name else None


TRAILING = ".,;:!?)]}>\"'`"


def is_comment(line):
    return line.startswith("#")


def message_lines(raw):
    """(number, text, kept) for every line: `kept` is false for comment lines and for everything after a scissors line, which git
    drops only with an editor or --cleanup=strip. Words and paths are checked on kept lines only; secret shapes on all lines."""
    scissored = False
    out = []
    for number, line in enumerate(raw.splitlines(), 1):
        scissored = scissored or line.startswith("# ------------------------ >8")
        out.append((number, line, not scissored and not is_comment(line)))
    return out


def tracked_paths(root):
    """Repo-relative paths git tracks, staged ones included (None when root is not a git work tree)."""
    try:
        done = subprocess.run(["git", "-C", str(root), "ls-files", "-z"], capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return None
    return {p for p in done.stdout.split("\0") if p} if done.returncode == 0 else None


LEADING = "`\"'(<[{"
MERGE_LINE = re.compile(r"Merge (?:branch|remote-tracking branch|pull request|tag) ")  # git's own text: a branch name is no path
SYSTEM_PATH = re.compile(r"/private/(?:var|tmp|etc)(?:/|$)")  # where macOS keeps /var, /tmp and /etc


def path_words(line):
    if MERGE_LINE.match(line):
        return
    for word in line.split():
        word = word.lstrip(LEADING).rstrip(TRAILING)
        if SYSTEM_PATH.match(word):
            continue
        if word and "://" not in word and "@" not in word and re.match(r"[\w.~/-]", word[0]):
            yield word


def units_dir_name(root):
    """policy.toml [repo] units_dir (default "units"); None when there is no root to ask."""
    if root is None:
        return None
    try:
        with open(Path(root) / "policy.toml", "rb") as f:
            return tomllib.load(f).get("repo", {}).get("units_dir") or "units"
    except (OSError, ValueError):
        return "units"


# The engine's identity files are `identity-<bundle>.txt` (seal.BUNDLES; this file runs alone, so the names are repeated: a test compares
# them). Any other `identity*` name that is not there, or holds no key, is a document (`docs/identity-model.txt`).
IDENTITY_FILE = re.compile(r"identity(?:-(?:human|agent|inventory))?(?:\.\w+)?")
CODE_SUFFIXES = (".py", ".md", ".js", ".ts", ".go", ".rs", ".sh", ".yml", ".yaml", ".toml")


def holds_key(root, rel):
    """True for a file in this checkout that holds an age secret key."""
    if root is None:
        return False
    path = Path(root) / rel
    try:
        return path.is_file() and not path.is_symlink() and bool(AGE_SECRET.search(path.read_text(errors="replace")))
    except OSError:
        return False


def holds_no_key(root, rel):
    """True for a file in this checkout that holds no age secret key (a doc named `identity-model.txt`); a file that is not there, or
    that holds a key, still counts as a key file. Used for `identity*` names only: a `.key` or `.pem` is a key whatever it holds."""
    if root is None:
        return False
    path = Path(root) / rel
    try:
        return path.is_file() and not path.is_symlink() and not AGE_SECRET.search(path.read_text(errors="replace"))
    except OSError:
        return False


def path_findings(line, root, tracked):
    """A path is judged by its shape: `<units_dir>/<name>/(unlocked|private|originals)/...`, a path that starts with one of those
    folders, or any path (with a folder part) to an identity or key file; also a folder that exists on disk, and a tracked file."""
    found = []
    units = units_dir_name(root)
    for word in path_words(line):
        rel = word[2:] if word.startswith("./") else word
        parts = rel.split("/")
        shaped = len(parts) > 1 and parts[0].casefold() in DENIED_DIRS
        shaped = shaped or (len(parts) > 2 and parts[2].casefold() in DENIED_DIRS and (units is None or parts[0] == units))
        on_disk = False
        for i, part in enumerate(parts[:-1]):  # a folder name is followed by "/"
            if part.casefold() in DENIED_DIRS:
                on_disk = root is None or (Path(root) / "/".join(parts[: i + 1])).is_dir()
                break
        if shaped or on_disk:
            found.append("a path into a folder of unsealed data")
        name = parts[-1].casefold()
        is_key = any(fnmatch.fnmatchcase(name, pat) for pat in KEY_FILE_PATTERNS) and not name.endswith(CODE_SUFFIXES)
        doc = name.startswith("identity") and (holds_no_key(root, rel) or (not IDENTITY_FILE.fullmatch(name) and not holds_key(root, rel)))
        if is_key and (len(parts) > 1 or word != rel or (tracked is not None and rel in tracked)) and not doc:
            found.append("an identity or key file")
    return found


WORD_LEFT = r"(?:(?<![A-Za-z0-9])|(?-i:(?<=[a-z0-9])(?=[A-Z])))"
WORD_RIGHT = r"(?:s?(?![A-Za-z0-9])|(?-i:(?<=[a-z0-9])(?=[A-Z])))"


# An id from a unit's inventory bundle (a box or an item: at least one digit among the four characters, so `box-shadow`-like
# words do not count). It points into private data, so it does not belong in a commit message or a branch name. File contents
# are not scanned for it: plain files may name these ids.
INVENTORY_ID = re.compile(r"(?<![A-Za-z0-9])(?:box|it)-(?=[a-z]{0,3}[0-9])[a-z0-9]{4}(?![A-Za-z0-9])", re.I)


def keeps_inventory(root):
    """True when the id rule applies: a unit of this repository has an inventory bundle (or no repository is given). A project
    that does not use the bundle is unaffected."""
    if root is None:
        return True
    units = units_dir_name(root)
    if not isinstance(units, str) or not units:  # a bad value is the gate's to report; the hook must not crash on it
        units = "units"
    return any((Path(root) / units).glob("*/sealed/inventory.*"))


def names_inventory_id(text, root=None):
    return keeps_inventory(root) and INVENTORY_ID.search(text) is not None


def scan_message(raw, words=(), root=None):
    """Findings for a commit message file's text, as "line N: <kind>" (the matched text is never repeated). `root` is the
    repository: without it a path is judged by its shape alone and key files are not checked."""
    # a whole part: `_`, `-`, spaces and a camelCase step separate parts and a plural s counts, so `alarm_panel`, `alarmPanel` and
    # `alarms` hit and `alarmist` does not (the same pattern as word_pattern in guard.py)
    extra = [re.compile(WORD_LEFT + r"[-_\s.]+".join(re.escape(x) for x in re.split(r"[-_\s.]+", w.strip())) + WORD_RIGHT, re.I)
             for w in words if w and w.strip()]
    tracked = tracked_paths(root) if root is not None else None
    store = approval_store(root) if root is not None else None
    inventory = keeps_inventory(root)
    found = []
    for number, line, kept in message_lines(raw):
        kinds = [kind for kind, pattern in MESSAGE_SHAPES if pattern.search(line)]
        if kept:
            kinds += path_findings(line, root, tracked)
            if store is not None and store.search(line):
                kinds.append("a path into the approval store")
            kinds += ["a project word" for pattern in extra if pattern.search(line)]
            if inventory and INVENTORY_ID.search(line):
                kinds.append("an inventory id")
        found += [f"line {number}: {kind}" for kind in dict.fromkeys(kinds)]
    return found
