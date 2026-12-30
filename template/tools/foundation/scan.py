"""Value-shape scan of plain text (shared engine file: change it in repo-foundation).

Two parts that share this module:
- `scan_text(text)` and `scan_files(root, paths)`: advisory scan of committed plain text for values that look like secrets or
  personal numbers; it only guesses from shape and its callers warn, never fail.
- `scan_message(raw, words, root)`: the scan of a commit message, which is published with the history: by the commit-msg hook and, as
  `published`, by the push and CI scan. It refuses a secret-shaped value on any line, and a sealed word on the kept lines (a path
  into a folder of unsealed data (by shape), the approval store, a path to an identity or key file, a word from policy.toml `[scan]
  words` or the untracked .git/info/scan-words). Findings name the kind and the line, never the matched text.
Standard library only."""

import re
import subprocess
from pathlib import Path

from .guard import (  # noqa: F401  (WORD_*: a project may use them)
    DENIED_DIRS, WORD_LEFT, WORD_RIGHT, key_name, load_policy, word_hit, word_pattern,
)

AGE_SECRET = re.compile(r"AGE-SECRET-KEY-(?:PQ-)?1[A-Z0-9]{8,}")  # an age secret key, classic or post-quantum, as age-keygen prints it

# What no file, diff or message may hold: shapes that hardly ever occur by chance or in prose. A test or a page that needs one builds
# it from parts.
FILE_SHAPES = (
    ("an age secret key", AGE_SECRET),
    ("a private key block", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY")),
    ("an AWS access key id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("a GitHub token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})")),
    ("a Slack token", re.compile(r"\bxox[abeprs]-[A-Za-z0-9-]{10,}")),
)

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


def secret_kinds(text):
    """The kinds of secret in a file's text or a diff, each once."""
    return [kind for kind, pattern in FILE_SHAPES if pattern.search(text)]


def secret_files(root):
    """(path, kind) for the files under `root` (the tracked ones; every file of an exported copy that has no .git) that hold a
    private key or a token. A hard failure wherever it is: a published secret is lost for good."""
    tracked = tracked_paths(root)
    if tracked is None:
        tracked = {p.relative_to(root).as_posix() for p in Path(root).rglob("*") if p.is_file() and not p.is_symlink()}
    out = []
    for p in sorted(tracked):
        path = Path(root) / p
        try:
            if path.is_symlink() or not path.is_file() or path.stat().st_size > 20 * 1024 * 1024:
                continue
            out += [(p, kind) for kind in secret_kinds(path.read_bytes().decode("latin-1"))]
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
    *FILE_SHAPES,
    ("an age plugin identity", re.compile(r"AGE-PLUGIN-[A-Z0-9]+-1[A-Z0-9]{8,}")),
    # 20 or more key characters with a digit and a letter among them: `sk-learn-pipeline-helpers` in prose has no digit
    ("an API key (sk-...)", re.compile(r"\bsk-(?:(?:ant|proj)-)?(?=[A-Za-z0-9_-]*\d)(?=[A-Za-z0-9_-]*[A-Za-z])[A-Za-z0-9_-]{20,}")),
    ("a JSON web token", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")),
    ("a credential in a URL", re.compile(r"\b[a-z][a-z0-9+.-]*://[^\s/:@]+:[^\s/@]{3,}@")),
)

# Sealed words. Not matched as free text (a branch `private/topic`, a URL with /private/, `identity.py` are prose): a path is a
# whole whitespace-separated word that has the shape of a path into a folder of unsealed data (`<units_dir>/<name>/unlocked/...`, or
# one that starts with unlocked/, private/ or originals/) or into such a folder that exists, or the shape of a path to an
# identity or key file. The approval store is the engine's own fixed folder.
TRAILING = ".,;:!?)]}>\"'`"


def message_lines(raw, published=False):
    """(number, text, kept) for every line: `kept` is false for comment lines and for everything after a scissors line, which git
    drops only with an editor or --cleanup=strip. Words and paths are checked on kept lines only; secret shapes on all lines.
    A message that is already in a commit is `published`: what git dropped is gone, so every line that is there is kept."""
    scissored = False
    out = []
    for number, line in enumerate(raw.splitlines(), 1):
        scissored = scissored or line.startswith("# ------------------------ >8")
        out.append((number, line, published or (not scissored and not line.startswith("#"))))
    return out


def tracked_paths(root):
    """Repo-relative paths git tracks, staged ones included (None when root is not the top of a git work tree: the hook's export may
    lie inside another repository, whose git would answer with an empty list)."""
    if not (Path(root) / ".git").exists():
        return None
    try:
        done = subprocess.run(["git", "-C", str(root), "ls-files", "-z"], capture_output=True, text=True, timeout=30,
                              errors="surrogateescape")  # a name need not be UTF-8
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


def repo_names(root):
    """(units folder, project name) from policy.toml [repo]. A file that cannot be read, or a bad value, is the gate's to report."""
    repo = load_policy(root).get("repo", {})
    units = repo.get("units_dir")
    return units if units and isinstance(units, str) else "units", str(repo.get("name") or Path(root).resolve().name.lower())


# The identity files that a computer may still hold from an older release. Any other `identity*` name that is not there, or holds no key,
# is a document (`docs/identity-model.txt`).
IDENTITY_FILE = re.compile(r"identity(?:-(?:human|agent|inventory))?(?:\.\w+)?")
CODE_SUFFIXES = (".py", ".md", ".js", ".ts", ".go", ".rs", ".sh", ".yml", ".yaml", ".toml")


def holds_key(root, rel):
    """Whether a file in this checkout holds an age secret key; None when there is no such file to read."""
    path = Path(root or "") / rel
    try:
        if root is None or not path.is_file() or path.is_symlink():
            return None
        return AGE_SECRET.search(path.read_text(errors="replace")) is not None
    except OSError:
        return None


def path_findings(line, root, tracked, units):
    """A path is judged by its shape: `<units_dir>/<name>/(unlocked|private|originals)/...`, a path that starts with one of those
    folders, or any path (with a folder part) to an identity or key file; also a folder that exists on disk, and a tracked file."""
    found = []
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
        named = len(parts) > 1 or word != rel or (tracked is not None and rel in tracked)
        if key_name(name) and named and not name.endswith(CODE_SUFFIXES):
            # a .key or .pem is a key whatever it holds; an identity* file that holds none, or is only named like a document, is not
            holds = holds_key(root, rel) if name.startswith("identity") else True
            if holds or (holds is None and IDENTITY_FILE.fullmatch(name)):
                found.append("an identity or key file")
    return found


# An id from a unit's inventory bundle (a box or an item: at least one digit among the four characters, so `box-shadow`-like
# words do not count). It points into private data, so it does not belong in a commit message or a branch name. File contents
# are not scanned for it: plain files may name these ids.
INVENTORY_ID = re.compile(r"(?<![A-Za-z0-9])(?:box|it)-(?=[a-z]{0,3}[0-9])[a-z0-9]{4}(?![A-Za-z0-9])", re.I)


def keeps_inventory(root):
    """True when the id rule applies: a unit of this repository has an inventory bundle (or no repository is given). A project
    that does not use the bundle is unaffected."""
    return root is None or any((Path(root) / repo_names(root)[0]).glob("*/sealed/inventory.*"))


def scan_name(name, words=(), root=None):
    """The kinds of sealed word in a branch or tag name. A name with a folder in it (`private/topic`) is ordinary, not a path."""
    kinds = ["a project word"] if word_hit(name, words) else []
    return kinds + (["an inventory id"] if keeps_inventory(root) and INVENTORY_ID.search(name) else [])


# A phrase may wrap at the end of a line, also after a period (`Dr.`). It does not go on over a line without words or into a list item:
# there the line break gets a NUL, which word_pattern does not cross. The lazy `*?` stops at the first line break, also in many empty lines.
NOT_WRAPPED = re.compile(r"\n(?=[-_.\s]*?(?:\n|-\s))")


def scan_message(raw, words=(), root=None, published=False):
    """Findings for a commit message, as "line N: <kind>" (the matched text is never repeated). `root` is the repository: without it
    a path is judged by its shape alone and key files are not checked. `published`: see message_lines."""
    lines = message_lines(raw, published)
    text = NOT_WRAPPED.sub("\n\0", "\n".join(line if kept else "" for _, line, kept in lines))  # words are searched here
    hits = [hit.start() for w in words if w and w.strip() for hit in re.finditer(word_pattern(w), text, re.I)]
    word_lines = {text.count("\n", 0, start) + 1 for start in hits}
    tracked, units, store = None, None, None
    if root is not None:
        tracked, (units, project) = tracked_paths(root), repo_names(root)
        store = re.compile(rf"(?<![\w.-])\.config/{re.escape(project)}(?:/|\b)")
    inventory = keeps_inventory(root)
    found = []
    for number, line, kept in lines:
        kinds = [kind for kind, pattern in MESSAGE_SHAPES if pattern.search(line)]
        if kept:
            kinds += path_findings(line, root, tracked, units)
            if store is not None and store.search(line):
                kinds.append("a path into the approval store")
            if inventory and INVENTORY_ID.search(line):
                kinds.append("an inventory id")
        if number in word_lines:
            kinds.append("a project word")
        found += [f"line {number}: {kind}" for kind in dict.fromkeys(kinds)]
    return found
