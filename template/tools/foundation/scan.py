"""Value-shape scan of plain text (shared engine file: change it in repo-foundation).

Two parts that share this module:
- `scan_text(text)` and `scan_files(root, paths)`: advisory scan of committed plain text for values that look like secrets or
  personal numbers; it only guesses from shape and its callers warn, never fail.
- `scan_message(raw, words)`: the commit-msg hook's scan of a commit message, which is published with the history. It refuses a
  secret-shaped value or a sealed word (a path into the folders of unsealed data, the approval store, an identity or key file, a
  word from policy.toml `[scan] words`, case-insensitive whole words). Findings name the kind and the line, never the matched text.
Standard library only."""

import re
from pathlib import Path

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
# commit id is a long hex run).
MESSAGE_SHAPES = (
    ("a private key block", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY")),
    ("an age secret key or plugin identity", re.compile(r"AGE-(?:SECRET-KEY|PLUGIN-[A-Z0-9]+)-1[A-Z0-9]{8,}")),
    ("an AWS access key id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("a GitHub token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})")),
    ("a Slack token", re.compile(r"\bxox[abeprs]-[A-Za-z0-9-]{10,}")),
    ("an API key (sk-...)", re.compile(r"\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{32,}")),
    ("a JSON web token", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")),
    ("a credential in a URL", re.compile(r"\b[a-z][a-z0-9+.-]*://[^\s/:@]+:[^\s/@]{3,}@")),
)

# Sealed words: a path into the folders of unsealed data, the approval store, an identity or key file.
DENIED_DIRS = ("unlocked", "private", "originals")
SEALED_WORDS = (
    ("a path into a folder of unsealed data", re.compile(rf"(?:^|[\s/\"'`(=])(?:{'|'.join(DENIED_DIRS)})/", re.I)),
    ("a path into the approval store", re.compile(r"\.config/house\b")),
    ("an identity or key file", re.compile(r"(?:^|[\s/\"'`(=])(?:identity[\w-]*\.[a-z]+|[\w.-]+\.(?:key|pem))\b", re.I)),
)


def message_text(raw):
    """The part of a commit message file that is kept: no comment lines, nothing after a scissors line."""
    kept = []
    for line in raw.splitlines():
        if line.startswith("# ------------------------ >8"):
            break
        if not line.startswith("#"):
            kept.append(line)
    return "\n".join(kept)


def message_findings(text, words=()):
    """Findings for `text`, as "line N: <kind>" strings (the matched text is never repeated)."""
    extra = [(f"the project word {w!r}", re.compile(rf"(?<!\w){re.escape(w)}(?!\w)", re.I)) for w in words if w]
    found = []
    for number, line in enumerate(text.splitlines(), 1):
        for kind, pattern in (*MESSAGE_SHAPES, *SEALED_WORDS, *extra):
            if pattern.search(line):
                found.append(f"line {number}: {kind}")
    return found


def scan_message(raw, words=()):
    return message_findings(message_text(raw), words)
