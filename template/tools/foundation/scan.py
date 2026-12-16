"""Value-shape and sealed-word scan of text that is about to become public, used by the commit-msg hook.

A commit message is published with the history, so it gets the checks a file gets: no secret-looking value, no path into the
folders that hold unsealed data. Findings name the kind and the line, never the matched text (a refusal must not copy the secret
into a terminal log). Extra project words go in policy.toml `[scan] words = ["..."]` (case-insensitive, whole words).
Standard library only."""

import re

# (name, pattern): the shape of a value, whatever it is called. Kept to shapes with few false positives in prose.
VALUE_SHAPES = (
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


def scan_text(text, words=()):
    """Findings for `text`, as "line N: <kind>" strings (the matched text is never repeated)."""
    extra = [(f"the project word {w!r}", re.compile(rf"(?<!\w){re.escape(w)}(?!\w)", re.I)) for w in words if w]
    found = []
    for number, line in enumerate(text.splitlines(), 1):
        for kind, pattern in (*VALUE_SHAPES, *SEALED_WORDS, *extra):
            if pattern.search(line):
                found.append(f"line {number}: {kind}")
    return found


def scan_message(raw, words=()):
    return scan_text(message_text(raw), words)
