"""Scan of every commit in a range, for the pre-push hook and for CI (shared engine file: change it in repo-foundation).

The pre-commit hook checks what is staged; a commit made with --no-verify, on another machine or by a tool that skips hooks
reaches a push unchecked. This scans each commit a push or a pull request adds: its message (as the commit-msg hook does, and also
the lines that start with `#`, which are published), the paths it adds or changes (policy.toml [files], so a protected path that was
added and removed again inside the range still counts) and its diff (an age secret key is a hard failure anywhere). The name and
message of a pushed tag are scanned as well. Not here: the size of a file and what is in sealed/, which `make check` looks at (the
pre-commit hook for what is staged, CI for the tip). Standard library only."""

import re
import subprocess
from pathlib import Path

from . import policy, scan

ZERO = re.compile(r"0+")


class HistoryError(Exception):
    """The range could not be read; callers treat it as a refusal."""


def git(root, *args):
    try:
        done = subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True, encoding="utf-8", errors="replace",
                              timeout=120, check=False)  # a sealed .age blob is binary: undecodable bytes become U+FFFD
    except (OSError, subprocess.SubprocessError) as e:
        raise HistoryError(f"git {args[0]} could not run: {e}") from e
    if done.returncode:
        raise HistoryError(f"git {' '.join(args[:2])} failed: {done.stderr.strip()[:200]}")
    return done.stdout


def commits(root, base, head, exclude_remote=None):
    """The commits `head` adds over `base`, oldest first. A base that is empty or all zeros (a new branch) means everything
    `head` reaches that no remote-tracking branch of `exclude_remote` already has. The same for a base commit this clone does
    not have (a force push over a tip that was never fetched): more is scanned, never less. Without `exclude_remote` (CI) that would fail
    open, since a full checkout has the head on a remote-tracking ref: the whole history of `head` is scanned."""
    known = bool(base) and not ZERO.fullmatch(base) and subprocess.run(
        ["git", "-C", str(root), "cat-file", "-e", f"{base}^{{commit}}"], capture_output=True, check=False).returncode == 0
    if known:
        spec = [f"{base}..{head}"]
    else:  # a new branch, or the remote's old tip is not here (a force push over a commit never fetched): scan what no remote has
        spec = [head, "--not", f"--remotes={exclude_remote}"] if exclude_remote else [head]
    return git(root, "rev-list", "--reverse", *spec).split()


def paths_of(root, sha):
    """Paths a commit adds, copies, renames or modifies (a merge: against its first parent)."""
    out = git(root, "diff-tree", "--root", "-r", "-z", "--no-commit-id", "--name-only", "--diff-filter=ACMRT", "-m", "--first-parent", sha)
    return sorted({p for p in out.split("\0") if p})


def message_of(root, sha):
    return git(root, "log", "-n1", "--no-show-signature", "--format=%B", sha)


def adds_secret_key(root, sha):
    """True when the commit's diff adds an age secret key. --text and --no-textconv: a file with NUL bytes, or one that a
    committed .gitattributes marks binary or -diff, would otherwise print only "Binary files differ"."""
    shown = git(root, "show", "--format=", "--text", "--no-textconv", "--no-ext-diff", "-U0", "-m", "--first-parent", sha)
    return scan.AGE_SECRET.search(shown) is not None


def tags_of(root, rev):
    """(id, name, message) of the annotated tag `rev`, and of each tag it points to; nothing when `rev` is a commit."""
    out = []
    while git(root, "cat-file", "-t", rev).strip() == "tag":
        header, _, message = git(root, "cat-file", "tag", rev).partition("\n\n")
        fields = dict(line.partition(" ")[::2] for line in header.splitlines())
        out.append((rev[:10], fields["tag"], message))
        rev = fields["object"]
    return out


def scan_range(root, base, head, words=(), files_policy=None, exclude_remote=None):
    """Problems (one line each, never the matched value) for every commit in base..head, and for `head` itself when it is a tag."""
    root = Path(root)
    problems = []
    for short, name, message in tags_of(root, head):
        problems += [f"tag {short} name: {kind}" for kind in scan.scan_name(name, words, root)]
        problems += [f"tag {short} message: {f}" for f in scan.scan_message(message, words, root, published=True)]
    for sha in commits(root, base, head, exclude_remote):
        short = sha[:10]
        problems += [f"{short} message: {f}" for f in scan.scan_message(message_of(root, sha), words, root, published=True)]
        if files_policy is not None:
            problems += [f"{short} {p}" for p in policy.violations(paths_of(root, sha), files_policy)]
        if adds_secret_key(root, sha):
            problems.append(f"{short}: adds an age secret key")
    return problems
