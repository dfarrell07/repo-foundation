"""Draft the release note of a template tag: what a project adopting it has to look at.

    python scripts/release_notes.py FROM TO [--hashes]

Compares the template folder at two refs and sorts each changed file into shared files (`copier update` rewrites them: the
drift manifest changes) and project-owned files (`_skip_if_exists` in copier.yml: `copier update` leaves them, so the project
hand-merges). With --hashes it also lists the SHA-256 of every shared template file at TO, so a project that does not use the
engine can compare `git show TO:template/<path>` against its own copy instead of reading a diff.
"""

import argparse
import hashlib
import subprocess
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
PREFIX = "template/"
NOT_SHIPPED = {PREFIX + "requirements-drift.in"}  # copier.yml excludes it: only this repository compiles requirements-drift.txt


def git(*args):
    done = subprocess.run(["git", "-C", str(ROOT), *args], capture_output=True, check=False)
    if done.returncode:
        sys.exit(f"git {' '.join(args)} failed: {done.stderr.decode(errors='replace').strip()}")
    return done.stdout


def commit(ref):
    """The full commit id of a ref; a ref that is not a plain commit (or looks like a git option) is refused."""
    done = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "--verify", "--quiet", "--end-of-options", f"{ref}^{{commit}}"],
                          capture_output=True, text=True, check=False)
    if done.returncode or ref.startswith("-"):
        sys.exit(f"not a commit: {ref!r}")
    return done.stdout.strip()


def rendered(path):
    """Template path to the path in a generated project (the .jinja suffix goes)."""
    return path.removesuffix(".jinja")


def owned_entries(ref):
    text = git("show", f"{ref}:copier.yml").decode()
    entries = yaml.safe_load(text).get("_skip_if_exists") or []
    return [entries] if isinstance(entries, str) else [str(e) for e in entries]


def is_owned(path, entries):
    """An entry is a file or folder from the project root; as in gitignore, one with no slash also names it in any subfolder."""
    parts = path.split("/")
    return any(path == e or path.startswith(e.rstrip("/") + "/") or ("/" not in e.rstrip("/") and e.rstrip("/") in parts)
               for e in entries)


def template_files(ref):
    names = git("ls-tree", "-r", "--name-only", "-z", ref, "--", PREFIX.rstrip("/")).decode().split("\0")
    return sorted(n for n in names if n.startswith(PREFIX) and "__pycache__" not in n and not n.endswith(".pyc") and n not in NOT_SHIPPED)


def changes(old, new):
    """Rendered path -> status (added, changed, removed) for the template folder between two refs."""
    out = {}
    raw = git("diff", "--name-status", "--no-renames", "-z", old, new, "--", PREFIX.rstrip("/")).decode().split("\0")
    for status, name in zip(raw[0::2], raw[1::2]):
        if not name.startswith(PREFIX) or "__pycache__" in name or name.endswith(".pyc") or name in NOT_SHIPPED:
            continue
        path = rendered(name[len(PREFIX):])  # x and x.jinja are one rendered file: gaining or losing the suffix changes it
        out[path] = "changed" if path in out else {"A": "added", "D": "removed"}.get(status, "changed")
    return out


def notes(old, new, hashes=False):
    """The note for `new` against `old`. Ownership comes from copier.yml at `new`; a file that changed hands is sorted by that."""
    label = (old, new)
    old, new = commit(old), commit(new)
    entries = owned_entries(new)
    diff = changes(old, new)
    shared = {p: s for p, s in diff.items() if not is_owned(p, entries)}
    owned = {p: s for p, s in diff.items() if is_owned(p, entries)}
    lines = [f"## {label[1]} (from {label[0]})", ""]
    for title, group in (("Shared files changed (`copier update` rewrites them)", shared),
                         ("Project-owned files changed (hand-merge what you want)", owned)):
        lines.append(f"{title}: {'none' if not group else len(group)}")
        lines.extend(f"- {p} ({s})" for p, s in sorted(group.items()))
        lines.append("")
    if hashes:
        lines.append(f"SHA-256 of the shared template files at {label[1]} that a project holds byte for byte (not the `.jinja` ones: "
                     f"their rendered copy differs per project; source bytes: `git show {label[1]}:template/<path>`):")
        lines.append("")
        for name in template_files(new):
            if name.endswith(".jinja") or is_owned(rendered(name[len(PREFIX):]), entries):
                continue
            lines.append(f"{hashlib.sha256(git('show', f'{new}:{name}')).hexdigest()}  {name}")
        lines.append("")
    return "\n".join(lines)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("old")
    ap.add_argument("new")
    ap.add_argument("--hashes", action="store_true")
    args = ap.parse_args(argv)
    sys.stdout.write(notes(args.old, args.new, args.hashes) + "\n")


if __name__ == "__main__":
    main()
