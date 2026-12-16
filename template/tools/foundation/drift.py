"""Drift re-render: render the template again at the pinned `_commit` into a temporary folder and compare the shared files
(`.foundation-managed`) with this checkout. The manifest check only proves the files match the hashes in foundation.manifest; a
person who edits a shared file and runs `sh .githooks/manifest update --force` passes it, and this check does not. CI runs it
(`make drift-rerender`). Needs copier (`requirements-drift.txt`) and a way to reach the template's source (`_src_path`)."""

import difflib
import re
import subprocess
import sys
import tempfile
from pathlib import Path

from .seal import SealError


def read_answers(root):
    """`_src_path` and `_commit` (and the other simple `key: value` lines) of .copier-answers.yml."""
    path = Path(root) / ".copier-answers.yml"
    try:
        lines = path.read_text().splitlines()
    except OSError as err:
        raise SealError(f"drift: cannot read {path}: {err}") from err
    found = {}
    for line in lines:
        match = re.fullmatch(r"([A-Za-z_]\w*):\s*(.*?)\s*", line)
        if match:
            found[match.group(1)] = match.group(2).strip("'\"")
    return found


def listed(base, name):
    try:
        return [p.strip() for p in (Path(base) / name).read_text().splitlines() if p.strip() and not p.startswith("#")]
    except OSError:
        return []


def mapped(root):
    """`.foundation-paths`: a shared file a project keeps elsewhere ("template-path project-path" per line)."""
    found = {}
    for line in listed(root, ".foundation-paths"):
        parts = line.split("#")[0].split()
        if len(parts) == 2:
            found[parts[0]] = parts[1]
    return found


UNMAPPABLE = (".githooks/", "tests/")  # the hooks and the shared tests stay where the template puts them: a moved test no longer runs


def compare(root, fresh):
    """Problems: a shared file of the fresh render that is missing in this checkout or differs from it. A file a `.foundation-paths`
    map keeps elsewhere is compared at its mapped path, unless it is one that cannot be mapped (the hooks, the tests) or the target is
    unsafe (absolute, a `..` part, a symlink)."""
    where = mapped(root)
    problems = []
    for rel, to in sorted(where.items()):
        target = Path(root) / to
        if rel.startswith(UNMAPPABLE) or Path(to).is_absolute() or ".." in Path(to).parts or target.is_symlink():
            problems.append(f"{rel}: cannot be mapped to {to} (the hooks and the tests stay in place; a target is relative, "
                            "has no .. part and is not a symlink)")
            where.pop(rel)
    for rel in listed(fresh, ".foundation-managed"):
        mine = Path(root) / where.get(rel, rel)
        theirs = Path(fresh) / rel
        if not mine.is_file():
            problems.append(f"{rel}: missing here")
        elif not theirs.is_file():
            problems.append(f"{rel}: not in the template at the pinned commit")
        elif mine.read_bytes() != theirs.read_bytes():
            problems.append(f"{rel}: differs from the template at the pinned commit")
    return problems


def mapped_notes(root):
    """One line per shared file that `.foundation-paths` keeps elsewhere: the owner sees each at review."""
    return [f"{rel} is kept at {to} (.foundation-paths)" for rel, to in sorted(mapped(root).items())]


def rerender(root, python=None):
    """Problems after rendering the template again at the commit named in .copier-answers.yml; raises SealError when the render fails."""
    answers = read_answers(root)
    src, commit = answers.get("_src_path"), answers.get("_commit")
    if not src or not commit:
        raise SealError("drift: .copier-answers.yml has no _src_path or _commit (was this project made with copier?)")
    with tempfile.TemporaryDirectory() as tmp:
        # tasks are skipped: the render runs no code of the template; --trust is only what copier asks for a template that has tasks
        return compare(root, fresh_render(root, tmp, python))


# Files copier writes once and never touches again (copier.yml `_skip_if_exists`); an update shows how each differs from a fresh render.
PROJECT_OWNED = ("policy.toml", "Makefile", ".claude/settings.json", ".gitignore", "AGENTS.md", "SECURITY.md", ".gitattributes",
                 ".github/dependabot.yml", "requirements-dev.txt", "requirements-lint.in", "requirements-lint.txt")


def fresh_render(root, tmp, python=None):
    """Render the template at the commit now named in .copier-answers.yml, with tasks skipped, into `tmp`; returns that folder."""
    answers = read_answers(root)
    src, commit = answers.get("_src_path"), answers.get("_commit")
    if not src or not commit:
        raise SealError("drift: .copier-answers.yml has no _src_path or _commit (was this project made with copier?)")
    fresh = Path(tmp) / "fresh"
    cmd = [python or sys.executable, "-m", "copier", "copy", "--trust", "--skip-tasks", "--defaults", "--overwrite", "--quiet",
           "--vcs-ref", commit, "--data-file", str(Path(root) / ".copier-answers.yml"), src, str(fresh)]
    done = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if done.returncode:
        raise SealError(f"drift: copier could not render {src} at {commit}:\n{done.stderr[-1500:]}")
    return fresh


def kept_file_diffs(root, fresh):
    """Unified diffs (this checkout -> a fresh render) of the files copier never overwrites, empty ones left out."""
    out = []
    for rel in PROJECT_OWNED:
        mine, theirs = Path(root) / rel, Path(fresh) / rel
        if not theirs.is_file():
            continue
        old = mine.read_text(errors="replace").splitlines(keepends=True) if mine.is_file() else []
        new = theirs.read_text(errors="replace").splitlines(keepends=True)
        out += list(difflib.unified_diff(old, new, f"{rel} (this project)", f"{rel} (fresh render)"))
    return out


def update(root, ref=None, python=None):
    """`copier update` on a clean tree (conflicts marked inline), then the diff of the files copier keeps against a fresh render of the
    new release. Returns the diff lines. The update changes the working tree only: review it and commit it yourself."""
    status = subprocess.run(["git", "status", "--porcelain"], cwd=root, capture_output=True, text=True, check=False)
    if status.returncode or status.stdout.strip():
        raise SealError("foundation-update needs a clean working tree (git status): commit or stash first")
    cmd = [python or sys.executable, "-m", "copier", "update", "--trust", "--defaults", "--conflict", "inline"]
    if ref:
        cmd += ["--vcs-ref", ref]
    done = subprocess.run(cmd, cwd=root, check=False)
    if done.returncode:
        raise SealError("copier update failed (is copier installed? pip install --require-hashes -r requirements-drift.txt)")
    with tempfile.TemporaryDirectory() as tmp:
        return kept_file_diffs(root, fresh_render(root, tmp, python))
