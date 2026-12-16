"""Drift re-render: render the template again at the pinned `_commit` into a temporary folder and compare the shared files
(`.foundation-managed`) with this checkout. The manifest check only proves the files match the hashes in foundation.manifest; a
person who edits a shared file and runs `sh .githooks/manifest update --force` passes it, and this check does not. CI runs it
(`make drift-rerender`). Needs copier (`requirements-drift.txt`) and a way to reach the template's source (`_src_path`)."""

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


def compare(root, fresh):
    """Problems: a shared file of the fresh render that is missing in this checkout or differs from it."""
    where = mapped(root)
    problems = []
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


def rerender(root, python=None):
    """Problems after rendering the template again at the commit named in .copier-answers.yml; raises SealError when the render fails."""
    answers = read_answers(root)
    src, commit = answers.get("_src_path"), answers.get("_commit")
    if not src or not commit:
        raise SealError("drift: .copier-answers.yml has no _src_path or _commit (was this project made with copier?)")
    with tempfile.TemporaryDirectory() as tmp:
        fresh = Path(tmp) / "fresh"
        # tasks are skipped: the render runs no code of the template; --trust is only what copier asks for a template that has tasks
        cmd = [python or sys.executable, "-m", "copier", "copy", "--trust", "--skip-tasks", "--defaults", "--overwrite", "--quiet",
               "--vcs-ref", commit, "--data-file", str(Path(root) / ".copier-answers.yml"), src, str(fresh)]
        done = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if done.returncode:
            raise SealError(f"drift: copier could not render {src} at {commit}:\n{done.stderr[-1500:]}")
        return compare(root, fresh)
