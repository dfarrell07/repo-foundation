"""Drift re-render: render the template again at the pinned `_commit` into a temporary folder and compare the shared files
(`.foundation-managed`) with this checkout. The manifest check only proves the files match the hashes in foundation.manifest; a
person who edits a shared file and runs `sh .githooks/manifest update --force` passes it, and this check does not. CI runs it
(`make drift-rerender`). Needs copier (`requirements-drift.txt`) and a way to reach the template's source (`_src_path`)."""

import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

from . import owned
from .seal import SealError


# One line of the answers file: a plain key, then nothing, a plain value or one quoted without quotes or backslashes inside. ` ++` takes
# every space, so a second one cannot hide the first character of the value (`key:  [a`).
ANSWER = re.compile(r"""([A-Za-z_]\w*):(?: ++('[^'"\\]*'|"[^'"\\]*"|(?![-#,%@`?{}\[\]&*!|>])(?:(?! #|: )[^'"])+?))? *""")


def parse_answers(text, where="the answers file"):
    """The `key: value` lines of a .copier-answers.yml, read strictly so that this reading and copier's YAML reading cannot differ (the
    engine has no YAML library): anything but the plain shape copier writes for this template's answers, or a repeated key, is refused."""
    found = {}
    for line in text.splitlines():
        if not line.strip(" ") or line.startswith("#"):
            continue
        match = ANSWER.fullmatch(line)
        if not match:
            raise SealError(f"drift: {where} has a line that is not a plain key: value ({line[:40]!r}); refusing")
        if match[1] in found:
            raise SealError(f"drift: {where} repeats the key {match[1]}; refusing")
        found[match[1]] = (match[2] or "").strip("'\"")
    return found


def read_answers(root):
    path = Path(root) / ".copier-answers.yml"
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as err:
        raise SealError(f"drift: cannot read {path}: {err}") from err
    return parse_answers(text, "the working tree's .copier-answers.yml")


def listed(base, name):
    try:
        return [p.strip() for p in (Path(base) / name).read_text().splitlines() if p.strip() and not p.startswith("#")]
    except OSError:
        return []


def compare(root, fresh):
    """Problems: a shared file (or the shared block of one) of the fresh render that is missing in this checkout or differs from it, and
    `.foundation-managed` itself."""
    problems = []
    for rel in [".foundation-managed", *listed(fresh, ".foundation-managed")]:
        mine, theirs = Path(root) / rel, Path(fresh) / rel
        if not mine.is_file():
            problems.append(f"{rel}: missing here")
        elif not theirs.is_file():
            problems.append(f"{rel}: not in the template at the pinned commit")
        elif mine.read_bytes() != theirs.read_bytes():
            problems.append(f"{rel}: differs from the template at the pinned commit")
    for rel in owned.BLOCKS:
        if owned.block(Path(root) / rel) != owned.block(Path(fresh) / rel):
            lost = not owned.block(Path(root) / rel) and (Path(root) / rel).is_file()
            problems.append(f"{rel}: its shared block differs from the template at the pinned commit"
                            + (" (it needs both marker lines, `foundation: shared` and `foundation: end`)" if lost else ""))
    return problems


REF = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/-]*")


def template():
    """The one source that is rendered: copier runs its code (--trust), and the answers file is part of the pull request. The tests name
    their own."""
    return os.environ.get("FOUNDATION_DRIFT_SOURCE") or "https://github.com/dfarrell07/repo-foundation"


def check_source(src, commit):
    if not src or re.sub("^gh:", "https://github.com/", src).removesuffix(".git") != template().removesuffix(".git"):
        raise SealError(f"drift: _src_path {src!r} is not {template()}; refusing to render it")
    if not REF.fullmatch(commit or ""):
        raise SealError(f"drift: _commit {commit!r} is not a plain commit, tag or branch name; refusing")


def rerender(root):
    """Problems after rendering the template again at the commit named in .copier-answers.yml; raises SealError when the render fails."""
    with tempfile.TemporaryDirectory() as tmp:
        # tasks are skipped: the render runs no code of the template; --trust is only what copier asks for a template that has tasks
        fresh = fresh_render(root, Path(tmp) / "fresh")
        check_release(root)
        return compare(root, fresh)


def check_release(root):
    """A pull request moves the pin only forward, to a release: what a release loosens was judged in the template, an older one brings back
    its holes, and nobody has judged another branch. The pull request that adopts the template has no pin to compare with."""
    main = "refs/remotes/origin/main"

    def git(*args):
        try:
            return subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True, errors="replace", check=False,
                                  timeout=60)
        except (OSError, subprocess.SubprocessError) as err:
            raise SealError(f"drift: git {args[0]} failed ({type(err).__name__}): the pin cannot be compared with origin/main") from err

    if git("rev-parse", "--verify", "--quiet", main).returncode:
        if os.environ.get("CI"):
            raise SealError("drift: origin/main is not here to compare the pin with (check out with fetch-depth: 0); refusing")
        return
    shown = git("show", f"{main}:.copier-answers.yml")
    if shown.returncode:
        engine = git("ls-tree", "--name-only", main, "--", "tools/foundation", "foundation.manifest")
        if engine.returncode or engine.stdout.strip():
            raise SealError("drift: origin/main has the engine but no .copier-answers.yml to compare the pin with: restore it there first")
        return
    pinned, now = parse_answers(shown.stdout, "origin/main's .copier-answers.yml").get("_commit"), read_answers(root)
    commit = now["_commit"]
    if commit != pinned and not (pinned and re.fullmatch(r"v\d+\.\d+\.\d+", commit) and descends(now["_src_path"], pinned, commit, "HEAD")):
        raise SealError(f"drift: {commit} is not shown to be a release of the template that is newer than origin/main's {pinned}; refusing")


COPIER = [sys.executable, "-P", "-m", "copier"]  # -P: not a copier.py or yaml.py at the top of the repository


def fresh_render(root, fresh, ref=None, changed=()):
    """Render the template with the answers in .copier-answers.yml, at the commit named there or at `ref`, with tasks skipped, into the new
    folder `fresh`; returns it. An update also gives other answers (`changed`: `question=answer`)."""
    answers = read_answers(root)
    src, commit = answers.get("_src_path"), ref or answers.get("_commit")
    if not src or not commit:
        raise SealError("drift: .copier-answers.yml has no _src_path or _commit (was this project made with copier?)")
    check_source(src, commit)
    cmd = [*COPIER, "copy", "--trust", "--skip-tasks", "--defaults", "--overwrite", "--quiet",
           "--vcs-ref", commit, "--data-file", str(Path(root) / ".copier-answers.yml"), *(f"-d{a}" for a in changed), src, str(fresh)]
    try:
        done = subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=600)
    except subprocess.TimeoutExpired:
        raise SealError(f"drift: copier did not finish rendering {src} at {commit} within 600 seconds; refusing") from None
    if done.returncode:
        raise SealError(f"drift: copier could not render {src} at {commit}:\n{done.stderr[-1500:]}")
    return fresh


def clone_url(src):
    return f"https://github.com/{src[3:]}.git" if src.startswith("gh:") else src


def descends(src, *refs):
    """Whether each of `refs` is the one before it or a descendant of it in the template repository (a clone of `src`; HEAD is its main
    branch). False also when that cannot be shown (no network, an unknown ref)."""
    with tempfile.TemporaryDirectory() as tmp:
        try:
            for cmd in (["clone", "--quiet", "--bare", "--filter=blob:none", "--", clone_url(src), tmp],
                        *(["--git-dir", tmp, "merge-base", "--is-ancestor", *pair] for pair in zip(refs, refs[1:], strict=False))):
                subprocess.run(["git", *cmd], capture_output=True, check=True, timeout=300)
        except (OSError, subprocess.SubprocessError):
            return False
    return True
