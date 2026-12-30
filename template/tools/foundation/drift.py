"""Drift re-render: render the template again at the pinned `_commit` into a temporary folder and compare the shared files
(`.foundation-managed`) with this checkout. The manifest check only proves the files match the hashes in foundation.manifest; a
person who edits a shared file and runs `sh .githooks/manifest update --force` passes it, and this check does not. CI runs it
(`make drift-rerender`). Needs copier (`requirements-drift.txt`) and a way to reach the template's source (`_src_path`)."""

import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import NamedTuple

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


def mapped(root):
    """`.foundation-paths`: a shared file a project keeps elsewhere ("template-path project-path" per line)."""
    found = {}
    for line in listed(root, ".foundation-paths"):
        parts = line.split("#")[0].split()
        if len(parts) == 2:
            found[parts[0]] = parts[1]
    return found


# These stay where the template puts them: a moved hook or workflow no longer runs, and without its __init__.py Python would take a
# file tools/foundation.py for the engine.
FIXED = (".githooks/", ".github/", "tools/foundation/__init__.py")


def unmappable(root, rel, to):
    """Why a `.foundation-paths` entry is refused, or None: the same rules as .githooks/manifest (nothing FIXED moves, a relative
    target without a `..` part or a leading `-`, no symlink, nothing outside the checkout, no second copy at the template path)."""
    target = Path(root) / to
    if rel.startswith(FIXED) or Path(to).is_absolute() or ".." in Path(to).parts or any(p.startswith("-") for p in Path(to).parts):
        return ("the hooks, the workflows and the engine's __init__.py stay in place; a target is relative, has no .. part and does not "
                "start with -")
    folder = target.parent.resolve()
    if target.is_symlink() or Path(root).resolve() not in (folder, *folder.parents):
        return "a target is not a symlink and does not resolve outside the checkout"
    if (Path(root) / rel).exists() or (Path(root) / rel).is_symlink():
        return "both exist: the shared file and its mapped copy"
    return None


def compare(root, fresh):
    """Problems: a shared file (or the shared block of one) of the fresh render that is missing in this checkout or differs from it, and
    `.foundation-managed` itself. A file a `.foundation-paths` map keeps elsewhere is compared at its mapped path, under the rules of the
    manifest check."""
    where = mapped(root)
    problems = []
    for rel, to in sorted(where.items()):
        why = unmappable(root, rel, to)
        if why:
            problems.append(f"{rel}: cannot be mapped to {to} ({why})")
            where.pop(rel)
    for rel in [".foundation-managed", *listed(fresh, ".foundation-managed")]:
        mine = Path(root) / where.get(rel, rel)
        theirs = Path(fresh) / rel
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


def restore(root, fresh):
    """Put the template's copy in the place of each shared file that is missing here or differs, and hash them again. What cannot be written
    inside the checkout stays, and `compare` names it."""
    top, where = Path(root).resolve(), mapped(root)
    for rel in [".foundation-managed", *listed(fresh, ".foundation-managed")]:
        mine, theirs = Path(root) / where.get(rel, rel), Path(fresh) / rel
        if not theirs.is_file() or mine.is_dir() or mine.is_file() and mine.read_bytes() == theirs.read_bytes():
            continue
        if rel in where and unmappable(root, rel, where[rel]) or top not in (mine.parent.resolve(), *mine.parent.resolve().parents):
            continue
        mine.parent.mkdir(parents=True, exist_ok=True)
        mine.unlink(missing_ok=True)
        shutil.copy(theirs, mine)
    if not compare(root, fresh):  # so the script that runs is the template's own
        subprocess.run(["sh", ".githooks/manifest", "update", "--force"], cwd=root, capture_output=True, check=False)


def mapped_notes(root):
    """One line per shared file that `.foundation-paths` keeps elsewhere: a reviewer sees each."""
    return [f"{rel} is kept at {to} (.foundation-paths)" for rel, to in sorted(mapped(root).items())]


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


def fresh_render(root, fresh):
    """Render the template at the commit now named in .copier-answers.yml, with tasks skipped, into the new folder `fresh`; returns it."""
    answers = read_answers(root)
    src, commit = answers.get("_src_path"), answers.get("_commit")
    if not src or not commit:
        raise SealError("drift: .copier-answers.yml has no _src_path or _commit (was this project made with copier?)")
    check_source(src, commit)
    cmd = [*COPIER, "copy", "--trust", "--skip-tasks", "--defaults", "--overwrite", "--quiet",
           "--vcs-ref", commit, "--data-file", str(Path(root) / ".copier-answers.yml"), src, str(fresh)]
    try:
        done = subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=600)
    except subprocess.TimeoutExpired:
        raise SealError(f"drift: copier did not finish rendering {src} at {commit} within 600 seconds; refusing") from None
    if done.returncode:
        raise SealError(f"drift: copier could not render {src} at {commit}:\n{done.stderr[-1500:]}")
    return fresh


def clone_url(src):
    return f"https://github.com/{src[3:]}.git" if src.startswith("gh:") else src


def newest_release(src):
    """The highest tag vX.Y.Z of the template repository, which copier takes when no release is named."""
    try:
        done = subprocess.run(["git", "ls-remote", "--tags", "--refs", "--", clone_url(src)], capture_output=True, text=True, check=True,
                              timeout=60)
    except (OSError, subprocess.SubprocessError) as err:
        raise SealError(f"foundation-update: cannot read the releases of {src} ({type(err).__name__})") from None
    tags = re.findall(r"\trefs/tags/v(\d+)\.(\d+)\.(\d+)$", done.stdout, re.MULTILINE)
    if not tags:
        raise SealError(f"foundation-update: {src} has no release tag vX.Y.Z")
    return "v" + ".".join(max(tags, key=lambda tag: tuple(map(int, tag))))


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


class Update(NamedTuple):
    problems: list  # shared files that do not match the release
    taken: list  # files of the project that took the release's change
    kept: list  # files of the project that changed the same lines and stay as they are
    diff: str  # what the release changed in these (the template's text only)
    dropped: list  # shared files and blocks that the project had edited: they are the release's again, or gone with it


def update(root, ref=None, carry_over=owned.carry_over, changed=()):
    """`copier update` to `ref`, or to the newest release, on a clean tree, then the release's part in the files that copier leaves alone
    (owned.py). A shared file is the release's afterwards, whatever the project had changed in it; with the pinned release as `ref` and no
    `changed` answers (`question=answer`) that is all that happens. It changes the working tree only: review it and commit it yourself."""
    answers = read_answers(root)  # copier runs the source's code (--trust): check it, and the ref, before anything is run
    src, pinned = answers.get("_src_path"), answers.get("_commit")
    check_source(src, pinned)
    if ref:
        check_source(src, ref)
    status = subprocess.run(["git", "status", "--porcelain"], cwd=root, capture_output=True, text=True, check=False)
    if status.returncode or status.stdout.strip():
        raise SealError("foundation-update needs a clean working tree (git status): commit or stash first")
    if (Path(root) / "foundation.manifest").is_symlink():  # the template's task writes to it
        raise SealError("foundation-update: foundation.manifest is a symlink")
    ref = ref or newest_release(src)
    if not descends(src, pinned, ref):  # an older release would bring back its guard and seal code, and their holes
        raise SealError(f"foundation-update: {ref} is not shown to be newer than the pinned {pinned} in the template repository (which "
                        "must be reachable); refusing a possible downgrade of the guard and the engine")
    with tempfile.TemporaryDirectory() as tmp:
        new = old = fresh_render(root, Path(tmp) / "old")
        where = mapped(root)
        edited = {rel: mine.read_bytes() if mine.is_file() else None for rel in listed(old, ".foundation-managed")
                  if not (mine := Path(root) / where.get(rel, rel)).is_file() or mine.read_bytes() != (old / rel).read_bytes()}
        blocks = {rel: found for rel in owned.BLOCKS if (found := owned.block(Path(root) / rel)) not in (None, owned.block(old / rel))}
        removed = [p for p in (str(f.relative_to(old)) for f in old.rglob("*") if f.is_file()) if not os.path.lexists(Path(root) / p)]
        cmd = [*COPIER, "update", "--trust", "--defaults", "--conflict", "inline", "--vcs-ref", ref, *(f"-d{a}" for a in changed)]
        if ref != pinned or changed:
            if subprocess.run(cmd, cwd=root, check=False).returncode:
                raise SealError("copier update failed (is copier installed? pip install --require-hashes -r requirements-drift.txt)")
            new = fresh_render(root, Path(tmp) / "new")
        needed = {*listed(new, ".foundation-managed"), *owned.BLOCKS, owned.SETTINGS}
        for rel in removed:  # copier writes a file of the project's own again that the project removed
            if rel not in needed:
                (Path(root) / rel).unlink(missing_ok=True)
        taken, kept = carry_over(root, old, new)
        diff = "".join(subprocess.run(["git", "diff", "--no-index", "--no-prefix", "--", f"old/{rel}", f"new/{rel}"], cwd=tmp, check=False,
                                      capture_output=True, text=True).stdout for rel in kept if not rel.endswith(".txt"))
        restore(root, new)
        dropped = [where.get(rel, rel) for rel, text in edited.items()
                   if (text != (new / rel).read_bytes() if rel in listed(new, ".foundation-managed")
                       else text is not None and not (Path(root) / where.get(rel, rel)).is_file())]
        dropped += [f"{rel} (inside its shared block)" for rel, text in blocks.items()
                    if text != owned.block(new / rel) == owned.block(Path(root) / rel)]
        return Update(compare(root, new), taken, kept, diff, dropped)
