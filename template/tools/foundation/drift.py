"""Drift re-render: render the template again at the pinned `_commit` into a temporary folder and compare the shared files
(`.foundation-managed`) with this checkout. The manifest check only proves the files match the hashes in foundation.manifest; a
person who edits a shared file and runs `sh .githooks/manifest update --force` passes it, and this check does not. CI runs it
(`make drift-rerender`). Needs copier (`requirements-drift.txt`) and a way to reach the template's source (`_src_path`)."""

import difflib
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

from .seal import SealError


QUOTED = re.compile("\"(?:[^\"\\\\]|\\\\.)*\"|'(?:[^']|'')*'")  # one complete YAML double- or single-quoted scalar
STRICT_KEYS = ("_src_path", "_commit")  # the keys the check relies on: their values must read the same everywhere


def parse_answers(text, where="the answers file"):
    """The top-level `key: value` lines of a .copier-answers.yml, read strictly so that this reading and copier's YAML reading cannot
    differ (the engine has no YAML library, so the file is restricted to the plain shape copier writes): every top-level line is a plain
    `key: value`; a repeated key, a quoted or explicit key, a space before the colon, a flow mapping or sequence, an anchor, tag, alias or
    block scalar, a nested quote, a document marker and a continuation line that does not follow an empty `key:` are refused. Comments and
    blank lines are skipped; indented and `- ` lines are the body of the empty `key:` before them."""
    found, open_body = {}, False
    for line in text.splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        if line.startswith((" ", "- ")):
            if not open_body:
                raise SealError(f"drift: {where} has a line that does not belong to any key ({line[:40]!r}); refusing")
            if any(c in line for c in "'\"[]{}&*!|>?"):  # a quote or flow bracket here could swallow the keys after it
                raise SealError(f"drift: {where} has a quote or special character in a list or mapping body ({line[:40]!r}); refusing")
            continue
        match = re.fullmatch(r"([A-Za-z_]\w*):(?:[ ]+(.*?))?[ ]*", line)
        if not match:
            raise SealError(f"drift: {where} has a line that is not a plain key: value ({line[:40]!r}); refusing")
        key, value = match.group(1), match.group(2) or ""
        if key in found:
            raise SealError(f"drift: {where} repeats the key {key}; refusing")
        if value[:1] in ("'", '"'):
            if not QUOTED.fullmatch(value):
                raise SealError(f"drift: {where} has a quoted value for {key} that does not end on its line; refusing")
            if key in STRICT_KEYS and ("'" in value[1:-1] or '"' in value[1:-1] or "\\" in value):
                raise SealError(f"drift: {where} has a quoted value for {key} that is not plain; refusing")
            value = value[1:-1]
        elif value[:1] in tuple("{[&*!|>%@`?") or (key in STRICT_KEYS and (value[:1] in ("-", "#") or " #" in value or ": " in value
                                                                          or "'" in value or '"' in value)):
            raise SealError(f"drift: {where} has a value for {key} that is not plain; refusing")
        if key in STRICT_KEYS and not value:
            raise SealError(f"drift: {where} has an empty {key}; refusing")
        found[key] = value
        open_body = not value
    return found


def read_answers(root):
    """`_src_path` and `_commit` (and the other simple `key: value` lines) of .copier-answers.yml."""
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


UNMAPPABLE = (".githooks/", "tests/")  # the hooks and the shared tests stay where the template puts them: a moved test no longer runs


def unmappable(root, rel, to):
    """Why a `.foundation-paths` entry is refused, or None: the same rules as .githooks/manifest (no hook or test moves, a relative target
    without a `..` part or a leading `-`, no symlink, nothing resolving outside the checkout, no second copy at the template path)."""
    target = Path(root) / to
    if rel.startswith(UNMAPPABLE) or Path(to).is_absolute() or ".." in Path(to).parts or any(p.startswith("-") for p in Path(to).parts):
        return "the hooks and the tests stay in place; a target is relative, has no .. part and does not start with -"
    folder = target.parent.resolve()
    if target.is_symlink() or Path(root).resolve() not in (folder, *folder.parents):
        return "a target is not a symlink and does not resolve outside the checkout"
    if (Path(root) / rel).exists() or (Path(root) / rel).is_symlink():
        return "both exist: the shared file and its mapped copy"
    return None


def compare(root, fresh):
    """Problems: a shared file of the fresh render that is missing in this checkout or differs from it, and `.foundation-managed`
    itself. A file a `.foundation-paths` map keeps elsewhere is compared at its mapped path, under the rules of the manifest check."""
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
    return problems


def mapped_notes(root):
    """One line per shared file that `.foundation-paths` keeps elsewhere: the owner sees each at review."""
    return [f"{rel} is kept at {to} (.foundation-paths)" for rel, to in sorted(mapped(root).items())]


_NAME = r"(?!\.\.?(?:/|\Z))[A-Za-z0-9._-]+"  # not "." or ".."
SOURCE = re.compile(rf"(?:gh:|https://github\.com/){_NAME}/{_NAME}")
REF = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/-]*")


def check_source(src, commit):
    """The render runs with --trust and the answers file is part of the pull request: only a GitHub template source and a plain ref are
    rendered (no local path, no other host, nothing copier or git could read as an option)."""
    if not src or (not SOURCE.fullmatch(src) and os.environ.get("FOUNDATION_DRIFT_SOURCE") != src):  # one other, exact
        raise SealError(f"drift: _src_path {src!r} is not a GitHub template (gh:owner/name or https://github.com/owner/name); "
                        "refusing to render it (FOUNDATION_DRIFT_SOURCE=<that source> allows one other source)")
    if not REF.fullmatch(commit or ""):
        raise SealError(f"drift: _commit {commit!r} is not a plain commit, tag or branch name; refusing")


def check_source_unchanged(root, src, commit=None):
    """Where origin/main (the reviewed branch) has an answers file, its single _src_path must be the one rendered: a pull request cannot
    point the render at another template. Without an `origin/main` ref it is skipped on a developer machine, but in CI (the `CI` variable
    is set) it fails: the job must fetch the full history (`fetch-depth: 0`), or a pull request could name its own template. Only when
    origin/main has neither an answers file nor the engine (the pull request that adds the foundation) is the comparison skipped, with a
    note naming the adopted source, which the owner checks by hand; an origin/main with the engine but no answers file is refused."""
    main = "refs/remotes/origin/main"

    def git(*args):
        try:
            return subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True, errors="replace", check=False,
                                  timeout=60)
        except (OSError, subprocess.SubprocessError) as exc:
            raise SealError(f"drift: git {args[0]} failed ({type(exc).__name__}), so the template source cannot be compared "
                            "with origin/main; refusing") from exc

    have = git("rev-parse", "--verify", "--quiet", main)
    if have.returncode:
        if os.environ.get("CI"):
            raise SealError("drift: origin/main is not available, so the template source cannot be compared with the reviewed branch "
                            "(check out with fetch-depth: 0); refusing")
        return

    def listed(*paths):
        done = git("ls-tree", "--name-only", main, "--", *paths)
        if done.returncode:
            raise SealError("drift: git could not list origin/main, so the template source cannot be compared with it; refusing")
        return bool(done.stdout.strip())

    if not listed(".copier-answers.yml"):
        if listed("tools/foundation", "foundation.manifest"):
            raise SealError("drift: origin/main has the foundation engine but no .copier-answers.yml, so the template source cannot be "
                            "compared with it; restore the file on main first; refusing")
        note = (f"drift: origin/main has no .copier-answers.yml (adoption): this change adopts {src} at {commit}; "
                "confirm that is the intended template")
        print(f"::warning::{note}" if os.environ.get("GITHUB_ACTIONS") else note, file=sys.stderr)
        return
    done = git("show", f"{main}:.copier-answers.yml")
    if done.returncode:
        raise SealError("drift: git could not read .copier-answers.yml on origin/main, so the template source cannot be compared with it; "
                        "refusing")
    wanted = parse_answers(done.stdout, "origin/main's .copier-answers.yml").get("_src_path")
    if wanted is None:
        raise SealError("drift: origin/main's .copier-answers.yml has no _src_path, so the template source cannot be compared "
                        "with it; refusing")
    if wanted != src:
        raise SealError("drift: _src_path differs from origin/main's: the template source is not changed in a pull request; refusing")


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
                 ".github/dependabot.yml", "requirements-dev.txt", "requirements-lint.in", "requirements-lint.txt",
                 "requirements-audit.in", "requirements-audit.txt")


def fresh_render(root, tmp, python=None):
    """Render the template at the commit now named in .copier-answers.yml, with tasks skipped, into `tmp`; returns that folder."""
    answers = read_answers(root)
    src, commit = answers.get("_src_path"), answers.get("_commit")
    if not src or not commit:
        raise SealError("drift: .copier-answers.yml has no _src_path or _commit (was this project made with copier?)")
    check_source(src, commit)
    check_source_unchanged(root, src, commit)
    fresh = Path(tmp) / "fresh"
    cmd = [python or sys.executable, "-m", "copier", "copy", "--trust", "--skip-tasks", "--defaults", "--overwrite", "--quiet",
           "--vcs-ref", commit, "--data-file", str(Path(root) / ".copier-answers.yml"), src, str(fresh)]
    try:
        done = subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=600)
    except subprocess.TimeoutExpired:
        raise SealError(f"drift: copier did not finish rendering {src} at {commit} within 600 seconds; refusing") from None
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


def version(ref):
    """(major, minor, patch, commits since the tag) of `v1.2.3` or `git describe` output `v1.2.3-4-gabc1234`; None for anything else."""
    match = re.fullmatch(r"v?(\d+)\.(\d+)\.(\d+)(?:-(\d+)-g[0-9a-f]+)?", ref or "")
    return tuple(int(n or 0) for n in match.groups()) if match else None


def commit_of(repo, ref):
    cmd = ["git", "--git-dir", str(repo), "rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}"]
    done = subprocess.run(cmd, capture_output=True, text=True, check=False)
    return done.stdout.strip() if done.returncode == 0 else None


def is_older(root, old_ref, new_ref, src):
    """Whether `new_ref` is not a descendant of `old_ref` in the template repository (a clone of `src`); True also when that cannot be
    shown (no network, an unknown ref): an update that cannot be compared with the pin is refused."""
    url = f"https://github.com/{src[3:]}.git" if src.startswith("gh:") else src
    with tempfile.TemporaryDirectory() as tmp:
        try:
            clone = subprocess.run(["git", "clone", "--quiet", "--bare", "--filter=blob:none", "--", url, tmp], capture_output=True,
                                   text=True, check=False, timeout=300)
        except (OSError, subprocess.SubprocessError):  # no git, no network, a timeout: refused with the message of the caller
            return True
        old, new = (commit_of(tmp, r) for r in (old_ref, new_ref)) if clone.returncode == 0 else (None, None)
        if not old or not new:
            return True
        cmd = ["git", "--git-dir", tmp, "merge-base", "--is-ancestor", old, new]
        return subprocess.run(cmd, capture_output=True, check=False).returncode != 0


def refuse_downgrade(root, ref):
    """An update to a release older than the pinned one would bring back the guard and seal code of that release (and its holes). Two
    releases (or describe forms) are compared by number; any other ref (a commit id, a branch) by ancestry in the template repository."""
    answers = read_answers(root)
    pinned = answers.get("_commit")
    if not ref or not pinned:
        return
    old, new = version(pinned), version(ref)
    if old and new:
        if new < old:
            raise SealError(f"foundation-update: {ref} is older than the pinned release; refusing a downgrade of the guard and the engine")
        return
    src = answers.get("_src_path") or ""
    check_source(src, ref)
    if is_older(root, pinned, ref, src):
        raise SealError(f"foundation-update: {ref} is not shown to be newer than the pinned {pinned} (a commit or branch is compared in "
                        "the template repository, which must be reachable); refusing a possible downgrade of the guard and the engine")


def update(root, ref=None, python=None):
    """`copier update` on a clean tree (conflicts marked inline), then the diff of the files copier keeps against a fresh render of the
    new release. Returns the diff lines. The update changes the working tree only: review it and commit it yourself."""
    answers = read_answers(root)  # copier runs the source's code (--trust): check it, and the ref, before anything is run
    check_source(answers.get("_src_path") or "", answers.get("_commit"))
    if ref:
        check_source(answers["_src_path"], ref)
    check_source_unchanged(root, answers["_src_path"], ref or answers["_commit"])
    refuse_downgrade(root, ref)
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
