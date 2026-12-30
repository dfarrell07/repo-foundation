"""Bring a release of this template into a clone of a project; update_projects.py opens a pull request with it.

Copier only renders the template, at the release that the project has and at the new one. From the two, a shared file (.foundation-managed)
is replaced or removed, and a file that the project owns is written once. Some of these the template has a part in:
- AGENTS.md, .gitignore, .gitattributes: the marked block is the template's and is replaced, the rest is the project's.
- .claude/settings.json: the template's deny rules and hooks (tools/foundation/settings.json) are added, and those that it no longer has
  go. Nothing else is touched: an update gives an agent no permission.
- The others: what the release changes goes in where the project did not change the same lines. Where it did, the project's lines stay,
  and work: what a release needs is in the shared files."""

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path
from typing import NamedTuple

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "template" / "tools"))

import first_move  # noqa: E402
from foundation import drift, owned  # noqa: E402

OTHERS = ("policy.toml", "Makefile", ".github/dependabot.yml", "requirements-dev.txt")
MARK = re.compile(r"^(?:#|<!--) foundation: (?:shared|end)\b", re.MULTILINE)


def with_block(text, old, fresh):
    """`text` with the block of `fresh`, a new copy of the file; where it has none, all of `fresh` comes first. `old`: the template's text
    that the project has, by which a block that lost its last line is known."""
    was = owned.BLOCK.search(old)
    if was and not owned.BLOCK.search(text):
        text = text.replace(was[0][:was[0].rindex("\n", 0, -1) + 1], was[0], 1)
    if owned.BLOCK.search(text):
        return owned.BLOCK.sub(lambda _: owned.BLOCK.search(fresh)[0], text, count=1)
    if MARK.search(text):
        raise ValueError("a marker line is lost, so nobody can say where the block ends")
    return f"{fresh}\n{text}"


def with_settings(text, old, new):
    """The project's settings with the entries of the template: those of `new`, and none that only `old` has."""
    mine, was, now = json.loads(text), owned.parts(json.loads(old)), owned.parts(json.loads(new))
    have = owned.parts(mine)
    for part in {**was, **now}:
        kept = [e for e in have.get(part, []) if e in now.get(part, []) or e not in was.get(part, [])]
        mine.setdefault("permissions" if part == "deny" else "hooks", {})[part] = kept + [e for e in now.get(part, []) if e not in kept]
    return text if mine == json.loads(text) else json.dumps(mine, indent=2, ensure_ascii=False) + "\n"


def merged(rel, mine, was, now):
    """What the project's file `mine` becomes, from the template's files at the pinned and at the new release, and whether lines that both
    changed stayed as the project has them."""
    without = rel == owned.SETTINGS and not was.is_file()  # until v0.5.8 a project without the engine got no settings
    text, old, new = mine.read_text(), "{}" if without else was.read_text(), now.read_text()
    if text == old:
        return new, False
    if rel in owned.BLOCKS:
        return with_block(text, old, new), False
    if rel == owned.SETTINGS:
        return with_settings(text, old, new), False
    if old == new:
        return text, False
    if rel.endswith(".txt"):  # a lock file is taken whole or not at all: lines of two versions would make a third that nobody compiled
        return text, True
    clean, ours = (subprocess.run(["git", "merge-file", "-p", *side, str(mine), str(was), str(now)], capture_output=True, text=True,
                                  check=False) for side in ([], ["--ours"]))
    if ours.returncode:
        raise ValueError(ours.stderr)
    if rel == "policy.toml":
        tomllib.loads(ours.stdout)  # half of a change may not fit the project's lines: then none of it goes in
    return ours.stdout, bool(clean.returncode)


def carry_over(root, old, new):
    """Bring a release into the files above (`old` and `new`: the template rendered at the pinned and at the new release). Returns those in
    which something kept the project's version. A block that could not be replaced is for drift.compare to name."""
    kept = []
    for rel in (*owned.BLOCKS, owned.SETTINGS, *OTHERS):
        mine, was, now = (Path(base) / rel for base in (root, old, new))
        there = os.path.lexists(mine)
        if not now.is_file() or there and not mine.is_file() or not there and rel in OTHERS:
            continue
        try:
            text, stays = merged(rel, mine, was, now) if there else (now.read_text(), False)
        except (OSError, ValueError, AttributeError, TypeError):  # not text, or no settings: `check` or the drift check says so
            text, stays = None, rel not in owned.BLOCKS
        changed = text is not None and not (there and text == mine.read_text())
        if changed and mine.resolve() != Path(root).resolve() / rel:  # not through a symlink out of the checkout
            changed, stays = False, rel not in owned.BLOCKS
        kept += [rel] * stays
        if changed:
            mine.parent.mkdir(parents=True, exist_ok=True)
            mine.write_text(text)
    return kept


def files(base):
    return {str(path.relative_to(base)) for path in Path(base).rglob("*") if path.is_file()}


def content(path):
    return path.read_bytes() if path.is_file() else None


def replace(root, rel, fresh):
    """Put the template's copy of this file in its place in the project, or remove it where the template has none. What lies behind a
    symlink out of the checkout stays, and so does a folder: `drift.compare` names it."""
    mine, theirs, top = Path(root) / rel, Path(fresh) / rel, Path(root).resolve()
    if top not in (mine.parent.resolve(), *mine.parent.resolve().parents) or mine.is_dir() and not mine.is_symlink():
        return
    mine.unlink(missing_ok=True)
    if theirs.is_file():
        mine.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(theirs, mine)


def gone(root, old, new, more):
    """Where the project's own files name a file or a make target that the release no longer has, or a thing of `more` ({pattern: name})."""
    def targets(*bases):
        texts = [path.read_text() for base in bases for path in (base / "Makefile", base / "foundation.mk") if path.is_file()]
        return {name for text in texts for name in re.findall(r"^([a-z][a-z-]*):(?!=)", text, re.MULTILINE)}

    lost = {rel: rel for rel in files(old) - files(new) if not (root / rel).exists()}
    tracked = subprocess.run(["git", "ls-files", "-z"], cwd=root, capture_output=True, text=True, check=True).stdout.split("\0")
    names = {Path(rel).name for rel in tracked if (root / rel).is_file()}
    lost |= {Path(rel).name: rel for rel in lost if rel.endswith(".md") and Path(rel).name not in names}  # a link in the same folder
    wanted = {re.escape(name): rel for name, rel in lost.items()} | more
    wanted |= {rf"(?:make |[a-z-]+\|){name}|{name}(?=\|[a-z])": f"make {name}"  # also in `make seal|unlock`, which may be wrapped
               for name in targets(old) - targets(new, root)}
    wanted = [(re.compile(rf"(?<![\w-])(?:{pattern})(?![\w-])"), what) for pattern, what in wanted.items()]
    # decisions are history, and the shared deny rules in the settings name what a project without sealed data lacks
    shared = {*drift.listed(new, ".foundation-managed"), ".copier-answers.yml", "docs/decisions.md", owned.SETTINGS}
    found = {}
    for rel in tracked:
        if rel in shared or not (root / rel).is_file() or (root / rel).is_symlink():
            continue
        for n, line in enumerate((root / rel).read_text(errors="replace").splitlines(), 1):
            for pattern, what in wanted:
                if pattern.search(line):
                    found.setdefault((rel, what), {})[str(n)] = True
    return [f"{rel} names `{what}` (line {', '.join(lines)})" for (rel, what), lines in sorted(found.items())]


class Update(NamedTuple):
    problems: list  # shared files that do not match the release
    taken: list  # files of the project that took the release's change
    kept: list  # files of the project that changed the same lines, which stay as they are
    diff: str  # what the release changed in these (the template's text only)
    dropped: list  # files and blocks that the project had edited, or had where the release has one: they are the release's now, or gone
    moved: list  # what the one move of an old project leaves to look over
    names: list  # where the project's files name what is gone


def update(root, ref, changed=()):
    """Bring the release `ref` into a clean clone, or with the pinned release as `ref` other answers (`changed`, each `question=answer`), or
    with neither only put back what the project edited. Copier renders the template at both releases, and what differs goes in: a shared
    file is the release's afterwards; a file of the project's own is written where the template did not have it before, and gets the
    release's part where it has one (above). It changes the working tree only, and runs nothing but the hash script, in the render."""
    root = Path(root)
    answers = drift.read_answers(root)  # copier may run the source's code (--trust): check it, and the ref, before anything is run
    src, pinned = answers.get("_src_path"), answers.get("_commit")
    drift.check_source(src, pinned)
    drift.check_source(src, ref)
    if not drift.descends(src, pinned, ref):  # an older release would bring back its guard and seal code, and their holes
        raise drift.SealError(f"{ref} is not shown to be newer than the pinned {pinned} in the template repository (which "
                        "must be reachable); refusing a possible downgrade of the guard and the engine")
    with tempfile.TemporaryDirectory() as tmp:
        new = old = drift.fresh_render(root, Path(tmp) / "old")
        if ref != pinned or changed:
            new = drift.fresh_render(root, Path(tmp) / "new", ref, changed)
        subprocess.run(["sh", ".githooks/manifest", "update", "--force"], cwd=new, capture_output=True, check=True)
        was, now = (set(drift.listed(base, ".foundation-managed")) for base in (old, new))
        before = {rel: content(root / rel) for rel in files(old) | files(new)}
        blocks = {rel: owned.block(root / rel) for rel in owned.BLOCKS}
        dropped = [rel for rel in sorted(was | now)
                   if before.get(rel) not in (content(old / rel), content(new / rel) if rel in now else None)]
        for rel in files(old) - files(new):
            if rel in was or before[rel] == content(old / rel):
                replace(root, rel, new)
        moved = first_move.prepare(root, old, new) if first_move.is_due(answers) else []
        kept = carry_over(root, old, new)
        for rel in files(new) - files(old) - now:
            if not os.path.lexists(root / rel):
                replace(root, rel, new)
        for rel in (".copier-answers.yml", "foundation.manifest", ".foundation-managed", *now):
            replace(root, rel, new)
        diff = "".join(subprocess.run(["git", "diff", "--no-index", "--no-prefix", "--", f"old/{rel}", f"new/{rel}"], cwd=tmp, check=False,
                                      capture_output=True, text=True).stdout for rel in kept if not rel.endswith(".txt"))
        dropped += [f"{rel} (inside its shared block)" for rel, text in blocks.items()
                    if text not in (None, owned.block(old / rel), owned.block(new / rel))
                    and owned.block(root / rel) == owned.block(new / rel)]
        taken = [rel for rel in (*owned.BLOCKS, owned.SETTINGS, *OTHERS) if rel not in kept and content(root / rel) != before.get(rel)]
        names = gone(root, old, new, first_move.GONE if first_move.is_due(answers) else {})
        return Update(drift.compare(root, new), taken, kept, diff, dropped, moved, names)
