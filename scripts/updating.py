"""Bring a release of this template into a clone of a project; update_projects.py opens a pull request with it.

Copier writes the files that a project owns once (copier.yml, `_skip_if_exists`). Those that the template has a part in are for this module:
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
    """Bring a release into the files above (`old` and `new`: the template rendered at the pinned and at the new release). Returns the files
    that took something of it, and those in which something kept the project's version. A block that could not be replaced is for
    drift.compare to name."""
    taken, kept = [], []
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
            taken.append(rel)
    return taken, kept


def restore(root, fresh):
    """Put the template's copy in the place of each shared file that is missing here or differs, and hash them again. What cannot be written
    inside the checkout stays, and `drift.compare` names it."""
    top = Path(root).resolve()
    for rel in [".foundation-managed", *drift.listed(fresh, ".foundation-managed")]:
        mine, theirs = Path(root) / rel, Path(fresh) / rel
        if not theirs.is_file() or mine.is_dir() or mine.is_file() and mine.read_bytes() == theirs.read_bytes():
            continue
        if top not in (mine.parent.resolve(), *mine.parent.resolve().parents):
            continue
        mine.parent.mkdir(parents=True, exist_ok=True)
        mine.unlink(missing_ok=True)
        shutil.copy(theirs, mine)
    if not drift.compare(root, fresh):  # so the script that runs is the template's own
        subprocess.run(["sh", ".githooks/manifest", "update", "--force"], cwd=root, capture_output=True, check=False)


class Update(NamedTuple):
    problems: list  # shared files that do not match the release
    taken: list  # files of the project that took the release's change
    kept: list  # files of the project that changed the same lines, which stay as they are
    diff: str  # what the release changed in these (the template's text only)
    dropped: list  # shared files and blocks that the project had edited: they are the release's again, or gone with it


def update(root, ref, carry_over=carry_over, changed=()):
    """`copier update` to the release `ref` in a clean clone, then the release's part in the files that copier leaves alone (above). A
    shared file is the release's afterwards, whatever the project had changed in it; with the pinned release as `ref` and no `changed`
    answers (`question=answer`) that is all that happens. It changes the working tree only."""
    answers = drift.read_answers(root)  # copier runs the source's code (--trust): check it, and the ref, before anything is run
    src, pinned = answers.get("_src_path"), answers.get("_commit")
    drift.check_source(src, pinned)
    drift.check_source(src, ref)
    if (Path(root) / "foundation.manifest").is_symlink():  # the template's task writes to it
        raise drift.SealError("foundation.manifest is a symlink")
    if not drift.descends(src, pinned, ref):  # an older release would bring back its guard and seal code, and their holes
        raise drift.SealError(f"{ref} is not shown to be newer than the pinned {pinned} in the template repository (which "
                        "must be reachable); refusing a possible downgrade of the guard and the engine")
    with tempfile.TemporaryDirectory() as tmp:
        new = old = drift.fresh_render(root, Path(tmp) / "old")
        edited = {rel: mine.read_bytes() if mine.is_file() else None for rel in drift.listed(old, ".foundation-managed")
                  if not (mine := Path(root) / rel).is_file() or mine.read_bytes() != (old / rel).read_bytes()}
        blocks = {rel: found for rel in owned.BLOCKS if (found := owned.block(Path(root) / rel)) not in (None, owned.block(old / rel))}
        removed = [p for p in (str(f.relative_to(old)) for f in old.rglob("*") if f.is_file()) if not os.path.lexists(Path(root) / p)]
        cmd = [*drift.COPIER, "update", "--trust", "--defaults", "--quiet", "--conflict", "inline", "--vcs-ref", ref,
               *(f"-d{a}" for a in changed)]
        if ref != pinned or changed:
            if subprocess.run(cmd, cwd=root, check=False).returncode:
                raise drift.SealError("copier update failed")
            new = drift.fresh_render(root, Path(tmp) / "new")
        needed = {*drift.listed(new, ".foundation-managed"), *owned.BLOCKS, owned.SETTINGS}
        for rel in removed:  # copier writes a file of the project's own again that the project removed
            if rel not in needed:
                (Path(root) / rel).unlink(missing_ok=True)
        taken, kept = carry_over(root, old, new)
        diff = "".join(subprocess.run(["git", "diff", "--no-index", "--no-prefix", "--", f"old/{rel}", f"new/{rel}"], cwd=tmp, check=False,
                                      capture_output=True, text=True).stdout for rel in kept if not rel.endswith(".txt"))
        restore(root, new)
        dropped = [rel for rel, text in edited.items()
                   if (text != (new / rel).read_bytes() if rel in drift.listed(new, ".foundation-managed")
                       else text is not None and not (Path(root) / rel).is_file())]
        dropped += [f"{rel} (inside its shared block)" for rel, text in blocks.items()
                    if text != owned.block(new / rel) == owned.block(Path(root) / rel)]
        return Update(drift.compare(root, new), taken, kept, diff, dropped)
