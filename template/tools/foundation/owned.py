"""The files that a project owns and the template has a part in. Copier writes them once (copier.yml, `_skip_if_exists`); what an update
does with them is here:
- AGENTS.md, .gitignore, .gitattributes: the marked block is the template's and is replaced, the rest is the project's.
- .claude/settings.json: the template's deny rules and hooks (settings.json next to this file) are added, and those that it no longer has
  go. Nothing else is touched: an update gives an agent no permission.
- The others: what the release changes goes in where the project did not change the same lines. Where it did, the project's version stays,
  and works: what a release needs is in the shared files."""

import json
import os
import re
import subprocess
import tomllib
from pathlib import Path

BLOCKS = ("AGENTS.md", ".gitignore", ".gitattributes")
SETTINGS = ".claude/settings.json"
OTHERS = ("policy.toml", "Makefile", ".github/dependabot.yml", "requirements-dev.txt")
BLOCK = re.compile(r"^(?:#|<!--) foundation: shared\b.*?^(?:#|<!--) foundation: end\b[^\n]*\n", re.MULTILINE | re.DOTALL)
MARK = re.compile(r"^(?:#|<!--) foundation: (?:shared|end)\b", re.MULTILINE)
OFF_SWITCHES = {"defaultMode", "disableAllHooks"}


def block(path):
    """The template's block in this file, or None."""
    found = BLOCK.search(path.read_text(errors="replace")) if path.is_file() else None
    return found and found[0]


def with_block(text, old, fresh):
    """`text` with the block of `fresh`, a new copy of the file; where it has none, all of `fresh` comes first. `old`: the template's text
    that the project has, by which a block that lost its last line is known."""
    was = BLOCK.search(old)
    if was and not BLOCK.search(text):
        text = text.replace(was[0][:was[0].rindex("\n", 0, -1) + 1], was[0], 1)
    if BLOCK.search(text):
        return BLOCK.sub(lambda _: BLOCK.search(fresh)[0], text, count=1)
    if MARK.search(text):
        raise ValueError("a marker line is lost, so nobody can say where the block ends")
    return f"{fresh}\n{text}"


def parts(settings):
    """The lists of agent settings that the template has entries in: the deny rules, and the hooks of each event."""
    found = {"deny": settings.get("permissions", {}).get("deny", []), **settings.get("hooks", {})}
    if not all(isinstance(entries, list) for entries in found.values()):
        raise TypeError("a list is something else")
    return found


def settings_problems(root):
    """What the project's agent settings lack of the template's entries, a key that would switch these off, and rules for another folder of
    sealed data than the project's."""
    shared, keys = json.loads(Path(__file__).with_name("settings.json").read_text()), set()
    try:
        mine = parts(json.loads((Path(root) / SETTINGS).read_text(), object_hook=lambda table: keys.update(table) or table))
    except (OSError, ValueError, AttributeError, TypeError) as e:
        return [f"{SETTINGS}: cannot be read as agent settings ({type(e).__name__})"]
    policy = Path(root) / "policy.toml"
    repo = tomllib.loads(policy.read_text()).get("repo", {}) if policy.is_file() else {"units_dir": ""}
    units = repo.get("units_dir", "units")
    other = units and f"Edit(/{units}/*/sealed/**)" not in shared["permissions"]["deny"]
    return [*([f"policy.toml: [repo] units_dir is {units!r}, but the deny rules and the shared pages are for another folder: put the "
               f"old name back here, then `make change-answers NAME={repo.get('name', '')} units_dir={units}` in repo-foundation "
               "changes all of them by a pull request (not once there is sealed data)"] if other else []),
            *(f"{SETTINGS}: {json.dumps(entry)} is missing (tools/foundation/settings.json has it)"
              for part, entries in parts(shared).items() for entry in entries if entry not in mine.get(part, [])),
            *(f"{SETTINGS}: {key} is not for a project to set" for key in sorted(keys & OFF_SWITCHES))]


def with_settings(text, old, new):
    """The project's settings with the entries of the template: those of `new`, and none that only `old` has."""
    mine, was, now = json.loads(text), parts(json.loads(old)), parts(json.loads(new))
    have = parts(mine)
    for part in {**was, **now}:
        kept = [e for e in have.get(part, []) if e in now.get(part, []) or e not in was.get(part, [])]
        mine.setdefault("permissions" if part == "deny" else "hooks", {})[part] = kept + [e for e in now.get(part, []) if e not in kept]
    return text if mine == json.loads(text) else json.dumps(mine, indent=2, ensure_ascii=False) + "\n"


def merged(rel, mine, was, now):
    """What the project's file `mine` becomes, from the template's files at the pinned and at the new release; None: it stays."""
    text, old, new = (path.read_text() for path in (mine, was, now))
    if text == old:
        return new
    if rel in BLOCKS:
        return with_block(text, old, new)
    if rel == SETTINGS:
        return with_settings(text, old, new)
    if old == new:
        return text
    if rel.endswith(".txt"):  # a lock file is taken whole or not at all: lines of two versions would make a third that nobody compiled
        return None
    done = subprocess.run(["git", "merge-file", "-p", str(mine), str(was), str(now)], capture_output=True, text=True, check=False)
    return None if done.returncode else done.stdout


def carry_over(root, old, new):
    """Bring a release into the files above (`old` and `new`: the template rendered at the pinned and at the new release). Returns the files
    that took it, and those that kept the project's version instead. A block that could not be replaced is for drift.compare to name."""
    taken, kept = [], []
    for rel in (*BLOCKS, SETTINGS, *OTHERS):
        mine, was, now = (Path(base) / rel for base in (root, old, new))
        there = os.path.lexists(mine)
        if not now.is_file() or there and not mine.is_file() or not there and rel in OTHERS:
            continue
        try:
            text = merged(rel, mine, was, now) if there else now.read_text()
        except (OSError, ValueError, AttributeError, TypeError):  # not text, or no settings: `check` or the drift check says so
            text = None
        if there and text == mine.read_text(errors="replace"):
            continue
        if text is None or mine.resolve() != Path(root).resolve() / rel:  # not through a symlink out of the checkout
            kept += [rel] if rel not in BLOCKS else []
        else:
            mine.parent.mkdir(parents=True, exist_ok=True)
            mine.write_text(text)
            taken.append(rel)
    return taken, kept
