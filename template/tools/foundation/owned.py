"""The files that a project owns and the template has a part in: what the gate checks of that part. What an update does with them is in
repo-foundation (scripts/updating.py).
- AGENTS.md, .gitignore, .gitattributes: the marked block is the template's, the rest is the project's.
- .claude/settings.json: the template's deny rules and hooks (settings.json next to this file) must be there."""

import json
import re
import tomllib
from pathlib import Path

BLOCKS = ("AGENTS.md", ".gitignore", ".gitattributes")
SETTINGS = ".claude/settings.json"
BLOCK = re.compile(r"^(?:#|<!--) foundation: shared\b.*?^(?:#|<!--) foundation: end\b[^\n]*\n", re.MULTILINE | re.DOTALL)
OFF_SWITCHES = {"defaultMode", "disableAllHooks"}


def block(path):
    """The template's block in this file, or None."""
    found = BLOCK.search(path.read_text(errors="replace")) if path.is_file() else None
    return found and found[0]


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
