"""The files that a project owns and the template has a part in: what the gate checks of that part. What an update does with them is in
repo-foundation (scripts/updating.py).
- AGENTS.md, .gitignore, .gitattributes: the marked block is the template's, the rest is the project's.
- .claude/settings.json: the template's deny rules and hooks (settings.json next to this file) must be there.
- Makefile: no recipe for a target that has one in foundation.mk, which is included last and wins."""

import json
import re
import tomllib
from pathlib import Path

BLOCKS = ("AGENTS.md", ".gitignore", ".gitattributes")
SETTINGS = ".claude/settings.json"
BLOCK = re.compile(r"^(?:#|<!--) foundation: shared\b.*?^(?:#|<!--) foundation: end\b[^\n]*\n", re.MULTILINE | re.DOTALL)
RULE = re.compile(r"([^#:=]+):(?!:*=)([^=;#]*;)?")  # its targets, and whether a recipe follows in the same line
OFF_SWITCHES = {"defaultMode", "disableAllHooks"}
# Permissions for any command at all: `*`, `Bash`, `Bash(*)`, and any command behind a shell or sudo
OPENS_ALL = re.compile(r"\*+|(?:Bash|PowerShell|Monitor)(?:\([\s:*]*\))?|Bash\((?:(?:ba|z)?sh|eval|sudo)(?: -\w+)?[\s:]*\*\)")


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
    """What the project's settings lack of the template's entries, a key that would switch these off, a permission for every command, and
    rules for another folder of sealed data than the project's."""
    shared, keys = json.loads(Path(__file__).with_name("settings.json").read_text()), set()
    try:
        settings = json.loads((Path(root) / SETTINGS).read_text(), object_hook=lambda table: keys.update(table) or table)
        mine, allowed = parts(settings), [] + settings.get("permissions", {}).get("allow", [])  # a TypeError where it is no list
        opening = [rule for rule in allowed if OPENS_ALL.fullmatch(rule)]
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
            *(f"{SETTINGS}: {json.dumps(rule)} allows every command: name the programs that need no question, as `Bash(make gate)`"
              for rule in opening),
            *(f"{SETTINGS}: {key} is not for a project to set" for key in sorted(keys & OFF_SWITCHES))]


def recipes(text):
    """The targets of a makefile that have a recipe."""
    found, targets = set(), []
    for line in text.replace("\\\n", " ").splitlines():
        if line.startswith("\t"):
            found.update(targets)
        elif rule := RULE.match(line):
            targets = rule[1].split()
            found.update(targets if rule[2] else [])
        elif not re.match(r"\s*(?:#|$|if|else|endif)", line):  # these may stand between a rule and its recipe
            targets = []
    return found


def lost_recipes(root):
    """The project's recipes that make would leave out with only a warning: its tests may be one."""
    mine, shared = (recipes(path.read_text(errors="replace")) if (path := Path(root) / name).is_file() else set()
                    for name in ("Makefile", "foundation.mk"))
    return [f"Makefile: its recipe for `{name}` never runs, since foundation.mk has one: "
            + ("name its packages in requirements-dev.in, then `make lock-deps` (what `install` depends on runs before there is a .venv)"
               if name == "install" else f"call it `my-{name}` and add the line `{name}: my-{name}`") for name in sorted(mine & shared)]
