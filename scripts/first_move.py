"""The one update that takes the template's text out of files that a project owned whole: until v0.5.8 every such file was a copy that the
project had to keep up by hand. When no project pins v0.5.8 or older, delete this file, its test and every line that names `first_move` or
`with_engine` (updating.py, with `Update.moved` and `without`; update_projects.py; change_answers.py; project_settings.py; copier.yml).
guard.answers reads only project.toml then."""

import difflib
import functools
import json
import re
import sys
import tomllib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "template" / "tools"))

from foundation import drift, owned, policy  # noqa: E402

FILES = re.compile(r"(?:^# Globs.*\n(?:^#.*\n)*)?^[ \t]*\[ *files *\][ \t]*(?:#.*)?\n(?:(?![ \t]*\[).*\n)*", re.MULTILINE)
REPO = re.compile(r"^\[repo\]\n(?:(?:#.*\n)*(?:name|env_prefix|unit_word|units_dir)[ \t]*=.*\n)*(?:(?:#.*\n)*github[ \t]*=.*\n)?", re.M)
RULE = re.compile(r"^([a-z][a-z-]*):(?!=)((?:.*\\\n)*.*)\n((?:\t.*\n)+)", re.MULTILINE)

GONE = {r"agent bundles?|agent\.(?:age|recipients)|B=agent": "agent bundle"}  # beside the files and make targets that are gone


def is_due(answers):
    """Whether a project with these answers is still at v0.5.8 or older."""
    return "with_engine" in answers


def to_do(changelog):
    """The changelog without the paragraphs about what moved, which fill pages for a project that takes many releases at once. What an older
    section says to merge by hand is done."""
    out = []
    for section in re.split(r"^(?=### )", changelog, flags=re.MULTILINE):
        title, *parts = re.split(r"\n{2,}", section.strip())
        parts = [part for part in parts if part.startswith(("To do", "Newly", "Security:"))]
        out += [title, *parts] if parts else []
    return "\n\n".join(["(Only what is to do and what is newly allowed or refused; the rest is in CHANGELOG.md of repo-foundation.)", *out])


def prepare(root, old, new):
    """Take the template's old text out of the project's files, and out of the same files in `old`, so that updating.carry_over finds only
    what is the project's. What somebody should look over."""
    notes = []
    move_back(root, notes)
    changed = {rel for rel in (*owned.BLOCKS, "policy.toml", "Makefile")
               if all((base / rel).is_file() for base in (root, old, new)) and not (root / rel).is_symlink()
               and (root / rel).read_text() != (old / rel).read_text()}
    now_shared = owned.recipes((new / "foundation.mk").read_text())
    for rel in sorted(changed):
        mine, was, now = (base / rel for base in (root, old, new))
        own = {"AGENTS.md": own_rules, "policy.toml": own_lists, "Makefile": functools.partial(own_targets, now_shared)}.get(rel, own_lines)
        text, before = own(*(path.read_text() for path in (mine, was, now)), notes)
        mine.write_text(text)
        was.write_text(before)
    return notes


def move_back(root, notes):
    """`.foundation-paths` let a project keep a shared file elsewhere. The update writes it where every project has it."""
    for line in drift.listed(root, ".foundation-paths"):
        rel, *to = line.split("#")[0].split()[:2]
        if to and root.resolve() in (root / to[0]).resolve().parents:
            (root / to[0]).unlink(missing_ok=True)
            notes.append(f"{rel}: it is there again, no longer at {to[0]}; correct links to it")
    (root / ".foundation-paths").unlink(missing_ok=True)


def own_lines(mine, old, new, _notes):
    """.gitignore, .gitattributes: what neither template has."""
    shared = {*old.splitlines(), *new.splitlines()}
    own = [line for line in mine.splitlines(keepends=True) if line.rstrip("\n") not in shared]
    return ("".join(own), old) if own else (old, old)


def own_rules(mine, old, _new, notes):
    """AGENTS.md: what the project added; all of it but the title when it also changed the template's text."""
    was, lines = old.splitlines(keepends=True), mine.splitlines(keepends=True)
    steps = difflib.SequenceMatcher(None, was, lines, autojunk=False).get_opcodes()
    if {step[0] for step in steps} <= {"equal", "insert"}:
        return "".join(line for step, _, _, first, last in steps if step == "insert" for line in lines[first:last]).lstrip("\n"), old
    notes.append("AGENTS.md: the project's own text is whole below the shared rules; cut what they already say, and make its numbered "
                 "rules bullets")
    return mine.removeprefix(was[0]).lstrip("\n"), old


def own_names(mine, old, new, notes):
    """policy.toml: the names in [repo] go, since tools/foundation/project.toml has them now, from .copier-answers.yml."""
    was = tomllib.loads(old)["repo"]
    notes += [f"policy.toml: [repo] {key} was {value!r}, but .copier-answers.yml says {was[key]!r}, which counts now: another answer comes "
              "with `make change-answers` in repo-foundation" for key, value in tomllib.loads(mine).get("repo", {}).items()
              if was.get(key, value) != value]
    return [REPO.sub(lambda _: REPO.search(new)[0], text, count=1) for text in (mine, old)]


def own_lists(mine, old, new, notes):
    """policy.toml: [files] keeps the patterns that the shared lists lack. A shared pattern that the project had taken out of `allow` goes
    into `without`, so that it stays as narrow as the project made it: an update allows nothing that the project refused."""
    mine, old = own_names(mine, old, new, notes)
    data, was = tomllib.loads(mine), tomllib.loads(old)["files"]
    files = data["files"]
    refused = [p for p in was["allow"] if p in policy.ALLOW and p not in files["allow"]]
    lists = {"allow": [p for p in files["allow"] if p not in {*policy.ALLOW, *was["allow"]}],
             "deny": [p for p in files.get("deny", []) if p not in {*policy.DENY, *was["deny"]}]}
    lists |= {key: value for key, value in files.items() if key not in {*lists, "max_mib", "without"}}  # a key that the project reads itself
    if refused:
        lists["without"] = refused
    if files.get("max_mib", policy.MAX_MIB) != policy.MAX_MIB:
        lists["max_mib"] = files["max_mib"]
    empty = FILES.search(new)[0]
    comment = "".join(line for line in empty.splitlines(keepends=True) if line.startswith(("[", "#")))
    section = comment + "".join(f"{key} = {json.dumps(value, ensure_ascii=False)}\n" for key, value in lists.items()) + "\n"
    text = FILES.sub(lambda _: section, mine, count=1)
    if tomllib.loads(text) != {**data, "files": lists}:
        notes.append("policy.toml: [files] still repeats the shared lists of tools/foundation/policy.py; an owner may cut them")
        if refused:
            notes.append(f"policy.toml: every project may track {', '.join(refused)} now, which this one had taken out: an owner who still "
                         "refuses that adds it to `without`")
        return mine, old
    notes.append("policy.toml: [files] keeps the project's own patterns; those of every project are in tools/foundation/policy.py")
    return text, FILES.sub(lambda _: empty, old, count=1)


def needs(head):
    """The prerequisites in the first line of a rule, without its comment."""
    return head.partition("#")[0].replace("\\\n", " ").split()


def own_targets(now_shared, mine, old, new, notes):
    """Makefile: the project's variables and targets, without the recipes and lines of the old template, and without a recipe for one of the
    targets `now_shared`, which make would leave out."""
    shared = {**{name: ([], "") for name in now_shared}, **{name: (needs(head), recipe) for name, head, recipe in RULE.findall(old)}}
    kept = []
    for name, head, recipe in RULE.findall(mine):
        if name not in shared:
            continue
        own = [need for need in needs(head) if need not in shared[name][0]]
        if own:  # what make runs before the shared recipe
            kept.append(f"{name}: {' '.join(own)}\n")
            notes.append(f"Makefile: `{kept[-1].strip()}` stays, as a line without a recipe")
        if recipe != shared[name][1]:
            lost = [line.strip() for line in recipe.splitlines() if line not in shared[name][1].splitlines()]
            notes.append(f"Makefile: the shared recipe replaced the project's own for {name}"
                         + (", which had: " + "; ".join(f"`{line[:120]}`" for line in lost) if lost else ""))
    lines = {line for line in old.splitlines(keepends=True) if line.strip() and not line.startswith("\t")}
    rest = RULE.sub(lambda rule: "" if rule[1] in shared else rule[0], mine)
    rest = "".join(line for line in rest.splitlines(keepends=True) if line not in lines)
    rest = re.sub(r"\n{3,}", "\n\n", rest + "\n" + "".join(kept)).strip("\n")
    return new.replace("include foundation.mk\n", f"{rest}\n\ninclude foundation.mk\n"), new
