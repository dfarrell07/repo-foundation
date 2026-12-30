"""`python3 -m tools.foundation <command>`: sealed bundles for one unit (--unit ID). Key commands need a person at a
terminal and refuse to run under an agent program."""

import argparse
import os
import re
import shlex
import subprocess
import sys
from pathlib import Path

from . import drift, guard, history, owned, policy, scan, seal

ROOT = Path(__file__).resolve().parents[2]


def owners(root=ROOT):
    found = policy.load(Path(root) / "policy.toml").get("keys", {}).get("owners", [])
    for owner in found:
        if not isinstance(owner, str) or not re.fullmatch(r"[a-z]+", owner):
            raise seal.SealError(f"policy.toml [keys] owners: {owner!r} is not an owner name (lowercase letters only)")
    return found


def retired_units(root=ROOT):
    """policy.toml [keys] retired, a list that an owner writes: the units, or single bundles (`unit/inventory`), that may go."""
    found = policy.load(Path(root) / "policy.toml").get("keys", {}).get("retired", [])
    if not isinstance(found, list) or not all(isinstance(name, str) for name in found):
        raise seal.SealError('policy.toml [keys] retired is a list of names: ["cabin", "barn/inventory"]')
    return found


def unit_dir(root, unit):
    """The folder of one unit. The name is optional when exactly one unit exists."""
    base = Path(root) / seal.units_dir(root)
    if not unit:
        found = sorted(p.name for p in base.glob("*/") if p.is_dir()) if base.is_dir() else []
        if not found:
            raise seal.SealError(f"there is no {seal.UNIT_WORD} yet: mkdir -p {seal.units_dir(root)}/first, then docs/keys-runbook.md, "
                                 "section 'First setup'")
        if len(found) != 1:
            raise seal.SealError(f"which {seal.UNIT_WORD}? UNIT=<{' or '.join(found)}>")
        unit = found[0]
    if not re.fullmatch(r"[a-z][a-z0-9_-]*", unit):
        raise seal.SealError(f"the {seal.UNIT_WORD} id is lowercase letters, digits, dashes and underscores")
    d = base / unit
    if not d.is_dir():
        raise seal.SealError(f"no such {seal.UNIT_WORD}: {unit}")
    return d


def check_all(root):
    """Problems in every unit's bundles (the gate)."""
    own, problems = owners(root), []
    for d in sorted((Path(root) / seal.units_dir(root)).glob("*/")):
        problems += seal.check_sealed_folder(d)
        for name in seal.BUNDLES:
            found = seal.check_bundle(d, name, own)
            if not own and (d / "sealed" / f"{name}.age").exists():
                found.append(f"{d.name}/{name}: policy.toml [keys] owners is empty")
            age, rel = d / "sealed" / f"{name}.age", f"{seal.units_dir(root)}/{d.name}/sealed/{name}.age"
            if seal.reseal_pending(d, name) and not list_from_main(d, name):
                if history.missing_history(ROOT):
                    said = history.NO_HISTORY
                else:
                    said = ("changed but is not sealed to the current recipients: make seal (after a merge: "
                            "docs/keys-runbook.md, section 'Merge conflict on a .age file'). Where that refuses "
                            "because policy.toml differs from main (an owner left), have the edit merged to main before the key change, or "
                            f"keep it aside and put main's bundle back: git checkout {history.branch_bases(ROOT)[0][:12]} -- "
                            f"{rel} {rel.removesuffix('.age')}.sealed-to")
                found.append(f"{d.name}/{name}: {age.name} {said}")
            problems += [seal.typed(problem, d, name) for problem in found]
    return problems


def list_from_main(d, name):
    """ROOT, not the folder of the unit: the hook checks an export of the index, which has no .git."""
    age = seal.paths(d, name)[0]
    return history.list_from_main(ROOT, age.relative_to(d.parents[1]).as_posix(), age)


def warn_all(root):
    """Warnings (the gate still passes) for every unit's bundles."""
    units = sorted((Path(root) / seal.units_dir(root)).glob("*/"))
    return [seal.typed(w, d, name) for d in units for name in seal.BUNDLES
            for w in seal.bundle_warnings(d, name, list_from_main(d, name) if seal.reseal_pending(d, name) else "")]


def setup_warnings(root):
    """What `make install` and a person set up on each computer, and git does not carry."""
    hooks = subprocess.run(["git", "-C", str(root), "config", "core.hooksPath"], capture_output=True, text=True, check=False)
    if hooks.stdout.strip() != ".githooks":
        yield "this checkout does not run the git hooks, so no commit or push is scanned: make install-git"
    if not any(file.is_file() for file in guard.words_files(root)) and any((Path(root) / seal.units_dir(root)).glob("*/sealed/*.age")):
        yield (f"no {guard.words_files(root)[0]} on this computer: no scan looks for your private words "
               "(docs/guard.md, section 'Private words')")
    if not policy.answers()["private_files"]:  # what lies there on purpose must not go into a file that everybody may read
        return
    ignored = guard.git_says(root, "ls-files", "-z", "--others", "--ignored", "--exclude-standard", "--", ":(exclude).venv",
                             *(f":(glob,icase)**/{name}/**" for name in ("private", "originals")), limit=30).count("\0")
    if ignored:
        yield (f"git ignores {ignored} file(s) in folders named private or originals, so no commit and no other computer has them: what "
               "belongs in the project goes into a folder of another name")


def scan_words(root=ROOT):
    return guard.protected_words(policy.load(Path(root) / "policy.toml")) + guard.words_kept_here(root)


def file_words(root=ROOT):
    """The private words that may stand in no file: CI has no list of them, so this protects what leaves a computer that has one."""
    return [] if policy.answers()["private_files"] else guard.words_kept_here(root)


def shared_files(root=ROOT):
    """Everybody may read them in repo-foundation, and nobody can take a word out of them here."""
    return {".foundation-managed", "foundation.manifest", *drift.listed(root, ".foundation-managed")}


def report_range(base, head, main, remote=None):
    """Scan the commits of base..head, and compare their bundles with those of `main`, where the range goes in the end."""
    lost = []
    try:
        problems = history.scan_range(ROOT, base, head, scan_words(), policy.load(ROOT / "policy.toml")["files"], remote, file_words(),
                                      shared_files())
        touched = history.commits(ROOT, base, head, remote, history.BUNDLE_FILES)
        problems += history.stale_bundles(ROOT, main, touched, head)
        lost = history.lost_bundles(ROOT, main, head, history.merge_bases(ROOT, main, head), retired_units())
    except seal.SealError as e:
        problems = [f"cannot scan the range: {e}"]
    if problems:
        print("refused, a commit or tag in the range would publish data that is not allowed:", file=sys.stderr)
        print("\n".join(f"  {p}" for p in problems), file=sys.stderr)
        print("Fix it in the history (rebase or amend; make a tag again), not with a new commit on top: the old one would still be pushed.",
              file=sys.stderr)
    for problem in lost:
        print(f"refused: {problem}", file=sys.stderr)
    return 1 if problems or lost else 0


def cmd_scan_push(args):
    """The pre-push hook: stdin lines are `<local ref> <local sha> <remote ref> <remote sha>`; scan every commit each adds."""
    status, asked = 0, not policy.answers()["private_files"]
    for line in sys.stdin.read().splitlines():
        if not line.strip():
            continue
        fields = line.rsplit(" ", 3)  # the local ref may hold spaces: git passes `HEAD@{1 day ago}` as it was typed
        if len(fields) != 4:
            print("refused: cannot read the line git gave the pre-push hook", file=sys.stderr)
            status = 1
            continue
        _, local, ref, remote = fields
        if history.ZERO.fullmatch(local):
            continue  # a deletion pushes no commits
        if not asked:
            asked, why = True, policy.why_not_private(args.url)
            if why:
                print(f"refused: the files of this project must stay private, but {why}.", file=sys.stderr)
                return 1
        status |= report_range(remote, local, "refs/remotes/origin/main", args.remote)
        for kind in scan.scan_name(re.sub("^refs/(?:heads|tags)/", "", ref), scan_words(), ROOT):
            print(f"refused: the branch or tag name holds {kind} (never printed). Rename it, then push.", file=sys.stderr)
            status = 1
    return status


def cmd_scan_range(args):
    """CI: the commits of a pull request or a push (base..head)."""
    status = report_range(args.base, args.head, args.base)  # not origin/main: after a push to main that is `head`
    for problem in (unsealed := history.unsealed_lists(ROOT, args.base, args.head)):  # not in the push hook: a branch may wait for its seal
        print(f"refused: {problem}", file=sys.stderr)
    return 1 if unsealed else status


def cmd_drift_rerender(_args):
    """CI: render the template again at the pinned commit and compare the shared files."""
    problems = drift.rerender(ROOT)
    for problem in problems:
        print(f"drift: {problem}", file=sys.stderr)
    if not problems:
        print("drift-rerender: the shared files match the template at the pinned commit")
    return 1 if problems else 0


def cmd_scan_message(args):
    """The commit-msg hook: refuse a message that holds a secret-shaped value or a sealed word (never printing the value)."""
    words = scan_words()
    found = scan.scan_message(Path(args.file).read_text(errors="replace"), words, ROOT)
    if found:
        print("commit-msg: refused, the message would publish data that is not sealed:", file=sys.stderr)
        print("\n".join(f"  {f}" for f in found), file=sys.stderr)
        print("Reword it without the value or the path (name what changed, not the data), then commit again.", file=sys.stderr)
    return 1 if found else 0


def need_person():
    if not sys.stdin.isatty() or os.environ.get("CLAUDECODE"):
        raise seal.SealError("this step is for a person at a terminal, with no agent program running")
    seal.refuse_beside_agents("this step is refused")


def owner_bundles(unit):
    """The bundles a new key goes into: human, and inventory where the unit keeps one."""
    return [name for name in seal.BUNDLES if name == "human" or seal.paths(unit, name)[1].exists()]


def human_keys(unit):
    rec = seal.paths(unit, "human")[1]
    try:
        return seal.parse_recipients(rec.read_text()) if rec.exists() else []
    except (seal.SealError, ValueError) as e:  # ValueError: it is no text
        raise seal.SealError(f"{rec}: {e}") from e


def add_and_say_next(unit, entries):
    """Add keys to the bundles of a unit, and say what that list needs next."""
    names = owner_bundles(unit)
    seal.add_recipients(unit, names, entries)
    print(f"Added to {' and '.join(names)}.")
    missing = seal.check_recipients("human", human_keys(unit), owners())
    if missing:
        said = "The list is not complete, so do not commit it yet. " + "; ".join(missing)
    elif seal.paths(unit, "human")[0].exists():
        said = "Next, once every list has its new keys: make seal, which shows them for approval and seals the data again. Commit."
    else:
        said = "Next: make seal, which shows the keys for approval and makes the folder for the files."
    print(seal.typed(said, unit))


def cmd_add_yubikey(args):
    need_person()
    d = unit_dir(ROOT, args.unit)
    if args.owner not in owners():
        raise seal.SealError(f"{f'unknown owner {args.owner}' if args.owner else 'say whose key it is, OWNER=<name>'}: policy.toml [keys] "
                             f"owners has {', '.join(owners()) or 'nobody yet'}; a new name goes there first, on main")
    entries = human_keys(d)
    kind = "spare" if any(entry[:2] == (args.owner, "primary") for entry in entries) else "primary"  # both open the same
    input(f"Plug in only the key to enroll ({args.owner} {kind}), then press Enter. It will ask for a PIN, then a touch. ")
    name = f"{args.owner}-{kind}"
    here = {key for key, *_ in seal.plugged_in()}
    if both := [entry for entry in entries if entry[2] in here]:
        raise seal.SealError(f"this YubiKey has a key of the list already ({seal.named(both)}), and who loses it would lose both: plug in "
                             "only the other YubiKey; nothing was made")
    found = seal.unused_key(d, name, entries)
    if found and input(f"It already holds a key for {args.owner} {kind} that no list on this computer has (a failed enrolment?). "
                       "Enter takes it; type new to make another (it has room for 20): ").strip() == "new":
        found = None
    key, identity = found or seal.new_yubikey(name, entries)
    print(f"Key: {seal.shown(args.owner, kind, key)}")
    print("It must open a test message now (PIN once, then a touch).")
    seal.prove_key(key, identity)  # the recipients file is written only after this succeeds
    add_and_say_next(d, [(args.owner, kind, key)])


def run_in(root, *args):
    """Run a key command in another checkout, with the engine and the questions of its own. Whether it worked."""
    print(f"\n{root}: {as_make(args)}", flush=True)
    command = [sys.executable, "-I", "-P", "-S", "tools/foundation/launch.py", "tools.foundation", *args]
    return subprocess.run(command, cwd=root, check=False).returncode == 0


def run_all(steps, left=()):
    """Run [(checkout, *arguments)] in turn. One that fails ends the steps of its checkout only, Ctrl-C all of them. What is not done then
    is said as commands to type, with the lines of `left`."""
    failed, stopped = {}, False
    for root, *args in steps:
        try:
            done = not stopped and root not in failed and run_in(root, *args)
        except KeyboardInterrupt:
            done, stopped = False, True
        if not done:
            failed.setdefault(root, []).append(args)
    if failed or left:
        raise seal.SealError("\n  ".join(["not finished:", *(as_line(root, steps) for root, steps in failed.items()), *left]))


def keys_to_take(unit, offered, own, paper):
    """What the list of a unit lacks of the `offered` keys: those of its owners, and with `paper` "same" the paper, unless another one is in
    use there."""
    before = human_keys(unit)
    papers, offered_papers = ({key for _, kind, key in some if kind == "recovery"} for some in (before, offered))
    take = paper == "same" and {key for key in papers if not seal.removed_from(key, unit)} <= offered_papers
    return [entry for entry in offered if entry[2] not in {key for *_, key in before}
            and (take if entry[1] == "recovery" else entry[0] in own)]


def cmd_add_keys(args):
    """Take over the keys that this project's owners have in another unit or project, so that nobody enrolls a YubiKey twice."""
    need_person()
    if args.all:
        folder, offered = seal.keys_from(ROOT, args.source)
        people, owned = seal.people(offered), {key for _, kind, key in offered if kind != "recovery"}
        units = {ROOT: sorted({unit for unit, *_ in seal.key_lists(ROOT / seal.units_dir(ROOT))}), **seal.other_projects(ROOT)}
        todo = [(root, "--unit", unit.name, "add-keys", str(folder), "--paper", args.paper) for root in units for unit in units[root]
                if seal.people(human_keys(unit)) == people and owned & {key for *_, key in human_keys(unit)}  # not another alpha
                and keys_to_take(unit, offered, people, args.paper)]
        print(f"Lists of the same owners that lack a key of {folder}: {'none' if not todo else ''}")
        print("\n".join(f"  {root}: {unit}" for root, _, unit, *_ in todo))
        if todo and input("Add them there? Type yes: ").strip() != "yes":
            raise seal.SealError("not confirmed; nothing added")
        return run_all(todo)
    d, own = unit_dir(ROOT, args.unit), owners()
    if not own:
        raise seal.SealError("policy.toml [keys] owners is empty: name this project's owners there first")
    folder, offered = seal.keys_from(ROOT, args.source)
    before = human_keys(d)
    new = keys_to_take(d, offered, own, args.paper)
    if not new:
        raise seal.SealError(f"{folder} has no key of {', '.join(own)} that is not in this list already")
    broken = set(seal.check_recipients("human", before + new, own)) - set(seal.check_recipients("human", before, own))
    if broken:
        raise seal.SealError("; ".join(sorted(broken)) + "; nothing added")
    print(f"From {folder}:")
    print("\n".join(f"  {seal.shown(*entry)}" for entry in new))
    seal.refuse_removed(d, new)
    if any(kind != "recovery" for _, kind, _ in new):  # the paper was read back when it was made
        print("Plug in one of these YubiKeys: it must open a test message (PIN once, then a touch).")
        held = [(key, line) for key, line, _ in seal.yubikeys() if key in {key for _, _, key in new}]
        if not held:
            raise seal.SealError(f"no key of this list is on the YubiKey; nothing added ({seal.named(new)})")
        seal.prove_key(*held[0])
    add_and_say_next(d, new)


def cmd_remove_key(args):
    """One key is lost or retired: take it out of every list of the project and say what to do next."""
    need_person()
    (owner, kind, key), places = seal.find_key(ROOT, args.key)
    stays = kind == "recovery" and not args.all and input(
        "Is this paper lost or replaced everywhere? Then press Enter. If it only leaves this project, and others keep it, type stays: "
    ).strip().lower() == "stays"
    leaves = stays or kind != "recovery" and owner not in owners()
    # before the removal: after it, this command finds the key no more, so it could not be typed again
    source, todo, unread = ROOT / seal.units_dir(ROOT) / places[0].partition("/")[0], {}, []
    for root, units in ({} if leaves else seal.other_projects(ROOT)).items():
        try:
            if steps := steps_for_lost_key(units, key, source):
                todo[root] = steps
        except (seal.SealError, OSError, ValueError) as e:
            unread.append(f"{e}: correct it, then there, if it has this key: make remove-key KEY={key[-8:]}")
    if todo and not args.all:  # said now: once the key is gone here, ALL=1 finds it no more
        print(f"Other projects on this computer have this key too: {len(todo)}. With ALL=1 this command goes on there: Ctrl-C, and add it.")
    if input(f"Remove {seal.shown(owner, kind, key)} from {', '.join(places)}? Type its last 8 characters: ").strip() != key[-8:]:
        raise seal.SealError("not confirmed; nothing removed")
    for place, *entry, note in seal.remove_key(ROOT, key, owners(), stays):
        print(f"REMOVED {place}: {seal.shown(*entry)}  ({note})")
    print("Next: make seal (with any key that was listed until now), commit the changed files in sealed/, make backup, and destroy the")
    print("older backups, which the key opens. Change what it could read. Another checkout of this project needs a git pull after that.")
    if stays:
        print("The other projects keep this paper. Mind where the new one goes: docs/keys-runbook.md, \"An owner leaves\".")
    elif leaves:
        print(f"{owner} may be an owner of other projects too, so the key stays there: where they leave one as well, the same in it.")
    if args.all:
        return run_all([(ROOT, "seal"), *((root, *step) for root, steps in todo.items() for step in steps)], unread)
    if todo:
        print("Other projects on this computer have the same key. What is left to do there:")
    print("".join(f"  {as_line(root, steps)}\n" for root, steps in todo.items()), end="")
    if unread:
        print("\n  ".join(["Not looked at:", *unread]))


def steps_for_lost_key(units, key, source):
    """What takes a key out of every list of another project, as arguments of this command: `add-keys` where a list lacks a key that
    `source` has in its place, then `remove-key` and `seal`. Nothing where no list has it."""
    listed = {unit: human_keys(unit) for unit in units}
    gone = next((entry for keys in listed.values() for entry in keys if entry[2] == key), None)
    if not gone:
        return []
    instead = {new for owner, kind, new in human_keys(source)
               if (kind == "recovery") == (gone[1] == "recovery") and owner == gone[0] and new != key}
    short = [unit for unit, keys in listed.items() if key in {k for *_, k in keys} and instead - {k for *_, k in keys}]
    return [*(("--unit", unit.name, "add-keys", str(source)) for unit in short), ("remove-key", key), ("seal",)]


def as_line(root, steps):
    """The steps in one checkout as a person types them."""
    return " && ".join([f"cd {shlex.quote(str(root))}", *map(as_make, steps)])


def as_make(step):
    unit, (command, *value) = (step[1], step[2:]) if step[0] == "--unit" else ("", step)
    names = {"add-keys": "FROM", "remove-key": "KEY"}
    given = [f"UNIT={unit}"] * bool(unit) + [f"{names[command]}={shlex.quote(v[-8:] if command == 'remove-key' else v)}" for v in value[:1]]
    return " ".join(["make", command, *given, *["PAPER=own"] * (value[1:] == ["--paper", "own"])])


def cmd_recovery_key(args):
    need_person()
    d = unit_dir(ROOT, args.unit)
    print("Run this on a computer that is offline, then switch it off or keep it offline until the paper is stored.")
    made, pub = seal.new_age_key(seal.post_quantum(human_keys(d)))
    secret = seal.recovery_secret(made, pub)
    print("Choose a passphrase for the paper copy; keep it apart from the paper.")
    armored = seal.run_tool(["age", "-p", "-a"], input=(secret + "\n").encode(), stdout=subprocess.PIPE)
    if armored.returncode or b"BEGIN AGE ENCRYPTED FILE" not in armored.stdout:
        raise seal.SealError("age -p failed; nothing added")
    block = armored.stdout.decode()
    print("Print this block, store it in two off-site places, then clear the screen:\n")
    print(block)
    print("Now prove the paper: type the same passphrase once more; the block is decrypted again and compared.")
    seal.verify_paper(block, secret)
    print(f"The paper decrypts back to the key: {seal.shown('offline', 'recovery', pub)}\nWrite this fingerprint on it.")
    add_and_say_next(d, [("offline", "recovery", pub)])
    if [kind for _, kind, _ in human_keys(d)].count("recovery") > 1:
        print("The old paper opens the data until you make remove-key KEY=<the old recovery key>, make seal.")


def approve_waiting(d):
    """Before a unit's bundle is opened or sealed: a list that changed since it was approved on this computer is shown and asked about."""
    if not all(seal.approved(d, name) for name in seal.BUNDLES if seal.paths(d, name)[1].exists()):
        need_person()
        print(f"{seal.UNIT_WORD} {d.name}:")
        approve_unit(d)


def approve_unit(d):
    """Show what changed in the lists of one unit since the last approval on this computer, and record the person's yes."""
    raws = {name: seal.read_recipients(d, name) for name in seal.BUNDLES if seal.paths(d, name)[1].exists()}  # read once
    for name, raw in raws.items():  # check all before asking; what is recorded is what was shown
        problems = seal.check_recipients(name, seal.parse_recipients(raw.decode(errors="replace")), owners())
        if problems:
            raise seal.SealError(seal.typed("; ".join(problems), d))
    changes = {name: seal.recipient_changes(d, name, raw) for name, raw in raws.items()}
    for name, lines in changes.items():
        print(f"--- {name}.recipients: changes since the last approval on this computer")
        print("\n".join(lines) if lines else "none (the keys are the ones you approved before)")
    if any(line.startswith(("ADDED", "CHANGED")) and seal.COMPARED not in line for lines in changes.values() for line in lines):
        print("Compare the fingerprint of each key that was not approved here before with the owner who holds it, by phone or in person;")
        print("your own, and a recovery key, with the one shown when it was made. A Git author name is no proof.")
    if input("Are these the right keys? Type yes: ").strip() != "yes":
        raise seal.SealError("not approved")
    for name, raw in raws.items():
        seal.approve(d, name, owners(), raw)
    print("approved on this computer")


def cmd_check(args):
    """What must hold whatever the project's own check does (`make check`, the commit hook and CI run this one first)."""
    root = Path(args.content_root or ROOT).resolve()
    files = policy.load(root / "policy.toml")["files"]
    tracked = policy.tracked(ROOT)
    problems = policy.violations(tracked, files, root) + owned.settings_problems(root) + owned.lost_recipes(root) + check_all(root)
    problems += [f"{p}: holds {kind} (remove it from git history and replace it)" for p, kind in scan.secret_files(root, tracked)]
    if policy.answers()["sealed"]:  # elsewhere no such file may be tracked at all
        problems += seal.stray_files(tracked, seal.units_dir(root))
    problems += scan.word_files(root, set(tracked) - shared_files(root), file_words())
    if not policy.violations(["any/file.unlisted"], files):
        problems.append("policy.toml: [files] allow lets every file in: name the kinds that belong here")
    warnings = warn_all(root)
    if not (args.content_root or os.environ.get("CI")):  # of a working copy, not of what a hook laid out or of CI
        warnings += setup_warnings(root)
    for line in [f"warning: {warning}" for warning in warnings] + problems:
        print(line, file=sys.stderr)
    return 1 if problems else 0


def cmd_seal(args):
    """Bring the bundles in step with what is unlocked and with their lists of keys. A bundle that is locked is opened only when its list
    changed: in memory, with one touch."""
    units = [unit_dir(ROOT, args.unit)] if args.unit or args.force else sorted((ROOT / seal.units_dir(ROOT)).glob("*/"))
    names = [args.bundle or "human"] if args.bundle or args.force else seal.BUNDLES
    bundles = [(d, name) for d in units for name in names if seal.paths(d, name)[1].exists()]
    if not bundles:
        raise seal.SealError(seal.typed("no list of keys yet: make add-yubikey, or make add-keys (from another list)",
                                        units[0] if units else ROOT / seal.units_dir(ROOT) / "first"))
    unlocked = [(d, name) for d, name in bundles if seal.paths(d, name)[2].exists()]
    first = [(d, name) for d, name in bundles if (d, name) not in unlocked and not seal.paths(d, name)[0].exists()]
    opened = [bundle for bundle in bundles if bundle not in unlocked and seal.reseal_pending(*bundle)]
    if opened:
        need_person()
    for bundle in opened:
        seal.refuse_to_open(*bundle)  # before any question
    for d in dict.fromkeys(d for d, _ in [*unlocked, *first, *opened]):
        approve_waiting(d)
    for d, name in first:
        seal.make_unlocked(d)  # made by hand, it would be open to others, and in Time Machine
        said = (f"{d.name}/{name}: mkdir {seal.paths(d, name)[2].relative_to(ROOT)}, put the files into it, then make seal, make lock, and "
                f"commit {d.relative_to(ROOT)}/sealed")
        print(seal.typed(said, d, name))
    wrote = False
    for d, name in bundles:
        if (d, name) not in first:
            try:
                now = seal.seal(d, name, owners(), args.force, os.environ.get(seal.IDENTITY_ENV) or None)
            except seal.SealError as e:
                raise seal.SealError(f"{d.name}/{name}: {e}") from e
            if now:
                files = f" {len(seal.read_tree(seal.paths(d, name)[2]))} files" if (d, name) in unlocked else ""
                print(f"{d.name}/{name}: sealed{files}, to {seal.named(human_keys(d))}")
            wrote |= now
    if wrote:
        print(f"Commit the files in {seal.units_dir(ROOT)}/*/sealed/ now.")
    elif not first:
        print("nothing to do: each bundle holds what is unlocked, and is sealed to its list")
    if args.all:
        run_all([(root, "seal") for root in seal.other_projects(ROOT)])


def cmd_unlock(args):
    need_person()
    d = unit_dir(ROOT, args.unit)
    approve_waiting(d)
    files = seal.unlock(d, args.bundle, os.environ.get(seal.IDENTITY_ENV) or None, owners())
    folder = seal.paths(d, args.bundle)[2].relative_to(ROOT)
    print(f"unlocked {len(files)} files into {folder}/ (make seal after a change, make lock when done)")


def cmd_lock(args):
    d = unit_dir(ROOT, args.unit)
    print("locked" if seal.lock(d, args.bundle, args.discard) else "already locked")
    if seal.uncommitted(d, args.bundle):
        print(f"warning: {args.bundle}.age is not committed, and it is the only copy of what you sealed: commit the files in "
              f"{seal.units_dir(ROOT)}/{d.name}/sealed/ now", file=sys.stderr)


def backup_folder(dest):
    """Each project's own folder on the disk that holds the backups: the units of two projects often have the same names."""
    if not dest:
        raise seal.SealError("DEST=<a folder outside this repository> is missing: where the backup lies")
    return Path(dest) / seal.PROJECT


def cmd_backup(args):
    print(f"backed up and verified {seal.backup(ROOT, backup_folder(args.dest))} files in {backup_folder(args.dest)}")


def cmd_verify_backup(args):
    print(f"verified {seal.verify_backup(backup_folder(args.dest), ROOT)} files")


def main(argv=None):
    ap = argparse.ArgumentParser(prog="tools.foundation")
    ap.add_argument("--unit")
    sub = ap.add_subparsers(dest="cmd", required=True)

    def command(name, run, *arguments):
        parser = sub.add_parser(name)
        parser.set_defaults(run=run)
        for argument in arguments:
            parser.add_argument(argument)
        return parser

    sealing, locking = command("seal", cmd_seal), command("lock", cmd_lock)
    sealing.add_argument("bundle", nargs="?", choices=seal.BUNDLES)
    for parser in (command("unlock", cmd_unlock), locking):
        parser.add_argument("bundle", choices=seal.BUNDLES)
    sealing.add_argument("--force", action="store_true")
    locking.add_argument("--discard", action="store_true")
    command("check", cmd_check, "--content-root")  # an exported copy of the index (the commit hook)
    command("scan-message", cmd_scan_message, "file")
    push = command("scan-push", cmd_scan_push)
    for argument in ("remote", "url"):
        push.add_argument(argument, nargs="?")
    command("scan-range", cmd_scan_range, "base", "head")
    command("drift-rerender", cmd_drift_rerender)
    command("backup", cmd_backup, "dest")
    command("verify-backup", cmd_verify_backup, "dest")
    command("add-yubikey", cmd_add_yubikey, "owner")
    add_keys = command("add-keys", cmd_add_keys, "source")
    add_keys.add_argument("--paper", choices=("same", "own"), default="same")
    command("recovery-key", cmd_recovery_key)
    for parser in (add_keys, command("remove-key", cmd_remove_key, "key"), sealing):
        parser.add_argument("--all", action="store_true", help="and in every other project that has a list approved on this computer")
    args = ap.parse_args(argv)
    try:
        return args.run(args) or 0
    except (seal.SealError, guard.GitSilent, OSError, ValueError) as e:  # a full disk, a list of words that cannot be read
        print(f"error: {e}", file=sys.stderr)
        return 1
    except (KeyboardInterrupt, EOFError):  # Ctrl-C or Ctrl-D at a question
        print("\nstopped", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
