"""`python3 -m tools.foundation <command>`: sealed bundles for one unit (--unit ID). Key commands need a person at a
terminal and refuse to run under an agent program."""

import argparse
import os
import re
import subprocess
import sys
from pathlib import Path

from . import drift, history, policy, scan, seal

ROOT = Path(__file__).resolve().parents[2]


def owners(root=ROOT):
    found = policy.load(Path(root) / "policy.toml").get("keys", {}).get("owners", [])
    for owner in found:
        if not isinstance(owner, str) or not re.fullmatch(r"[a-z]+", owner):
            raise seal.SealError(f"policy.toml [keys] owners: {owner!r} is not an owner name (lowercase letters only)")
    return found


def unit_dir(root, unit):
    """The folder of one unit. The name is optional when exactly one unit exists."""
    base = Path(root) / seal.units_dir(root)
    if not unit:
        found = sorted(p.name for p in base.glob("*/") if p.is_dir()) if base.is_dir() else []
        if len(found) != 1:
            raise seal.SealError(f"--unit ID is required: name the {seal.UNIT_WORD} ({', '.join(found) or 'none exist yet'})")
        unit = found[0]
    if not re.fullmatch(r"[a-z][a-z0-9_-]*", unit):
        raise seal.SealError(f"the {seal.UNIT_WORD} id is lowercase letters, digits, dashes and underscores")
    d = base / unit
    if not d.is_dir():
        raise seal.SealError(f"no such {seal.UNIT_WORD}: {unit}")
    return d


def check_all(root):
    """Problems in every unit's bundles (the gate)."""
    own = owners(root)
    problems = [f"{p}: holds an age secret key (remove it from git history and replace the key)" for p in scan.secret_key_files(root)]
    for d in sorted((Path(root) / seal.units_dir(root)).glob("*/")):
        problems += seal.check_sealed_folder(d)
        for name in seal.BUNDLES:
            found = seal.check_bundle(d, name, own)
            if name in seal.OWNER_ONLY and not own and (d / "sealed" / f"{name}.age").exists():
                found.append(f"{d.name}/{name}: policy.toml [keys] owners is empty")
            age, rel = d / "sealed" / f"{name}.age", f"{seal.units_dir(root)}/{d.name}/sealed/{name}.age"
            # ROOT: the hook checks an export of the index, which has no .git
            if seal.reseal_pending(d, name) and not seal.ciphertext_from_main(ROOT, rel, age):
                found.append(f"{d.name}/{name}: {age.name} changed but is not sealed to the current recipients (make approve, "
                             "make unlock, make seal)")
            problems += found
    for warning in warn_all(root):  # here, not in the command: `make check` and the hook call this function
        print(f"warning: {warning}", file=sys.stderr)
    return problems


def warn_all(root):
    """Warnings (the gate still passes) for every unit's bundles."""
    units = sorted((Path(root) / seal.units_dir(root)).glob("*/"))
    return [w for d in units for name in seal.BUNDLES for w in seal.bundle_warnings(d, name)]


def scan_words(root=ROOT):
    loaded = policy.load(Path(root) / "policy.toml")  # [scan] words (sealed words) and [identifiers] words (names that must not leave)
    words = list(loaded.get("scan", {}).get("words", [])) + list(loaded.get("identifiers", {}).get("words", []))
    # untracked: words that must not be published in policy.toml. In a linked worktree `.git` is a file; the info folder is shared.
    done = subprocess.run(["git", "-C", str(root), "rev-parse", "--git-common-dir"], capture_output=True, text=True, check=False)
    common = Path(done.stdout.strip()) if done.returncode == 0 and done.stdout.strip() else Path(".git")
    local = (Path(root) / common if not common.is_absolute() else common) / "info" / "scan-words"
    if local.is_file():
        words += [w.strip() for w in local.read_text().splitlines() if w.strip() and not w.startswith("#")]
    return words


def report_range(base, head, remote=None):
    try:
        problems = history.scan_range(ROOT, base, head, scan_words(), policy.load(ROOT / "policy.toml")["files"], remote)
    except history.HistoryError as e:
        problems = [f"cannot scan the range: {e}"]
    if problems:
        print("refused, a commit in the range would publish data that is not allowed:", file=sys.stderr)
        print("\n".join(f"  {p}" for p in problems), file=sys.stderr)
        print("Fix it in the history (rebase or amend), not with a new commit on top: the old commit would still be pushed.",
              file=sys.stderr)
    return 1 if problems else 0


def cmd_scan_push(args):
    """The pre-push hook: stdin lines are `<local ref> <local sha> <remote ref> <remote sha>`; scan every commit each adds."""
    status = 0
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
        status |= report_range(remote, local, args.remote)
        if scan.names_inventory_id(ref, ROOT):
            print("refused: the branch or tag name holds an inventory id (never printed). Rename it, then push.", file=sys.stderr)
            status = 1
    return status


def cmd_scan_range(args):
    """CI: the commits of a pull request or a push (base..head)."""
    return report_range(args.base, args.head)


def cmd_drift_rerender(_args):
    """CI: render the template again at the pinned commit and compare the shared files."""
    problems = drift.rerender(ROOT)
    for problem in problems:
        print(f"drift: {problem}", file=sys.stderr)
    for note in drift.mapped_notes(ROOT):
        print(f"drift: note: {note}", file=sys.stderr)
    if not problems:
        print("drift-rerender: the shared files match the template at the pinned commit")
    return 1 if problems else 0


def cmd_foundation_update(args):
    """Update the shared files from repo-foundation, then show how the files copier never overwrites differ from the new template."""
    diff = drift.update(ROOT, args.ref)
    print("foundation-update: the shared files are updated and foundation.manifest rewritten. Review `git diff`, run make gate, commit.")
    print("copier never overwrites policy.toml, Makefile, .claude/settings.json, AGENTS.md and the other project-owned files, so a")
    print("new rule in them is not applied. Their differences from a fresh render of the new release (- is yours, + is the template's):")
    print("".join(diff) if diff else "  none")
    print("Take over by hand what you want (docs/keys-runbook.md, section 'Update the foundation').")
    return 0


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
    if not sys.stdin.isatty() or os.environ.get("CLAUDECODE") or seal.agents_running():
        raise seal.SealError("this step is for a person at a terminal, with no agent program running")


def identity_path(name):
    chosen = os.environ.get(seal.IDENTITY_ENV)
    if chosen:
        return chosen
    path = seal.config_dir() / f"identity-{name}.txt"
    # The same person's key opens both owner-only bundles, so inventory needs no second copy of the identity file. The file only
    # names the key (a YubiKey still asks for its touch at each unlock) and each bundle is still decrypted on its own.
    if name == "inventory" and not path.exists():
        path = seal.config_dir() / "identity-human.txt"
    return str(path)


def owner_bundles(unit):
    """The owner-only bundles a new owner key goes into: human, and inventory where the unit keeps one."""
    return [name for name in seal.OWNER_ONLY if name == "human" or seal.paths(unit, name)[1].exists()]


def added_to(names):
    return " and ".join(f"{name}.recipients" for name in names)


def cmd_add_inventory(args):
    """Start the optional inventory bundle of a unit: the keys of the human bundle, copied as they are. It is sealed only after
    the usual approval on this computer."""
    need_person()
    d = unit_dir(ROOT, args.unit)
    age_path, rec, _, _ = seal.paths(d, "inventory")
    if age_path.exists() or rec.exists():
        raise seal.SealError("this unit already has an inventory bundle")
    if not seal.paths(d, "human")[1].exists():
        raise seal.SealError("no human.recipients to copy: enroll the owners' keys first")
    raw = seal.read_recipients(d, "human")
    problems = seal.check_recipients("inventory", seal.parse_recipients(raw.decode(errors="replace")), owners())
    if problems:
        raise seal.SealError("; ".join(problems))
    seal.atomic_write(rec, raw, 0o644)
    print("Wrote inventory.recipients with the keys of human.recipients. Next: make approve, create unlocked/inventory/ with the")
    print("data, then make seal B=inventory and make lock B=inventory.")


def cmd_add_yubikey(args):
    need_person()
    d = unit_dir(ROOT, args.unit)
    if args.kind not in ("primary", "spare"):
        raise seal.SealError("a YubiKey is a primary or a spare key")
    if args.owner not in owners():
        raise seal.SealError(f"unknown owner {args.owner}; policy.toml [keys] owners lists {', '.join(owners()) or 'nobody'}")
    print(f"Plug in only the key to enroll ({args.owner} {args.kind}). It will ask for a PIN, then a touch.")
    key = seal.new_yubikey(f"{args.owner}-{args.kind}", args.serial)
    print(f"New recipient: {key}")
    print("Proving the new key: it must open a test message (PIN once, then a touch).")
    seal.prove_key(key, ["-j", "yubikey"])  # the recipients file is written only after this succeeds
    if input(f"Type the last 8 characters ({key[-8:]}) to add it: ").strip() != key[-8:]:
        raise seal.SealError("not confirmed; nothing added")
    names = owner_bundles(d)
    seal.add_recipient(d, names, args.owner, args.kind, key)
    print(f"Added to {added_to(names)}. Next: make approve, then for each of {', '.join(names)}: make unlock, make seal (re-wraps the")
    print("data), make lock.")


def cmd_remove_owner(args):
    """An owner leaves: take their keys out of every bundle and out of policy.toml owners. The data they could read stays
    readable to them in old clones and history, so the next step lists what to rotate."""
    need_person()
    current = owners()
    if args.name not in current:
        raise seal.SealError(f"{args.name} is not an owner; policy.toml [keys] owners lists {', '.join(current) or 'nobody'}")
    if len(current) < 2:
        raise seal.SealError("the last owner cannot be removed")
    if input(f"Remove every key of {args.name} from the bundles of every {seal.UNIT_WORD}? Type the name: ").strip() != args.name:
        raise seal.SealError("not confirmed; nothing removed")
    for unit, bundle, who, kind, key in seal.remove_owner(ROOT, args.name):
        print(f"REMOVED {unit}/{bundle}: {who} {kind} {key}  fingerprint {seal.fingerprint(key)}")
    print(f"{args.name} is out of policy.toml owners. Next: commit that change and have it merged to main, then, for each")
    print(f"{seal.UNIT_WORD}:")
    print("make approve, make unlock, make seal (re-wraps the data to the remaining keys), make lock. Anything they could read")
    print("before is still readable to them in old clones and backups:")
    print("rotate what the data holds (see docs/keys-runbook.md, section 'An owner leaves').")


def cmd_remove_key(args):
    """One key is lost or retired: take it out of every bundle and say what to do next."""
    need_person()
    d = unit_dir(ROOT, args.unit)
    key = args.key
    if input(f"Remove {key[:14]}...{key[-8:]} from every bundle of {d.name}? Type its last 8 characters: ").strip() != key[-8:]:
        raise seal.SealError("not confirmed; nothing removed")
    for bundle, who, kind, found, note in seal.remove_key(d, key, owners()):
        print(f"REMOVED {bundle}: {who} {kind} {found}  fingerprint {seal.fingerprint(found)}  ({note})")
    print("Next: make approve, make unlock (with a key that is still listed), make seal (re-wraps the data), make lock, commit the")
    print("changed .recipients, .age and .sealed-to files, then make backup and retire the older backups. Rotate what the key could read.")


def cmd_recovery_key(args):
    need_person()
    d = unit_dir(ROOT, args.unit)
    print("Run this on a computer that is offline, then switch it off or keep it offline until the paper is stored.")
    gen = seal.run_tool(["age-keygen"], capture_output=True, text=True)
    pub = re.search(r"public key: (age1[a-z0-9]+)", gen.stderr + gen.stdout)
    if gen.returncode or not pub:
        raise seal.SealError("age-keygen failed")
    secret = seal.recovery_secret(gen.stdout, pub.group(1))
    print("Choose a passphrase for the paper copy; keep it apart from the paper.")
    armored = seal.run_tool(["age", "-p", "-a"], input=(secret + "\n").encode(), stdout=subprocess.PIPE)
    if armored.returncode or b"BEGIN AGE ENCRYPTED FILE" not in armored.stdout:
        raise seal.SealError("age -p failed; nothing added")
    block = armored.stdout.decode()
    print("Print this block, store it in two off-site places, then clear the screen:\n")
    print(block)
    print("Now prove the paper: type the same passphrase once more; the block is decrypted again and compared.")
    seal.verify_paper(block, secret)
    names = owner_bundles(d)
    seal.add_recipient(d, names, "offline", "recovery", pub.group(1))
    print(f"Added to {added_to(names)} (the paper decrypts back to the key). Next: make approve, then for each of {', '.join(names)}:")
    print("make unlock, make seal, make lock.")
    print("Replacing an old paper: the old and the new key may both be listed until make seal; then make remove-key KEY=<the old one>.")


def cmd_agent_key(args):
    need_person()
    d = unit_dir(ROOT, args.unit)
    out = Path(args.out).resolve()
    if out.exists() or ROOT in out.parents:
        raise seal.SealError(f"{out} exists or is inside the repository; write it elsewhere")
    gen = seal.run_tool(["age-keygen", "-o", str(out)], capture_output=True, text=True)
    pub = re.search(r"(age1[a-z0-9]+)", gen.stderr + gen.stdout)
    if gen.returncode or not pub:
        raise seal.SealError("age-keygen failed")
    os.chmod(out, 0o600)
    seal.add_recipient(d, ["agent"], "agent", "agent", pub.group(1))
    print(f"Identity written to {out} (mode 600): move it into the agent tier of the vault, then delete the file.")


def cmd_approve(args):
    need_person()
    d = unit_dir(ROOT, args.unit)
    raws = {name: seal.read_recipients(d, name) for name in seal.BUNDLES if seal.paths(d, name)[1].exists()}  # read once
    for name, raw in raws.items():
        changes = seal.recipient_changes(d, name, raw)
        print(f"--- {name}.recipients: changes since the last approval on this computer")
        print("\n".join(changes) if changes else "none (the keys are the ones you approved before)")
    print("Compare each fingerprint with the other owner out loud (call or in person).")
    if input("Have you checked these keys with the other owner? Type yes: ").strip() != "yes":
        raise seal.SealError("not approved")
    for name, raw in raws.items():  # check all before recording any; what is recorded is what was shown
        problems = seal.check_recipients(name, seal.parse_recipients(raw.decode(errors="replace")), owners())
        if problems:
            raise seal.SealError("; ".join(problems))
    for name, raw in raws.items():
        seal.approve(d, name, owners(), raw)
    print("approved on this computer")


def main(argv=None):
    ap = argparse.ArgumentParser(prog="tools.foundation")
    ap.add_argument("--unit")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for n in ("seal", "unlock", "lock"):
        p = sub.add_parser(n)
        p.add_argument("bundle", choices=seal.BUNDLES)
        if n == "seal":
            p.add_argument("--force", action="store_true")
        if n == "lock":
            p.add_argument("--discard", action="store_true")
    sub.add_parser("check")
    p = sub.add_parser("scan-message")
    p.add_argument("file")
    p = sub.add_parser("scan-push")
    p.add_argument("remote", nargs="?")
    p = sub.add_parser("scan-range")
    p.add_argument("base")
    p.add_argument("head")
    sub.add_parser("drift-rerender")
    p = sub.add_parser("foundation-update")
    p.add_argument("--ref")
    p = sub.add_parser("backup")
    p.add_argument("dest")
    p = sub.add_parser("verify-backup")
    p.add_argument("dest")
    p = sub.add_parser("add-yubikey")
    p.add_argument("owner")
    p.add_argument("kind")
    p.add_argument("--serial")
    p = sub.add_parser("remove-owner")
    p.add_argument("name")
    p = sub.add_parser("remove-key")
    p.add_argument("key")
    sub.add_parser("recovery-key")
    p = sub.add_parser("agent-key")
    p.add_argument("--out", required=True)
    sub.add_parser("approve")
    sub.add_parser("add-inventory")
    args = ap.parse_args(argv)
    try:
        if args.cmd == "check":
            problems = check_all(ROOT)
            if problems:
                print("\n".join(problems))
            return 1 if problems else 0
        if args.cmd in ("scan-message", "scan-push", "scan-range", "drift-rerender", "foundation-update"):
            handlers = {"scan-message": cmd_scan_message, "scan-push": cmd_scan_push, "scan-range": cmd_scan_range,
                        "drift-rerender": cmd_drift_rerender, "foundation-update": cmd_foundation_update}
            return handlers[args.cmd](args)
        if args.cmd == "backup":
            print(f"backed up and verified {seal.backup(ROOT, args.dest)} files")
        elif args.cmd == "verify-backup":
            print(f"verified {seal.verify_backup(args.dest, ROOT)} files")
        elif args.cmd in ("seal", "unlock", "lock"):
            d = unit_dir(ROOT, args.unit)
            if args.cmd == "seal":
                print("sealed" if seal.seal(d, args.bundle, owners(), args.force) else "unchanged")
            elif args.cmd == "unlock":
                files = seal.unlock(d, args.bundle, identity_path(args.bundle), owners())
                print(f"unlocked {len(files)} files into unlocked/{args.bundle}/ (make lock when done)")
            else:
                print("locked" if seal.lock(d, args.bundle, args.discard) else "already locked")
        else:
            {"add-yubikey": cmd_add_yubikey, "remove-owner": cmd_remove_owner, "remove-key": cmd_remove_key,
             "recovery-key": cmd_recovery_key, "agent-key": cmd_agent_key, "approve": cmd_approve,
             "add-inventory": cmd_add_inventory}[args.cmd](args)
    except seal.SealError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
