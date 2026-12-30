"""Sealed bundles: private data as `age` ciphertext in normal Git.

Per unit, `sealed/` holds the bundle `human` and the optional `inventory` (what is stored where), apart so that opening one does not
decrypt the other. Each is `<name>.age` (the ciphertext) beside `<name>.recipients` (the public keys it is sealed to, one per key, each
under a `# <owner> <kind>` comment). They are for the owners only: no agent session unlocks one. The plain working copy lives in
`unlocked/<name>/` (git-ignored, denied by policy.toml). No custom crypto: this wraps the `age` CLI and age-plugin-yubikey, and unpacks
only plain, once-named, size-capped files from a decrypted tar."""

import contextlib
import fcntl
import functools
import hashlib
import io
import json
import os
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import zlib
from pathlib import Path

from . import policy
from .guard import CONFIG_ENV, ENV_PREFIX, PROJECT, load_policy

BUNDLES = ("human", "inventory")
KINDS = ("primary", "spare", "recovery")
MAGIC = b"age-encryption.org/v1"
RECIPIENT = re.compile(r"age1[a-z0-9]{20,}")  # the bech32 charset is lowercase and digits
LABEL = re.compile(rf"# ([a-z]+) ({'|'.join(KINDS)})")
REMOVED = re.compile(rf"# removed [a-z]+ (?:{'|'.join(KINDS)})(?: [0-9a-f]{{4}}){{5}}")  # as removed_mark writes it
SEALED_TO = re.compile(rb"[0-9a-f]{64} [0-9a-f]{64}\n")
AGE_HEAD = re.compile(rb"age-encryption\.org/v1\n"
                      rb"(?:-> [\x21-\x7e ]{1,2048}\n(?:[A-Za-z0-9+/]{64}\n)*[A-Za-z0-9+/]{0,63}\n)+--- [A-Za-z0-9+/]{43}\n")
POST_QUANTUM = ("age1tagpq1", "age1pq1")  # of a YubiKey and of a software key; every other age1... key is classic
STANZA = re.compile(rb"^-> (\S+)", re.M)
MAX_FILE_MIB = 5
MAX_FILES = 2000
AGENTS = "claude|codex|agy|gemini"
# A program of that name (codex, codex-aarch64-apple-darwin, codex@latest), or what lies in the folder of one: an installed package, or a
# name that is one's own. Not every `claude-*`: people call their folders so.
AGENT = re.compile(rf"(^|/)(({AGENTS})([-@][^/]*)?$|({AGENTS})(-(code|agent|cli|acp|desktop)\b[^/]*)?/|"
                   rf"node_modules/(@[^/]+/)?({AGENTS})-)", re.I)
LAUNCHERS = ("node", "nodejs", "npm", "npx", "bun", "bunx", "deno", "python", "pnpm", "yarn", "env", "uv", "uvx", "pipx")
LAUNCHER_PATTERN = re.compile(r"python[0-9.]*")  # python, python3, python3.12
IGNORED_FILES = (".DS_Store",)  # plus editor swap and backup files, see ignored()
PLUGIN = "age-plugin-yubikey"


class SealError(Exception):
    """Anything that stops a seal operation; the message says what to do."""


RESERVED_UNITS = ("unlocked", "private", "originals", "tools", "tests", "docs", "sealed")


def valid_units_dir(name):
    return (isinstance(name, str) and re.fullmatch(r"[a-z][a-z0-9_-]*", name) is not None
            and name not in RESERVED_UNITS and not name.startswith(".git"))


def units_dir(root):
    """Name of the folder holding the units (units, ...): policy.toml [repo] units_dir, default "units"."""
    try:
        with open(Path(root) / "policy.toml", "rb") as f:
            name = tomllib.load(f).get("repo", {}).get("units_dir", "units")
    except FileNotFoundError:
        name = "units"
    except tomllib.TOMLDecodeError as e:
        raise SealError(f"policy.toml is not valid TOML: {e}") from e
    if not valid_units_dir(name):
        raise SealError(f"policy.toml [repo] units_dir: {name!r} is not allowed (lowercase letters, digits, dashes, underscores; "
                        f"not one of {', '.join(RESERVED_UNITS)} or starting with .git)")
    return name


UNIT_WORD = load_policy(Path(__file__).resolve().parents[2]).get("repo", {}).get("unit_word") or "unit"
IDENTITY_ENV = f"{ENV_PREFIX}_IDENTITY"  # names the identity file `unlock` uses


MAKE_STEP = re.compile(r"\bmake (seal|unlock|lock|approve|add-yubikey|add-keys|recovery-key)\b(?! (?:UNIT|B)=)")


def typed(text, unit, name="human"):
    """`text` with the UNIT= (where there are several) and the B= (but for human) that its make commands need to work as they are shown."""
    unit = Path(unit)
    which = f" UNIT={unit.name}" if len(list(unit.parent.glob("*/"))) > 1 else ""
    bundle = f" B={name}" if name != "human" else ""
    return MAKE_STEP.sub(lambda step: step[0] + which + (bundle if step[1] in ("seal", "unlock", "lock") else ""), text)


def config_dir():
    return Path(os.environ.get(CONFIG_ENV, Path.home() / ".config" / PROJECT))


def sidecar(unit, name):
    """Tracked file: `<sha256 of the recipients file> <sha256 of the ciphertext>` as sealed together."""
    return paths(unit, name)[0].with_suffix(".sealed-to")


def paths(unit, name):
    """(ciphertext, recipients file, working directory, stamp file) of a bundle of this unit folder."""
    unit = Path(unit)
    sealed = unit / "sealed"
    return sealed / f"{name}.age", sealed / f"{name}.recipients", unit / "unlocked" / name, unit / "unlocked" / f".{name}.sha256"


def parse_recipients(text):
    """[(owner, kind, key)] from a list of keys. What this tool does not write is refused: a comment may carry a private fact."""
    said = f"a list holds its keys, each under a line `# <owner> <{'|'.join(KINDS)}>`, and what make remove-key notes there, nothing else"
    out, label, n = [], None, 0
    for n, line in enumerate(map(str.strip, text.splitlines()), 1):
        if label and RECIPIENT.fullmatch(line):
            out.append((*label.groups(), line))
            label = None
        elif not label and LABEL.fullmatch(line):
            label = LABEL.fullmatch(line)
        elif line and not REMOVED.fullmatch(line):
            raise SealError(f"recipients line {n}: {said}")
    if label:
        raise SealError(f"recipients line {n}: {said}")
    return out


def parse_old(text):
    """The same from a list as it was before a change. Until v0.5.8 it could hold any comment: whoever takes one out changes no key."""
    out, label = [], []
    for line in map(str.strip, text.splitlines()):
        if line.startswith("#"):
            label = line[1:].lower().split()
        elif line:
            out.append((*(label if len(label) == 2 else ("?", "?")), line))  # equal to no entry of a list that is in order
            label = []
    return out


def keeps_marks(old, now):
    """Whether each `# removed` line of the list `old` is still in `now`: without it, another list would bring the lost key back."""
    return set(REMOVED.findall(old)) <= set(REMOVED.findall(now))


def check_recipients(name, entries, owners):
    """Problems with a bundle's recipients (docs/keys-runbook.md): it names a primary for every owner and one offline recovery key."""
    problems = []
    keys = [k for _, _, k in entries]
    if len(set(keys)) != len(keys):
        problems.append(f"{name}: a recipient is listed twice")
    if len({k.startswith(POST_QUANTUM) for k in keys}) > 1:
        problems.append(f"{name}: post-quantum (age1tagpq1..., age1pq1...) and classic keys in one list, which age refuses to seal to")
    for owner in owners:
        if not any(o == owner and kind == "primary" for o, kind, _ in entries):
            problems.append(f"{name}: no primary key for {owner} (make add-yubikey OWNER={owner} KIND=primary)")
    if [kind for _, kind, _ in entries].count("recovery") not in (1, 2):  # two only while the recovery paper is being replaced (old + new)
        problems.append(f"{name}: one recovery key is required (make recovery-key; two only while replacing the paper)")
    problems += [f"{name}: unknown owner {o}" for o in sorted({o for o, kind, _ in entries if kind != "recovery"} - set(owners))]
    return problems


def post_quantum(entries):
    """Whether the next key of a list is post-quantum: like the keys that are in it, since age seals to one sort only. Yes in a new list:
    what is published now can still be opened when a computer breaks the classic keys."""
    return all(key.startswith(POST_QUANTUM) for _, _, key in entries)


def reseal_pending(unit, name):
    """True when only the recipients changed since the last seal: the ciphertext is still the one its sidecar records. A key change
    is committed (and an owner change merged) before a holder of a listed key can re-seal, so the gate warns and does not fail."""
    age_path, rec, _, _ = paths(unit, name)
    side = sidecar(unit, name)
    recorded = side.read_text().split() if side.exists() and rec.exists() else []
    return len(recorded) == 2 and recorded[1] == file_sha(age_path) and recorded[0] != recipients_hash(rec)


def reseal_interrupted(unit, name):
    """True when `make reseal` was cut short: its marker names the ciphertext that is there, and there is no working copy to seal."""
    try:
        _, old, new, _ = sealing_marker(unit, name).read_text().split(":")
    except (OSError, ValueError):
        return False
    return not paths(unit, name)[2].exists() and file_sha(paths(unit, name)[0]) in (old, new) and not sidecar_current(unit, name)


def _blob(repo, commit, rel):
    """The object id of a file at a commit, "" when there is none."""
    return _git(repo, "rev-parse", "--verify", "--quiet", f"{commit}:{rel}").stdout.strip()


ORIGIN_MAIN = "refs/remotes/origin/main"
BUNDLE_FILES = ":(glob)*/*/sealed/*"  # git's pattern for the files of every bundle, whatever the units folder is called
NO_HISTORY = ("is not sealed to the current recipients, and this clone lacks origin/main or part of its history, which would show "
              "whether a key change waits for its seal: git fetch origin (with --unshallow in a shallow clone)")


def merge_bases(repo, main, *heads):
    """The commits where `heads` (more than one: the merge of them) left `main`: several after merges in both directions, none without a
    common history."""
    return _git(repo, "merge-base", "--all", main, *heads).stdout.split()


BUNDLE_FILE = re.compile(rf"([^/]+/[^/]+/sealed/(?:{'|'.join(BUNDLES)}))\.(?:age|recipients|sealed-to)")


def _git_for_each(repo, lines, *args):
    """The output (bytes) of one git that reads `lines`: a push may hold hundreds of seals."""
    given = "".join(f"{line}\n" for line in lines).encode()  # git skips a last line that has no line break
    try:
        done = subprocess.run(["git", "-C", str(repo), *args], input=given, capture_output=True, timeout=120, check=False)
    except (OSError, subprocess.SubprocessError) as e:
        raise SealError(f"cannot run git ({e}); refusing") from e
    if done.returncode:
        raise SealError(f"git {args[0]} failed ({done.stderr.decode(errors='replace').strip()[:200]}); refusing")
    return done.stdout


def _objects(repo, names):
    """{name: (id, bytes)} of every `<commit>:<path>`, ("", b"") where there is none."""
    out, names = {}, sorted(names)
    shown = io.BytesIO(_git_for_each(repo, names, "cat-file", "--batch"))
    for name in names:
        line = shown.readline()
        found = re.fullmatch(rb"([0-9a-f]+) blob (\d+)\n", line)
        if not (found or line.endswith(b" missing\n")):
            raise SealError("cannot read the bundles of a commit (git cat-file); refusing")
        out[name] = (found[1].decode(), shown.read(int(found[2]) + 1)[:-1]) if found else ("", b"")  # a line break ends each object
    return out


def _keys(listed):
    return {line for line in map(bytes.strip, listed.splitlines()) if line and not line.startswith(b"#")}


def _texts_under_removed_keys(repo, main, commits, head):
    """(commit, bundle) for each ciphertext that one of `commits` brings, that `main` never had, and that a removed key opens: one that
    `head` does not list, or one that `main` dropped since the commit left it. A ciphertext that does not match its sidecar, or was sealed
    to a list that neither the range nor the commit before it has, may open with any key."""
    touched, at = [], ""
    for line in _git_for_each(repo, commits, "diff-tree", "--stdin", "--root", "-r", "-m", "--name-only", "--",
                              BUNDLE_FILES).decode().splitlines():
        found = BUNDLE_FILE.fullmatch(line)
        if found:
            touched.append((at, found[1]))
        elif re.fullmatch(r"[0-9a-f]{40,64}", line):  # the id of the next commit (a merge: once for each parent)
            at = line
    if not touched:
        return
    touched = list(dict.fromkeys(touched))
    files = _objects(repo, {f"{at}:{bundle}{end}" for commit, bundle in touched for at in (commit, head, main) for end in SEALED_SUFFIXES}
                     | {f"{commit}^{n}:{bundle}.recipients" for commit, bundle in touched for n in (1, 2)})  # a list older than the range
    lists = {hashlib.sha256(data).hexdigest(): _keys(data) for name, (_, data) in files.items() if name.endswith(".recipients")}
    published = set(_git_output(repo, "log", "--full-history", "--no-show-signature", "--format=", "--root", "-m", "--raw", "--no-abbrev",
                                main, "--", BUNDLE_FILES).split())  # the ids of every file of a bundle that main ever had
    for commit, bundle in touched:
        blob, text = files[f"{commit}:{bundle}.age"]
        if not blob or blob in published:
            continue
        sealed_to, _, sha = files[f"{commit}:{bundle}.sealed-to"][1].decode(errors="replace").strip().partition(" ")
        keys = lists.get(sealed_to) if sha == hashlib.sha256(text).hexdigest() else None
        at_head, at_main = (_keys(files[f"{at}:{bundle}.recipients"][1]) for at in (head, main))  # empty: the bundle is not there
        if keys is None or (at_head and keys - at_head):
            yield commit, bundle
        elif at_main and keys - at_main:  # added on this branch, or dropped on main
            bases = [f"{base}:{bundle}.recipients" for base in merge_bases(repo, main, commit)]
            if any((keys - at_main) & _keys(listed) for _, listed in _objects(repo, bases).values()):
                yield commit, bundle


def _tips(repo, head, bases):
    """{bundle: [{suffix: (id, bytes)} at `head`, then at each of `bases`]} of every bundle that `head` has."""
    names = map(BUNDLE_FILE.fullmatch, _git_output(repo, "ls-tree", "-r", "--name-only", head).splitlines())
    bundles = sorted({found[1] for found in names if found})
    files = _objects(repo, {f"{at}:{bundle}{end}" for at in (head, *bases) for bundle in bundles for end in SEALED_SUFFIXES})
    return {bundle: [{end: files[f"{at}:{bundle}{end}"] for end in SEALED_SUFFIXES} for at in (head, *bases)] for bundle in bundles}


def _sealed_as_listed(tip):
    shas = [hashlib.sha256(tip[end][1]).hexdigest() for end in (".recipients", ".age")]
    return tip[".sealed-to"][1].decode(errors="replace").split() == shas


def stale_bundles(repo, main, commits, head):
    """Problems for the bundles of a push or a pull request: a text that a removed key opens, in any of `commits` (those of the range that
    touch a bundle: a new seal on top leaves it in the history), and at `head` a bundle that is neither sealed to the keys listed beside it
    nor the one of the commit where `head` left `main` (main before the push), whose key change waits for its seal. git runs no commit
    hook on a merge without a conflict, and once such a text is main's nothing tells it from one that main had before the key change.
    Without a common history only `head` is judged, since an older commit whose key change waited for its seal looks the same."""
    bases = merge_bases(repo, main, head)
    first = {}  # each bundle once, with the first commit that has it
    for commit, bundle in _texts_under_removed_keys(repo, main, commits, head) if bases else ():
        first.setdefault(bundle, commit)
    for bundle, (now, *before) in _tips(repo, head, bases).items():
        blob = now[".age"][0]
        if blob and not _sealed_as_listed(now) and blob not in [tip[".age"][0] for tip in before]:
            first.setdefault(bundle, head)
    why = ("may open with a removed key, and a new seal on top leaves it in the history: keep your edits aside, start again from "
           "origin/main (repeat a key change of your own there), make approve, make unlock, re-apply the edits, make seal")
    why = why if bases else NO_HISTORY
    return [f"{commit[:10]} {unit}/{name}: {name}.age {typed(why, Path(repo, folder, unit), name)}"
            for bundle, commit in first.items() for folder, unit, _, name in [bundle.split("/")]]


def unsealed_lists(repo, main, head):
    """Problems for the lists that the change from `main` to `head` alters without their new seal: until that comes, a removed key opens the
    text and a new one does not. Only the keys of an owner who comes or leaves with this change may wait, since `make reseal` wants the
    policy.toml of main. A list that waits on main already is no matter of this change."""
    def owners(commit):
        return set(tomllib.loads(_git_output(repo, "show", f"{commit}:policy.toml")).get("keys", {}).get("owners", []))

    out, bases = [], merge_bases(repo, main, head)
    for bundle, (now, *before) in _tips(repo, head, bases).items():
        lists = [tip[".recipients"][1] for tip in before]
        if not bases or now[".recipients"][1] in lists or _sealed_as_listed(now):
            continue
        text, *texts = (listed.decode(errors="replace") for listed in (now[".recipients"][1], *lists))
        listed, lists, kept = parse_recipients(text), [parse_old(old) for old in texts], [keeps_marks(old, text) for old in texts]
        if any(set(listed) == set(old) and marks for old, marks in zip(lists, kept, strict=True)):  # only a comment is gone
            continue
        moved = [{"the paper" if kind == "recovery" else owner for owner, kind, _ in set(listed) ^ set(old)} for old in lists]
        if not any(names and marks and names <= owners(head) ^ owners(base) for names, marks, base in zip(moved, kept, bases, strict=True)):
            _, unit, _, name = bundle.split("/")
            out.append(f"{unit}/{name}: this change alters its list of keys without the seal ({pending_change(name, lists[0], listed)}): "
                       "make reseal, and commit it in the same pull request. Only the keys of an owner whom the change adds to "
                       "policy.toml, or takes out, go to main first (docs/keys-runbook.md)")
    return out


def branch_bases(repo):
    """The commits where this branch left origin/main. During a merge: where the merge that it becomes left it."""
    merging = _git(repo, "rev-parse", "--verify", "--quiet", "MERGE_HEAD").stdout.split()
    return merge_bases(repo, ORIGIN_MAIN, "HEAD", *merging)


def missing_history(repo):
    """Whether this clone cannot tell where a ciphertext came from: no origin/main (or one with nothing in common), or a shallow clone,
    whose oldest commit seems to add every file."""
    return not branch_bases(repo) or _git(repo, "rev-parse", "--is-shallow-repository").stdout.strip() == "true"


def list_from_main(repo, rel, path):
    """The list of keys that the ciphertext at `path` was sealed to, "" unless it is the one of a commit where this branch left origin/main,
    and was sealed to the keys listed there when it reached main. That of a key change waiting for its seal is both. One written or merged
    since the change came from a branch that did not know the new keys, so the gate does not only warn. On main itself that is seen only
    while main is the first parent of the merge: a `git pull` makes it the second, so what a push adds to main is also compared
    (stale_bundles)."""
    ours = _git(repo, "hash-object", "--no-filters", str(path)).stdout.strip()
    sealed = Path(path).with_suffix(".sealed-to").read_text().split()[0]
    for base in branch_bases(repo):
        if not ours or _blob(repo, base, rel) != ours:
            continue
        reached = _git(repo, "log", "-1", "--no-show-signature", "--first-parent", "--format=%H", base, "--", rel).stdout.strip()
        listed = _git(repo, "show", f"{reached}:{Path(rel).with_suffix('.recipients').as_posix()}").stdout
        if sealed == hashlib.sha256(listed.encode()).hexdigest():
            return listed
    return ""


def pending_change(name, before, now):
    """What a change of the list means for the ciphertext that is still sealed to the list `before` (empty: not known)."""
    if not before:
        return f"its list changed after the seal: a key added since cannot open {name}.age yet, and one removed since still does"
    gone, new = ([f"{owner} {kind} ...{key[-8:]}" for owner, kind, key in some if key not in {k for *_, k in others}]
                 for some, others in ((before, now), (now, before)))
    said = [f"{key} was removed and still opens {name}.age" for key in gone]
    said += [f"{key} was added and cannot open {name}.age yet" for key in new]
    return ", ".join(said) or "a label or a `# removed` line in its list changed after the seal"


def bundle_warnings(unit, name, sealed_to=""):
    """Things that are allowed but should not last: a key change that is not sealed yet (`sealed_to`: the list before it, where known), and
    two recovery keys (the old paper still opens it)."""
    rec = paths(unit, name)[1]
    try:
        text = rec.read_text() if rec.exists() else ""
        entries = parse_recipients(text)
    except (OSError, SealError):
        text, entries = "", []  # check_bundle names it
    before = parse_old(sealed_to) if entries else []
    waits = reseal_pending(unit, name) and not (before and set(before) == set(entries) and keeps_marks(sealed_to, text))
    pending = [f"{Path(unit).name}/{name}: {pending_change(name, before, entries)}: make reseal"] if waits else []
    if [kind for _, kind, _ in entries].count("recovery") > 1:
        return [*pending, f"{Path(unit).name}/{name}: two recovery keys are listed, so the old paper still opens it: finish replacing it "
                "(make remove-key, make reseal; docs/keys-runbook.md)"]
    return pending


def stanza_count(ciphertext):
    head = ciphertext.split(b"\n--- ", 1)[0]
    return len([t for t in STANZA.findall(head) if not t.endswith(b"-grease")])


def is_ciphertext(data):
    """Whether age can have made this of a tar: its head, then a body of the right length, no part of which compresses, as text does."""
    head = AGE_HEAD.match(data)
    body = data[head.end():] if head else b""
    size = len(body) - 16 - -(-(len(body) - 16) // 65552) * 16  # a nonce, then 16 bytes for each 64 KiB of the tar
    parts = [*range(0, len(body) - 1023, 1024), len(body) - 1024]
    return size > 0 and size % tarfile.RECORDSIZE == 0 and all(len(zlib.compress(body[at:at + 1024])) >= 1024 for at in parts)


SEALED_SUFFIXES = (".age", ".recipients", ".sealed-to")


def check_sealed_folder(unit):
    """Only ciphertext and its public sidecars may sit in a sealed/ folder: `*.age` (starting with the age header),
    `*.recipients`, `*.sealed-to` and the untracked seal markers. Anything else there may be plaintext, but for the `.DS_Store` that
    Finder writes, which is skipped only while git ignores it (not once it is tracked, nor in the export that the hook checks)."""
    sealed = Path(unit) / "sealed"
    if not sealed.is_dir():
        return []
    where, problems = Path(unit).name, []
    try:
        found = sorted(_below(sealed))
    except OSError as e:
        return [f"{where}/sealed: cannot be read: {e}"]
    for p in found:
        rel = p.relative_to(sealed).as_posix()
        if p.is_dir() and not p.is_symlink():
            continue
        if p.is_symlink() or not p.is_file():
            problems.append(f"{where}/sealed/{rel}: a link or special file is not allowed in sealed/")
        elif re.fullmatch(r"\.[a-z]+\.sealing", p.name) and p.parent == sealed:
            continue
        elif p.name == ".DS_Store" and in_git_checkout(unit) and _git(sealed, "check-ignore", "-q", str(p.absolute())).returncode == 0:
            continue
        elif re.fullmatch(rf"\.?({'|'.join(BUNDLES)})\.(age|recipients|sealed-to|sealing)\.\w+\.tmp", p.name):  # the names _stage gives
            problems.append(f"{where}/sealed/{rel}: left by a write that was cut short: delete it")
        elif not p.name.endswith(SEALED_SUFFIXES):
            problems.append(f"{where}/sealed/{rel}: only *.age, *.recipients and *.sealed-to belong in sealed/ (plaintext?)")
        elif p.name.rpartition(".")[0] not in BUNDLES:  # nothing would check its keys
            problems.append(f"{where}/sealed/{rel}: the bundles are {' and '.join(BUNDLES)}, and no command opens this one: remove it")
        elif p.name.endswith(".age") and not p.read_bytes().startswith(MAGIC):
            problems.append(f"{where}/sealed/{rel}: {p.name} is not an age file (no age header)")
        elif (p.suffix == ".age" and not is_ciphertext(p.read_bytes())
              or p.suffix == ".sealed-to" and not SEALED_TO.fullmatch(p.read_bytes())):
            problems.append(f"{where}/sealed/{rel}: holds something that the sealing tool does not write")
    return problems


def stray_files(tracked, units):
    """Problems for the tracked ciphertexts and lists of keys that lie where no command looks."""
    return [f"{path}: only {units}/<{UNIT_WORD} id>/sealed/ holds such files, nobody checks the keys of one elsewhere" for path in tracked
            if path.lower().endswith(SEALED_SUFFIXES) and not re.fullmatch(rf"{re.escape(units)}/[^/]+/sealed/[^/]+", path)]


def check_bundle(unit, name, owners):
    """Problems for one bundle of one unit (empty when the bundle is not set up yet)."""
    age, rec, _, _ = paths(unit, name)
    where = f"{Path(unit).name}/{name}"
    if not rec.exists():
        return [f"{where}: {age.name} without {rec.name}"] if age.exists() else []
    try:
        entries = parse_recipients(rec.read_text())
    except SealError as e:
        return [f"{where}: {e}"]
    problems = [f"{where}: {p}" for p in check_recipients(name, entries, owners) + removed_keys(unit, entries)]
    if name == "inventory" and paths(unit, "human")[1].exists():
        try:
            human = parse_recipients(paths(unit, "human")[1].read_text())
        except SealError:
            human = entries  # the human bundle's own check reports it
        if {key for _, _, key in entries} != {key for _, _, key in human}:  # a removed key could otherwise still open it
            problems.append(f"{where}: its keys differ from the human bundle's: a key change reached only one of them "
                            "(docs/keys-runbook.md, section 'Inventory')")
    if age.exists():
        data = age.read_bytes()
        if not sidecar_current(unit, name) and sealing_marker(unit, name).exists():
            if reseal_interrupted(unit, name):
                problems.append(f"{where}: a previous reseal was interrupted: make reseal")
            elif interrupted_seal(unit, name):
                problems.append(f"{where}: a previous seal was interrupted (the working copy still holds the content): re-seal: make seal")
            else:
                why = "the ciphertext or the working copy is not the one it recorded"
                try:
                    read_tree(paths(unit, name)[2])
                except SealError:
                    pass  # it was read, and make seal will say what is wrong with it
                except OSError:
                    why = "the working copy could not be read, so it cannot be compared with it"
                problems.append(f"{where}: a seal marker is left over but {why}, so make seal would refuse: if the changes "
                                "in unlocked/ are your own edits, make seal FORCE=1; if a pull brought a new ciphertext, merge by "
                                "hand (keep your edits aside, make lock DISCARD=1, make unlock, re-apply them, then seal)")
        elif reseal_pending(unit, name):
            pass  # a warning: bundle_warnings
        elif not sidecar_current(unit, name):
            problems.append(f"{where}: {age.name} is not the file sealed to the current recipients (re-seal: make seal)")
        elif stanza_count(data) != len(entries):
            problems.append(f"{where}: {age.name} is sealed to {stanza_count(data)} keys but recipients lists {len(entries)}"
                            " (re-seal: make seal)")
    elif entries:
        problems.append(f"{where}: recipients without {age.name}")
    return problems


# --- packing -------------------------------------------------------------------------------------------------------

def pack(files):
    """{relative path: bytes} as one tar, the same bytes for the same content (sorted, no times, owners or modes)."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as tar:
        for rel, content in sorted(files.items()):
            info = tarfile.TarInfo(rel)
            info.size, info.mode = len(content), 0o600
            tar.addfile(info, io.BytesIO(content))
    return buf.getvalue()


def safe_name(name):
    """A relative path without tricks, in valid UTF-8 (Python shows any other byte as a surrogate)."""
    return all(part not in ("", ".", "..") for part in name.split("/")) and not re.search("[\0\ud800-\udfff]", name)


def unpack(blob):
    """{path: bytes} from a tar; anything but a plain, once-named, size-capped file with a safe relative name is refused
    (anyone can encrypt to a public recipient, so a decrypted bundle is not trusted)."""
    files = {}
    try:
        with tarfile.open(fileobj=io.BytesIO(blob), mode="r:") as tar:
            for info in tar:
                if not info.isreg() or not safe_name(info.name) or info.name in files:
                    raise SealError(f"the bundle holds something not allowed: {info.name!r}")
                if info.size > MAX_FILE_MIB * 2**20 or len(files) >= MAX_FILES:
                    raise SealError("the bundle holds a file that is too large or too many files")
                files[info.name] = tar.extractfile(info).read()
    except tarfile.TarError as e:
        raise SealError(f"the bundle is not a tar: {e}") from e
    return files


def digest(files):
    h = hashlib.sha256()
    for rel, content in sorted(files.items()):
        h.update(f"{rel}\0{len(content)}\0".encode() + content)
    return h.hexdigest()


def ignored(name):
    return name in IGNORED_FILES or name.endswith((".swp", "~"))


def _below(directory):
    """Every file and folder below a folder. Not rglob: it leaves out, without a word, a folder that cannot be read."""
    def refuse(error):
        raise error
    for top, folders, names in os.walk(directory, onerror=refuse):
        yield from (Path(top, name) for name in folders + names)


def read_tree(directory):
    """The plain files of a working copy ({path: bytes}), under the limits unpack enforces. .DS_Store, editor swap files
    (`.swp`) and backup files (`~`) are skipped. One that cannot be read is an OSError: seal must not leave it out."""
    files = {}
    for p in sorted(_below(directory)):
        mode = p.lstat().st_mode  # not is_file(), which may be just false for what cannot be read
        if stat.S_ISLNK(mode):
            raise SealError(f"{p} is a symbolic link; the bundle holds plain files only")
        if stat.S_ISREG(mode) and not ignored(p.name):
            rel = p.relative_to(directory).as_posix()
            if not safe_name(rel) or p.stat().st_size > MAX_FILE_MIB * 2**20 or len(files) >= MAX_FILES:
                raise SealError(f"{rel}: not allowed in a bundle (name, over {MAX_FILE_MIB} MiB, or more than {MAX_FILES} files)")
            files[rel] = p.read_bytes()
    return files


def private_dir(path):
    """Create a folder and any missing parents, each mode 0o700 (mkdir's `parents=True` gives the parents the default mode)."""
    path = Path(path)
    missing = []
    while not path.exists():
        missing.append(path)
        path = path.parent
    for d in reversed(missing):
        d.mkdir(mode=0o700, exist_ok=True)


def write_tree(directory, files):
    """Write the working copy into a new folder, readable by its owner only."""
    try:
        directory.mkdir(mode=0o700)
        for rel, content in files.items():
            target = directory / rel
            private_dir(target.parent)
            fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(content)
    except OSError as e:
        shutil.rmtree(directory, ignore_errors=True)
        raise SealError(f"could not write the working copy (names that clash on this disk?): {e}") from e


# --- age -----------------------------------------------------------------------------------------------------------

def get_tools():
    """How to install or update age and its plugin on this computer."""
    if sys.platform == "darwin" or shutil.which("brew"):
        return f"brew install age {PLUGIN}, or brew upgrade age {PLUGIN}"
    return f"age 1.3.0 and {PLUGIN} 0.6.0 or newer: docs/keys-runbook.md, section 'A new computer'"


def run_tool(cmd, **kwargs):
    """subprocess.run for age tools: a missing program is a plain message, not a traceback."""
    try:
        return subprocess.run(cmd, **kwargs)
    except FileNotFoundError as e:
        raise SealError(f"{cmd[0]} is not installed ({get_tools()})") from e


def age(args, data=None, interactive=False):
    """Run age. interactive: its messages (a YubiKey asking for a PIN or a touch) reach the terminal."""
    try:
        done = run_tool(["age", *args], input=data, stdout=subprocess.PIPE,
                        stderr=None if interactive else subprocess.PIPE, timeout=120)
    except subprocess.TimeoutExpired as e:
        raise SealError("age timed out (a YubiKey waiting for a touch or a PIN?)") from e
    if done.returncode:
        said = (done.stderr or b"see the message above").decode(errors="replace").strip()[:300]
        if re.search(r"age-plugin-(tag|tagpq|pq)\b", said):  # age before 1.3.0 looks for a plugin of that name
            said += f" (this age is too old for the keys of this list; {get_tools()})"
        raise SealError(f"age failed: {said}")
    return done.stdout


def _agent_in(argv):
    """The path or name in an argv that is an agent program, "" when none is: argv[0], and every argument too when that is a launcher
    (`node .../claude-code/cli.js`, `npm exec codex`), as the value of `--flag=value` too. When in doubt it is one."""
    launched = argv and (Path(argv[0]).name.lower() in LAUNCHERS or LAUNCHER_PATTERN.fullmatch(Path(argv[0]).name.lower()))
    given = [a.partition("=")[2] if a.startswith("-") else a for a in argv[1:]] if launched else []
    return next((part for part in [*argv[:1], *given] if AGENT.search(part)), "")


def _folder(pid):
    """Where a process works, which tells the person whose session it is."""
    with contextlib.suppress(OSError):
        return os.readlink(f"/proc/{pid}/cwd")
    with contextlib.suppress(OSError, subprocess.SubprocessError):  # macOS
        done = subprocess.run(["lsof", "-a", "-d", "cwd", "-p", str(pid), "-Fn"], capture_output=True, text=True, timeout=10)
        if found := re.search(r"^n(/.*)", done.stdout, re.M):
            return found[1]
    return "an unknown folder"


def agents_running():
    """The agent programs that run now: process, program and folder, not what they were asked. This prevents accidents, it is no
    isolation. Fails closed: when the process list cannot be read, it raises."""
    try:
        # -ww: else ps cuts each line to the width in COLUMNS, where a shell exports it, and the name of the program with it
        done = subprocess.run(["ps", "-axww", "-o", "pid=,command="], capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError) as e:
        raise SealError(f"cannot list processes (ps failed: {e}); refusing, since agent programs cannot be ruled out") from e
    if done.returncode:
        raise SealError("cannot list processes (ps failed); refusing, since agent programs cannot be ruled out")
    found = []
    for line in done.stdout.splitlines():
        pid, _, command = line.strip().partition(" ")
        try:
            argv = shlex.split(command)
        except ValueError:
            argv = command.split()
        program = _agent_in(argv)
        if program:
            found.append(f"process {pid}: {program} in {_folder(pid)}")
    return found


def refuse_beside_agents(what):
    running = agents_running()
    if running:
        said = f"{what} while agent programs run; stop them first (docs/keys-runbook.md, section 'Everyday'):"
        raise SealError("\n  ".join([said, *running]))


def unlocked_here():
    """The working copies on this computer now, in every project: unlock wants an approval, so each is of a list approved here. The folder
    itself counts, not a marker, which a crash could leave behind or lose."""
    copies = [paths(folder, name)[2] for folder, _, name in (place.rpartition("/") for place in approved_lists())]
    return [plain for plain in copies if plain.exists()]


# --- approval (per computer) ----------------------------------------------------------------------------------------

def _approved_file():
    return config_dir() / "approved.json"


def recipients_hash(rec):
    return hashlib.sha256(Path(rec).read_bytes()).hexdigest()


def sealed_pair(unit, name):
    """What the sidecar says the ciphertext and recipients were sealed as: `<recipients sha> <ciphertext sha>`."""
    age_path, rec, _, _ = paths(unit, name)
    return f"{recipients_hash(rec)} {file_sha(age_path)}"


def sidecar_current(unit, name):
    side = sidecar(unit, name)
    return side.exists() and side.read_text().strip() == sealed_pair(unit, name)


def fingerprint(key):
    """What two people compare out loud: 80 bits of the sha256 of the key line, too many to make another key for."""
    return re.sub("(....)(?!$)", r"\1 ", hashlib.sha256(key.encode()).hexdigest()[:20])


def shown(owner, kind, key):
    """A key as people read it: a post-quantum one has 2000 characters."""
    return f"{owner} {kind} {key[:12]}...{key[-8:]}  fingerprint {fingerprint(key)}"


def named(entries):
    return ", ".join(f"{owner} {kind}" for owner, kind, _ in entries)


def _entry(unit, name):
    return _approved_data(_approved_file()).get(f"{Path(unit).resolve()}/{name}")


def read_recipients(unit, name):
    """The bytes of a bundle's recipients file, read once: show, hash and record these same bytes (a second read could see a
    file another process changed in between)."""
    return paths(unit, name)[1].read_bytes()


COMPARED = "(approved here before, for"


def people(entries):
    return {owner for owner, kind, *_ in entries if kind != "recovery"}


def recipient_changes(unit, name, raw=None):
    """Lines to show before approving: ADDED, CHANGED (same key, other owner or kind) and REMOVED keys against the last
    approved copy of this recipients file on this computer. A first approval shows every key as ADDED. An added key that its owner has in
    another list of the same owners approved here is marked: it was compared then. Never a paper, whose name is nobody's.
    `raw`: the bytes read once by the caller (read_recipients), the same ones it then passes to approve."""
    if raw is None:
        raw = read_recipients(unit, name)
    now = {k: (o, kind) for o, kind, k in parse_recipients(raw.decode(errors="replace"))}
    entry = _entry(unit, name)
    before = {k: (o, kind) for o, kind, k in entry.get("keys", [])} if isinstance(entry, dict) else {}
    known = {(o, k): place for place, keys in approved_lists().items() for o, kind, k in keys if kind != "recovery"
             and people(keys) == people((o, kind) for o, kind in now.values())}  # the same name in another list may be another person
    out = []
    for k, (o, kind) in now.items():
        if before.get(k) == (o, kind):
            continue
        gone = removed_from(k, unit)
        note = f" (was {' '.join(before[k])})" if k in before else ""
        if gone:
            note += f" WARNING: removed before from {gone} as lost or retired"
        elif (o, k) in known and kind != "recovery":
            note += f" {COMPARED} {known[o, k]})"
        out.append(f"{'CHANGED' if k in before else 'ADDED  '} {shown(o, kind, k)}{note}")
    for k, (o, kind) in before.items():
        if k not in now:
            out.append(f"REMOVED {shown(o, kind, k)}")
    return out


def approved_lists():
    """{"<unit folder>/<bundle>": [[owner, kind, key]]} of every list approved on this computer, in this and the owner's other projects."""
    return {place: entry.get("keys", []) if isinstance(entry, dict) else [] for f in sorted(config_dir().parent.glob("*/approved.json"))
            for place, entry in _approved_data(f).items()}


def removed_mark(owner, kind, key):
    """The comment that `make remove-key` leaves in a list, so that no other list brings the key back."""
    return f"# removed {owner} {kind} {fingerprint(key)}"


def key_lists(units):
    """[(unit folder, bundle, its list of keys)] of every unit in a units folder."""
    return [(unit, name, paths(unit, name)[1]) for unit in sorted(Path(units).glob("*/")) for name in BUNDLES
            if paths(unit, name)[1].exists()]


def _marked(key, rec):
    return re.search(rf"^# removed \S+ \S+ {fingerprint(key)}$", rec.read_text(), re.M)


def removed_from(key, unit):
    """The list that says it dropped this key, among those of this checkout and those approved on this computer; "" when none does."""
    for folder, name, rec in key_lists(Path(unit).parent):
        if _marked(key, rec):
            return f"{folder.resolve()}/{name}"
    for place in approved_lists():
        folder, _, name = place.rpartition("/")
        with contextlib.suppress(OSError):  # the checkout is gone
            if _marked(key, paths(folder, name)[1]):
                return place
    return ""


def removed_keys(unit, entries):
    """Problems for the keys that another change, merged or typed by hand, brought back after a list of this checkout dropped them."""
    lists = key_lists(Path(unit).parent)
    found = [(entry, f"{folder.name}/{name}") for entry in entries for folder, name, rec in lists if _marked(entry[2], rec)]
    return [f"{shown(*entry)} was removed from {place} as lost or retired: make remove-key KEY={entry[2][-8:]} (if it is neither, "
            "delete its `# removed` line)" for entry, place in found]


def refuse_removed(unit, entries):
    for entry in entries:
        gone = removed_from(entry[2], unit)
        if gone:
            raise SealError(f"{shown(*entry)} was removed from {gone} as lost or retired; nothing added. Remove it from the list "
                            "you took it from as well (make remove-key). If it is neither, delete its `# removed` line")


def other_projects(root):
    """{checkout: its unit folders with a list of keys} of the other projects that have a list approved on this computer. One checkout of
    each, and none of this one: a key change made in two of them would be a conflict."""
    def project(checkout):
        return _git(checkout, "remote", "get-url", "origin").stdout or checkout

    out, seen = {}, {project(Path(root).resolve())}
    for folder in sorted({Path(place).parents[1] for place in approved_lists()}, key=lambda f: (len(f.parts), f)):  # a worktree lies deeper
        if folder.is_dir() and folder.parent != Path(root).resolve() and project(folder.parent) not in seen:
            seen.add(project(folder.parent))
            out[folder.parent] = list(dict.fromkeys(unit for unit, _, _ in key_lists(folder)))
    return out


def approve(unit, name, owners, raw=None):
    """Record this computer's approval of the recipients now in the file (its hash and its key lines, so the next approval
    shows only what changed). The caller shows the changes first, from the same `raw` bytes it passes here."""
    if raw is None:
        raw = read_recipients(unit, name)  # read once: the hash recorded is of the exact bytes the keys were parsed from
    entries = parse_recipients(raw.decode(errors="replace"))
    problems = check_recipients(name, entries, owners)
    if problems:
        raise SealError("; ".join(problems))
    f = _approved_file()
    data = _approved_data(f)
    data[f"{Path(unit).resolve()}/{name}"] = {"sha256": hashlib.sha256(raw).hexdigest(), "keys": [list(e) for e in entries]}
    private_dir(f.parent)
    atomic_write(f, json.dumps(data, indent=1, sort_keys=True).encode())


def _approved_data(f):
    try:
        data = json.loads(f.read_text()) if f.exists() else {}
    except ValueError:
        data = None
    if not isinstance(data, dict):  # not passed over: it may hide a bundle that is unlocked, or a key that was removed
        raise SealError(f"{f} is damaged: make lock in the project that it belongs to, delete it, make approve")
    return data


def approved(unit, name, raw=None):
    """True when the recipients are the ones approved on this computer. `raw`: the bytes the caller read once and goes on to use."""
    entry = _entry(unit, name)
    if isinstance(entry, dict):
        entry = entry.get("sha256")
    return entry == hashlib.sha256(raw or read_recipients(unit, name)).hexdigest()


# --- operations ----------------------------------------------------------------------------------------------------

def file_sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest() if Path(path).exists() else ""


def _stage(path, data):
    """Write data to a temporary file next to path and return its name; the caller renames it into place."""
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=path.name + ".", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise
    return tmp


def atomic_write(path, data, mode=0o600):
    """Write a file so a crash leaves the old one or the new one, never half."""
    _replace_all([(Path(path), data)], mode)


def _replace_all(files, mode=0o644):
    """Replace files ([(path, bytes)]), each whole: a temporary file in the same folder, fsync, rename over the target, fsync of the
    folder. All are staged before the first rename, so a failure while writing changes none."""
    staged = []
    try:
        for path, data in files:
            tmp = _stage(path, data)
            staged.append((tmp, path))
            os.chmod(tmp, mode)
        for tmp, path in staged:
            os.replace(tmp, path)
            folder = os.open(path.parent, os.O_RDONLY)
            try:
                os.fsync(folder)
            finally:
                os.close(folder)
    finally:
        for tmp, _ in staged:  # after its rename there is nothing left to remove
            with contextlib.suppress(OSError):
                os.unlink(tmp)


def write_stamp(stamp, files, age_path, cipher_sha=None):
    """The stamp says which plain content and which ciphertext the working copy was last in step with."""
    atomic_write(stamp, f"{digest(files)}:{cipher_sha or file_sha(age_path)}".encode())


def in_step(stamp, files, age_path):
    return stamp.exists() and stamp.read_text().strip() == f"{digest(files)}:{file_sha(age_path)}"


def refuse_symlinks(unit, plain):
    if (Path(unit) / "unlocked").is_symlink() or plain.is_symlink():
        raise SealError("unlocked/ must be a real folder, not a link")


def in_git_checkout(unit):
    return any((p / ".git").exists() for p in (Path(unit).resolve(), *Path(unit).resolve().parents))


def _git(top, *args):
    try:
        # explicit: files committed in a unit folder that look like a bare repository are not taken for this one
        return subprocess.run(["git", "-c", "safe.bareRepository=explicit", "-C", str(top), *args],
                              capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError) as e:
        raise SealError(f"cannot run git ({e}); refusing") from e


def _git_output(top, *args):
    done = _git(top, *args)
    if done.returncode:
        raise SealError(f"git {args[0]} failed ({done.stderr.strip()[:200]}); refusing")
    return done.stdout


def refuse_unmerged(unit, name):
    """A ciphertext or sidecar with an unresolved merge conflict is never sealed or unlocked over. Skipped outside a git
    checkout; inside one, a git that is missing, times out or fails refuses too (the check cannot be done)."""
    if not in_git_checkout(unit):
        return
    for path in (paths(unit, name)[0], sidecar(unit, name)):
        if _git_output(Path(unit).resolve(), "ls-files", "--unmerged", "--", str(path.resolve())).strip():
            raise SealError(
                f"{path.name} is unmerged in git (a merge conflict): do not resolve it with a new seal. Copy your edits out, make lock "
                "DISCARD=1, git merge --abort (after a pull --rebase: git rebase --abort), start again from origin/main "
                "(docs/keys-runbook.md, section 'Merge conflict on a .age file')"
            )


ENGINE_PATHS = ("tools", ".githooks", "foundation.mk", "Makefile", "GNUmakefile", "makefile", "policy.toml", ".claude",
                ".copier-answers.yml")  # its _src_path and _commit say what `make drift-rerender` renders


def refuse_unreviewed_engine(unit):
    """unlock and seal run code that can see the plain data, so they run only when the engine files (tools, hooks, Makefile,
    policy.toml, .claude) are the committed ones and the committed ones are those of origin/main, where review happens. A
    changed working file, or a branch whose engine differs from origin/main, is refused. Skipped outside a git checkout."""
    if not in_git_checkout(unit):
        return
    top = _git_output(Path(unit).resolve(), "rev-parse", "--show-toplevel").strip()
    dirty = _git_output(top, "status", "--porcelain", "--untracked-files=all", "--", *ENGINE_PATHS)
    if dirty:
        names = ", ".join(sorted({line[3:].split("/")[0] for line in dirty.splitlines()}))
        raise SealError(f"engine files differ from HEAD ({names}): commit or revert them, and have the change reviewed on "
                        "origin/main, before sealing or unlocking")
    if _git(top, "rev-parse", "--verify", "-q", "refs/remotes/origin/main").returncode:
        raise SealError("no origin/main to compare the engine files with (git fetch origin); refusing")
    changed = _git_output(top, "diff", "--name-only", "refs/remotes/origin/main", "HEAD", "--", *ENGINE_PATHS).split()
    if changed:
        raise SealError(f"HEAD's engine files differ from origin/main ({', '.join(changed[:3])}): merge the reviewed change into main and "
                        "pull it before sealing or unlocking")


def lock_file(unit):
    """The flock file lives under the config dir, keyed by the resolved unit path, away from the tracked tree."""
    d = config_dir() / "locks"
    private_dir(d)
    return d / hashlib.sha256(str(Path(unit).resolve()).encode()).hexdigest()


def sealing_marker(unit, name):
    """Untracked marker: a seal started and has not finished. Holds `pending:<old ciphertext sha>:<new ciphertext sha>:
    <digest of the working copy being sealed>`."""
    return paths(unit, name)[0].parent / f".{name}.sealing"


def interrupted_seal(unit, name, files=None):
    """True only when the marker exists, the ciphertext on disk is the old one or the one the seal was writing, and the
    working copy is the content that seal was sealing (files: its {path: bytes}, read from unlocked/ when not given). A
    ciphertext that arrived later (a pull) or a working copy made by hand matches neither, so the marker never licenses
    overwriting anything: that needs FORCE."""
    marker = sealing_marker(unit, name)
    try:
        kind, old, new, plain_digest = marker.read_text().strip().split(":")
        if files is None:
            files = read_tree(paths(unit, name)[2])
    except (OSError, ValueError, SealError):
        return False
    return kind == "pending" and file_sha(paths(unit, name)[0]) in (old, new) and digest(files) == plain_digest


def exclude_from_backup(folder):
    """Keep the plaintext folder out of Time Machine on macOS (best effort: failures are ignored)."""
    if sys.platform == "darwin" and shutil.which("tmutil"):
        with contextlib.suppress(OSError, subprocess.SubprocessError):
            subprocess.run(["tmutil", "addexclusion", str(folder)], capture_output=True, timeout=30)


def make_unlocked(unit):
    """The folder of the working copies, before any plain text is in it: open to its owner only, and out of Time Machine."""
    folder = Path(unit) / "unlocked"
    refuse_symlinks(unit, folder)
    private_dir(folder)
    os.chmod(folder, 0o700)
    exclude_from_backup(folder)


def locked(fn):
    """Run seal, unlock or lock one at a time per unit: a second one fails at once instead of interleaving."""
    @functools.wraps(fn)
    def run(unit, name, *args, **kwargs):
        if not Path(unit).is_dir():
            raise SealError(f"no such unit folder: {unit}")
        fd = os.open(lock_file(unit), os.O_RDWR | os.O_CREAT, 0o600)
        try:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError as e:
                raise SealError("another seal/unlock/lock is running (wait for it to finish)") from e
            return fn(unit, name, *args, **kwargs)
        except SealError as e:
            raise SealError(typed(str(e), unit, name)) from e
        finally:
            os.close(fd)
    return run


def refuse_oversized(unit, name, cipher):
    """No commit would take it, and after `make lock` it would be the only copy."""
    limit = policy.max_bytes(policy.load(Path(unit).parents[1] / "policy.toml")["files"])
    if len(cipher) > limit:
        raise SealError(f"{name}.age would have {len(cipher) / 2**20:.2f} MiB, and policy.toml [files] max_mib lets {limit // 2**20} MiB "
                        f"into a commit; nothing was sealed. Either an owner raises max_mib there (no agent may; merge it first), or "
                        f"move files to another {UNIT_WORD} and seal both")


@locked
def seal(unit, name, owners, force=False):
    """Seal unlocked/<name>/ to the bundle's recipients. Needs no secret. Returns True when the ciphertext was written.
    The check that the ciphertext is unchanged is made just before the write, not atomically with it: a small window
    remains in which a pull can still be overwritten (the lock only stops other seal/unlock/lock runs).
    It is rewritten when the content changed, when the recipients differ from those the ciphertext was sealed to (a key
    added or removed), or when the ciphertext on disk is not the one the working copy came from."""
    age_path, rec, plain, stamp = paths(unit, name)
    refuse_symlinks(unit, plain)
    refuse_unmerged(unit, name)
    refuse_unreviewed_engine(unit)
    if not plain.is_dir():
        raise SealError(f"nothing to seal: {plain} does not exist (make unlock, or create the folder)")
    if not rec.exists():
        raise SealError(f"no {rec.name}: add keys first (make add-yubikey, or make add-keys FROM=... for keys that another list has)")
    raw, entries = approved_list(unit, name, owners)
    files = read_tree(plain)
    before = file_sha(age_path)  # verified here; the write below is refused if the file is no longer this
    came_from = stamp.exists() and stamp.read_text().strip().endswith(":" + before)
    interrupted = not stamp.exists() and interrupted_seal(unit, name, files)  # only the marker proves a crash mid-seal
    if age_path.exists() and not force and not came_from and not interrupted:
        if sealing_marker(unit, name).exists():
            raise SealError(
                f"{age_path.name}: an earlier seal was interrupted and the working copy no longer matches it (or the ciphertext "
                "is not the one it recorded). Nothing was overwritten. If the changes in unlocked/ are your own edits, "
                "make seal FORCE=1 is fine; if a pull brought a new ciphertext, copy your edits out, make lock DISCARD=1, "
                "unlock again, re-apply them, then seal"
            )
        raise SealError(
            f"{age_path.name} changed since you unlocked (a pull or a checkout?): sealing now would drop what it "
            "gained. Copy your edits out, make lock DISCARD=1, unlock again, re-apply them, then seal (FORCE=1 overrides)"
        )
    if age_path.exists() and sidecar_current(unit, name) and in_step(stamp, files, age_path):
        sealing_marker(unit, name).unlink(missing_ok=True)
        return False
    make_unlocked(unit)  # whoever deleted the folder may have made it again by hand
    _write_sealed(unit, name, raw, entries, files, before)
    return True


def approved_list(unit, name, owners):
    """(bytes, entries) of a list that may be sealed to. Read once: what is checked, found approved and sealed to are these same bytes."""
    raw = read_recipients(unit, name)
    entries = parse_recipients(raw.decode(errors="replace"))
    problems = check_recipients(name, entries, owners) + removed_keys(unit, entries)
    if problems:
        raise SealError("; ".join(problems))
    if not approved(unit, name, raw):
        raise SealError(f"{name}.recipients was not approved on this computer: make approve shows its keys")
    return raw, entries


def _write_sealed(unit, name, raw, entries, files, before):
    """Seal `files` to the list `raw` in place of the ciphertext with the sha256 `before`.

    Write order and crash states: the marker `sealed/.<name>.sealing` (old and new ciphertext sha and the digest of the files,
    untracked) is written, the stamp is removed, then the ciphertext, the sidecar and the stamp (of a working copy, if there is one) are
    each replaced atomically, and the marker is removed last. A missing stamp alone never licenses overwriting a ciphertext. After a crash
    the marker is present and a plain re-seal is allowed while the ciphertext on disk is the old or the new one and the working copy is the
    content that seal was sealing (a ciphertext that arrived by a pull, or a working copy made by hand, is refused without FORCE), and
    another reseal where there is no working copy; the gate reports which one was interrupted."""
    age_path, _, plain, stamp = paths(unit, name)
    cipher = age([arg for _, _, key in entries for arg in ("-r", key)], pack(files))
    refuse_oversized(unit, name, cipher)
    marker = sealing_marker(unit, name)
    atomic_write(marker, f"pending:{before}:{hashlib.sha256(cipher).hexdigest()}:{digest(files)}".encode())
    if file_sha(age_path) != before:  # a pull or another process replaced it while age ran
        marker.unlink(missing_ok=True)
        raise SealError(f"{age_path.name} changed while sealing; nothing was written. Merge by hand: copy your edits out, "
                        "make lock DISCARD=1, make unlock, re-apply them, then seal")
    stamp.unlink(missing_ok=True)
    atomic_write(age_path, cipher, 0o644)
    atomic_write(sidecar(unit, name), f"{hashlib.sha256(raw).hexdigest()} {file_sha(age_path)}\n".encode(), 0o644)
    if plain.exists():
        write_stamp(stamp, files, age_path)
    marker.unlink(missing_ok=True)


@locked
def reseal(unit, name, identity, owners):
    """Seal a bundle whose list of keys changed to that list, and return its entries. The files are decrypted in memory and never written.
    A working copy without edits is sealed as it is; one with edits is for `seal`."""
    age_path, _, plain, stamp = paths(unit, name)
    refuse_to_open(unit, name)
    raw, entries = approved_list(unit, name, owners)
    cipher = age_path.read_bytes()
    if plain.exists():
        files = read_tree(plain)
        if not in_step(stamp, files, age_path):
            raise SealError(f"{name} has changes that are not sealed: make seal, make lock")
    else:
        files = decrypted(unit, name, cipher, identity)
    _write_sealed(unit, name, raw, entries, files, hashlib.sha256(cipher).hexdigest())
    return entries


def refuse_to_open(unit, name):
    """What holds before a bundle is decrypted. The look for agent programs prevents accidents; it is no isolation."""
    age_path, _, plain, _ = paths(unit, name)
    refuse_symlinks(unit, plain)
    refuse_unmerged(unit, name)
    refuse_unreviewed_engine(unit)
    if not age_path.exists():
        raise SealError(f"{age_path.name} does not exist")
    if os.environ.get("CLAUDECODE"):
        raise SealError(f"{name} data stays locked under an agent session (CLAUDECODE is set); unlock from a plain terminal")
    refuse_beside_agents(f"{name} data stays locked")


def decrypted(unit, name, cipher, identity):
    """The files of a bundle, opened in memory with the YubiKey that is plugged in (`identity` None) or with an identity file. Every key on
    the YubiKey is offered, not only those of the list: between a key change and the new seal only a key of the old list opens it. The
    plugin compares them with the ciphertext first, and asks for the PIN and the touch of one that matches."""
    if identity is not None and not Path(identity).is_file():
        raise SealError(f"no identity file at {identity} (unset {IDENTITY_ENV} to use the YubiKey that is plugged in)")
    with identity_file(*dict.fromkeys(line for _, line, _ in yubikeys())) if identity is None else contextlib.nullcontext(identity) as keys:
        try:
            blob = age(["-d", "-i", str(keys)], cipher, interactive=True)
        except SealError as e:
            why = "was sealed before the last change of its list, so it opens with a key of the list before"
            if not reseal_pending(unit, name):
                why = f"opens with {named(parse_recipients(read_recipients(unit, name).decode()))}"
            raise SealError(f"{e}. {name}.age {why}") from e
    return unpack(blob)


@locked
def unlock(unit, name, identity, owners):
    """Decrypt the bundle into unlocked/<name>/ with the YubiKey that is plugged in (`identity` None), or with an identity file (the
    paper's key). Refused while an agent program runs."""
    age_path, rec, plain, stamp = paths(unit, name)
    refuse_to_open(unit, name)
    if not approved(unit, name):
        raise SealError(f"{rec.name} changed or was never approved on this computer: make approve shows its keys")
    if plain.exists():
        raise SealError(f"{plain} is already unlocked (make lock first)")
    cipher = age_path.read_bytes()  # read once: what is decrypted is what the stamp binds
    files = decrypted(unit, name, cipher, identity)
    refuse_beside_agents(f"{name} data stays locked")  # a timer may have started one while the YubiKey waited
    make_unlocked(unit)
    stamp.unlink(missing_ok=True)  # one left by a folder deleted by hand would vouch for a half-written working copy
    write_tree(plain, files)
    write_stamp(stamp, files, age_path, hashlib.sha256(cipher).hexdigest())
    sealing_marker(unit, name).unlink(missing_ok=True)
    return sorted(files)


@locked
def lock(unit, name, discard=False):
    """Remove the plain working copy. Refuses when it differs from what was sealed, or when the ciphertext on disk is no
    longer the one it came from (a checkout or a pull replaced it), unless discard."""
    age_path, rec, plain, stamp = paths(unit, name)
    refuse_symlinks(unit, plain)
    if not plain.exists():
        stamp.unlink(missing_ok=True)  # the copy was deleted by hand: the stamp would vouch for the next folder, whatever it holds
        return False
    if not discard:
        refuse_unmerged(unit, name)  # DISCARD=1 is the way out of a conflict, so only the plain lock refuses
    if not discard and not stamp.exists() and age_path.exists() and not sealing_marker(unit, name).exists():
        raise SealError(f"{plain.name}: files may be missing here (an earlier lock or unlock was cut short?). Do not seal it: copy out any "
                        "edits, make lock DISCARD=1, then make unlock")
    if not discard and not in_step(stamp, files := read_tree(plain), age_path):
        if stamp.exists() and stamp.read_text().startswith(digest(files) + ":"):  # the copy is as it was unlocked or sealed last
            raise SealError(f"{plain.name} has no edit, but {age_path.name} is another one than it came from or went into (a pull or a "
                            "checkout?). If the ciphertext is the newer of the two: make lock DISCARD=1, then make unlock. If the copy "
                            "is: make seal FORCE=1")
        raise SealError(f"{plain.name} has changes that are not sealed (make seal), or discard them: make lock DISCARD=1")
    stamp.unlink(missing_ok=True)  # first: a lock cut short leaves half a working copy, which seal must not take for the whole
    shutil.rmtree(plain)
    sealing_marker(unit, name).unlink(missing_ok=True)
    with contextlib.suppress(OSError):  # empty now, unless the other bundle is open: git would leave it when the unit is retired
        plain.parent.rmdir()
    return True


def uncommitted(unit, name):
    """Whether the ciphertext on the disk is not the one of the last commit, or git cannot say."""
    age_path = paths(unit, name)[0]
    if not age_path.exists() or not in_git_checkout(unit):
        return False
    done = _git(unit, "status", "--porcelain", "--untracked-files=all", "--ignored", "--", str(age_path))
    return bool(done.returncode or done.stdout)


def _replace(target, data):
    """Write one backup file whole or not at all: a full or unplugged disk must not cut short the copy already there."""
    try:
        tmp = _stage(target, data)
        with contextlib.suppress(OSError):
            os.chmod(tmp, 0o644)  # a USB stick's file system may have no modes
        try:
            os.replace(tmp, target)
        except OSError:
            with contextlib.suppress(OSError):
                os.unlink(tmp)
            raise
    except OSError as e:
        raise SealError(f"could not write {target}: {e}; the earlier copy of this file is unchanged, but the backup is not complete") from e


def sealed_files(root):
    """Every ciphertext, recipients file and sidecar of a checkout. Not glob: it skips a folder that cannot be read."""
    out = []
    for unit in (root / units_dir(root)).iterdir():
        with contextlib.suppress(FileNotFoundError, NotADirectoryError):  # a unit without sealed/, a file beside the units
            out += [p for p in (unit / "sealed").iterdir() if p.suffix in SEALED_SUFFIXES]
    return sorted(out)


def backup(root, dest):
    """Copy every unit's ciphertext and recipients to a folder outside the repository, with a sha256 list, and check it."""
    root, dest = Path(root).resolve(), Path(dest).resolve()
    if dest == root or root in dest.parents:
        raise SealError("the backup folder must be outside the repository")
    files, sums = sealed_files(root), []
    for side in files:  # before the first copy: a lost or empty ciphertext must not replace the good one there
        if side.suffix == ".sealed-to" and side.read_text().split()[1:] != [file_sha(side.with_suffix(".age"))]:
            raise SealError(f"{side.with_suffix('.age')} is missing or is not the one that was sealed: put it back before a backup")
    dest.mkdir(parents=True, exist_ok=True)
    for src in files:
        rel = src.relative_to(root).as_posix()
        target = dest / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        _replace(target, src.read_bytes())
        sums.append(f"{file_sha(target)}  {rel}")
    if not sums:
        raise SealError("nothing to back up: no sealed files yet")
    _replace(dest / "SHA256SUMS", ("\n".join(sums) + "\n").encode())
    return verify_backup(dest, root)


def verify_backup(dest, root=None):
    """Check every file of a backup against its SHA256SUMS; returns the number of files. With `root` (the checkout the backup was
    made from), every bundle file the checkout holds must be in the backup too: a backup that lost a bundle must not pass."""
    dest = Path(dest).resolve()
    try:
        lines = [ln for ln in (dest / "SHA256SUMS").read_text().splitlines() if ln]
    except OSError as e:
        raise SealError(f"no SHA256SUMS in {dest}") from e
    if not lines:
        raise SealError("the backup lists no files")
    listed = set()
    for ln in lines:
        m = re.fullmatch(r"([0-9a-f]{64})  ([a-z][a-z0-9_-]*/[a-z][a-z0-9_-]*/sealed/[A-Za-z0-9._-]+)", ln)
        if not m or not m.group(2).endswith(SEALED_SUFFIXES):
            raise SealError(f"malformed or unexpected line in SHA256SUMS: {ln[:80]!r}")
        if file_sha(dest / m.group(2)) != m.group(1):
            raise SealError(f"backup file differs or is missing: {m.group(2)}")
        listed.add(m.group(2))
    if root is not None:
        root = Path(root).resolve()
        expected = {src.relative_to(root).as_posix() for src in sealed_files(root)}
        if expected - listed:
            raise SealError("missing from the backup: " + ", ".join(sorted(expected - listed)))
    return len(lines)


def new_age_key(quantum):
    """(age-keygen's output, the public key) of a new software key."""
    gen = run_tool(["age-keygen", f"-pq={str(quantum).lower()}"], capture_output=True, text=True)  # its default changed in age 1.4.0
    if gen.returncode and not quantum:
        gen = run_tool(["age-keygen"], capture_output=True, text=True)  # before age 1.3.0: no such option, and classic keys only
    pub = re.search(r"(?i)public key: (age1[a-z0-9]+)", gen.stderr + gen.stdout)
    if gen.returncode or not pub or pub[1].startswith(POST_QUANTUM) != quantum:
        raise SealError(f"age-keygen made no {'post-quantum' if quantum else 'classic'} key; nothing added (age too old? {get_tools()})")
    return gen.stdout, pub[1]


def yubikey_type(entries):
    """(the plugin's options, the start of the public key it will print) for a key that fits this list. Asked before the plugin takes one
    of the YubiKey's 20 slots: 0.6.0 brought two new sorts of keys, which age reads since 1.3.0, and no longer makes the old one."""
    quantum = post_quantum(entries)
    said = run_tool([PLUGIN, "--version"], capture_output=True, text=True).stdout
    version = re.search(r"(\d+)\.(\d+)", said)
    if version and (int(version[1]), int(version[2])) >= (0, 6):
        new_age_key(True)  # thrown away: an age that makes one also seals to both new sorts
        return (["--type", "tagpq"], "age1tagpq1") if quantum else (["--type", "tag"], "age1tag1")
    if quantum:
        raise SealError(f"{PLUGIN} {version[0] if version else '(version unknown)'} cannot make a post-quantum key, and this list takes no "
                        f"other; nothing was made ({get_tools()})")
    return [], "age1yubikey1"


def yubikey_keys(printed):
    """[(public key, identity line, the comment above it)] from the plugin's output. The line says which key to use and is no secret."""
    return [(key, m[2], m[1]) for m in re.finditer(r"((?:^#.*\n)+)(AGE-PLUGIN-YUBIKEY-1[A-Z0-9]+)$", printed, re.M)
            for key in RECIPIENT.findall(m[1])]


def yubikeys():
    """The keys of the YubiKeys that are plugged in, as yubikey_keys gives them: the owner keeps no identity file, which would have to be
    written again for each new key and computer."""
    done = run_tool([PLUGIN, "--identity"], stdout=subprocess.PIPE, text=True)
    found = yubikey_keys(done.stdout)
    if done.returncode or not found:
        raise SealError(f"no YubiKey with an age key is plugged in. If one is, its key may need a newer {PLUGIN} ({get_tools()})")
    return found


@contextlib.contextmanager
def identity_file(*lines):
    with tempfile.NamedTemporaryFile("w", prefix="identity-") as f:
        f.write("\n".join(lines) + "\n")
        f.flush()
        yield f.name


def new_yubikey(name, entries):
    """Run age-plugin-yubikey --generate (PIN once, touch always). Returns (public key, identity line). Interactive."""
    options, start = yubikey_type(entries)
    cmd = [PLUGIN, "--generate", *options, "--pin-policy", "once", "--touch-policy", "always", "--name", name]
    done = run_tool(cmd, stdout=subprocess.PIPE, text=True)
    if done.returncode:
        raise SealError("age-plugin-yubikey failed (key plugged in? slot free?)")
    found = yubikey_keys(done.stdout)
    if len(found) != 1:
        raise SealError("could not find the new key in the plugin's output; nothing was added")
    if not found[0][0].startswith(start):
        raise SealError(f"the plugin printed a key that is not {start}...; nothing was added")
    return found[0][:2]


def unused_key(unit, name, entries):
    """(public key, identity line) of a key on the YubiKey that new_yubikey made for this name and this sort of list, and that no list known
    here has or had, or None. An enrolment that fails after the key was made leaves one, and a YubiKey holds 20."""
    _, start = yubikey_type(entries)
    lists = [*approved_lists().values(), *(parse_recipients(rec.read_text()) for *_, rec in key_lists(Path(unit).parent))]
    known = {key for listed in lists for *_, key in listed}
    made = re.compile(rf"Name: {name}\n(?:#.*\n)*#\s*PIN policy: Once\b.*\n(?:#.*\n)*#\s*Touch policy: Always\b")
    printed = run_tool([PLUGIN, "--identity"], stdout=subprocess.PIPE, text=True).stdout
    return next(((key, line) for key, line, about in yubikey_keys(printed)
                 if key.startswith(start) and made.search(about) and key not in known and not removed_from(key, unit)), None)


def add_recipients(unit, names, entries):
    """Append labelled recipients [(owner, kind, key)] to the list of each named bundle, which must then be approved and sealed."""
    refuse_removed(unit, entries)
    files = []
    for name in names:
        rec = paths(unit, name)[1]
        rec.parent.mkdir(parents=True, exist_ok=True)
        text = rec.read_text() if rec.exists() else ""
        for owner, kind, key in entries:
            if kind not in KINDS or not re.fullmatch(r"[a-z]+", owner):
                raise SealError("owner is lowercase letters; kind is " + "|".join(KINDS))
            if not RECIPIENT.fullmatch(key):
                raise SealError("not an age public key")
            if key in text.split():
                raise SealError(f"{key[:14]}... is already a recipient of {name}")
            text += ("" if text.endswith("\n") or not text else "\n") + f"# {owner} {kind}\n{key}\n"
        files.append((rec, text.encode()))
    _replace_all(files)


def keys_from(root, source):
    """(unit folder, its list) that `source` names: a unit of this project, a unit's folder, or a checkout whose units share one list."""
    path = Path(source).expanduser().absolute()  # whole: ALL=1 names it to steps that run in other checkouts
    found = [d for d in (Path(root) / units_dir(root) / source, path) if source and paths(d, "human")[1].is_file()][:1]
    if source and not found and path.is_dir():
        found = [unit for unit, name, _ in key_lists(path / units_dir(path)) if name == "human"]
    if not found:
        raise SealError(f"no human.recipients in {source!r}: FROM= is a {UNIT_WORD} of this project, or a checkout of another one")
    lists = [parse_recipients(paths(d, "human")[1].read_text()) for d in found]
    if any(set(other) != set(lists[0]) for other in lists):
        raise SealError(f"the lists of {source} differ; name one: FROM={found[0]}")
    return found[0], lists[0]


def find_key(root, given):
    """(the entry of this project's key that is `given` or ends with it, the lists that have it)."""
    listed = {}
    for unit, name, rec in key_lists(Path(root) / units_dir(root)):
        for owner, kind, key in parse_recipients(rec.read_text()):
            listed.setdefault(key, ((owner, kind, key), []))[1].append(f"{unit.name}/{name}")
    found = [key for key in listed if len(given) >= 8 and key.endswith(given)]
    if len(found) != 1:
        raise SealError("KEY= is a key of this project or its last 8 characters: "
                        + ("\n  ".join(["", *(shown(*entry) for entry, _ in listed.values())]) or "it has none"))
    return listed[found[0]]


def remove_key(root, key, owners, stays=False):
    """Take one key out of every list of the project, so losing one key never locks its owner out. Returns [("<unit>/<bundle>", owner, kind,
    key, note)]. A lost primary is replaced at once by that owner's spare, relabelled primary (enroll a new spare afterwards);
    without a spare, or for the only recovery key, the removal is refused until a replacement is in the list (enroll or make it
    first, remove the old one after). Whoever is no longer in `owners` leaves, and needs none; no mark says that the key is lost, since it
    may stay in use elsewhere, and `owners` keeps it out here; nor for a paper that `stays` good in other projects. Nothing is written
    unless every list ends with no new problem."""
    if not RECIPIENT.fullmatch(key):
        raise SealError("not an age public key")
    files, removed, refused = [], [], []
    for unit, name, rec in key_lists(Path(root) / units_dir(root)):
        text = rec.read_bytes().decode()
        entries = parse_recipients(text)
        hit = [e for e in entries if e[2] == key]
        if not hit:
            continue
        who, kind, _ = hit[0]
        rest = [e for e in entries if e[2] != key]
        mark = [removed_mark(*hit[0])] if not stays and (kind == "recovery" or who in owners) else []
        lines, note, wanted = _drop_key(text.splitlines(), key) + mark, "removed", ""
        if kind == "recovery" and not any(k == "recovery" for _, k, _ in rest):
            wanted = "that is the only recovery key of this list: add the new one first (make recovery-key"
        elif kind == "primary" and who in owners and not any(o == who and k == "primary" for o, k, _ in rest):
            spare = next((e for e in rest if e[0] == who and e[1] == "spare"), None)
            if spare:
                lines[_label_and_key(lines, spare[2])[0]] = f"# {who} primary"
                note = f"promoted {who}'s spare to primary (enroll a new spare when you can)"
            else:
                wanted = f"{who} has no other key in this list: add one first (make add-yubikey OWNER={who} KIND=primary"
        left = check_recipients(name, parse_recipients("\n".join(lines)), owners)
        if wanted:
            refused.append(typed(f"{unit.name}/{name}: {wanted}, or make add-keys FROM=<a {UNIT_WORD} that has it>)", unit))
        elif set(left) - set(check_recipients(name, entries, owners)):
            refused.append(f"{unit.name}/{name}: removing it would leave: " + "; ".join(left))
        files.append((rec, ("\n".join(lines) + "\n").encode()))
        removed.append((f"{unit.name}/{name}", who, kind, key, note))
    if refused:
        raise SealError("; ".join(refused) + ". Nothing was removed. If the owner leaves, take the name out of [keys] owners in "
                        "policy.toml first")
    if not removed:
        raise SealError("that key is not a recipient of any bundle")
    _replace_all(files)
    return removed


def _label_and_key(lines, key):
    """The line numbers of a key and of its label, the nearest comment above it (parse_recipients refuses a key without one)."""
    found = [i for i, line in enumerate(lines) if line.strip() == key]
    if len(found) != 1:
        raise SealError("the recipients file lists that key more than once")
    return max(i for i in range(found[0]) if lines[i].strip().startswith("#")), found[0]


def _drop_key(lines, key):
    gone = _label_and_key(lines, key)
    return [line for i, line in enumerate(lines) if i not in gone]


def recovery_secret(keygen_output, public_key):
    """The one secret line of age-keygen's output, checked: an empty or doubled secret, or one whose public key is not
    `public_key` (age-keygen -y), is refused before anything is printed on paper or added to a file."""
    found = [ln.strip() for ln in keygen_output.splitlines() if ln.startswith("AGE-SECRET-KEY-")]
    if len(found) != 1 or not re.fullmatch(r"AGE-SECRET-KEY-(?:PQ-)?1[A-Z0-9]{20,}", found[0]):
        raise SealError("age-keygen printed no usable secret key; nothing was printed or added")
    derived = run_tool(["age-keygen", "-y"], input=(found[0] + "\n").encode(), capture_output=True)
    if derived.returncode or derived.stdout.decode(errors="replace").strip() != public_key:
        raise SealError("the secret key does not match the public key age-keygen printed; nothing was printed or added")
    return found[0]


def verify_paper(armored, secret):
    """Decrypt the armored paper block again (age asks for the passphrase at the terminal) and compare it with the secret key:
    a mistyped passphrase or a damaged block is found now, not when the recovery is needed."""
    done = run_tool(["age", "-d"], input=armored.encode(), stdout=subprocess.PIPE)
    if done.returncode or done.stdout.decode(errors="replace").strip() != secret:
        raise SealError("the paper copy does not decrypt back to the recovery key (wrong passphrase?); nothing added")


def prove_key(recipient, identity):
    """Seal a random test message to `recipient` and open it with the key itself (`identity`: its identity line; a YubiKey asks for the PIN
    and a touch). Raises unless the message comes back: a key that cannot open would lock its owner out once data is sealed to it."""
    challenge = os.urandom(24).hex().encode()
    locked_challenge = age(["-r", recipient], challenge)
    try:
        with identity_file(identity) as made:
            opened = age(["-d", "-i", made], locked_challenge, interactive=True)
    except SealError as e:
        raise SealError(f"the key could not open a test message ({e}); nothing was added") from e
    if opened != challenge:
        raise SealError("the key returned something else than the test message; nothing was added")
