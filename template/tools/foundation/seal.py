"""Sealed bundles: private data as `age` ciphertext in normal Git.

Per unit, `sealed/` holds up to three bundles, each `<name>.age` (the ciphertext) beside `<name>.recipients` (the public
keys it is sealed to, one per key, each under a `# <owner> <kind>` comment). `human` and the optional `inventory` (what
is stored where) are for the owners only, apart so that opening one does not decrypt the other; `agent` is the only one
an agent session may unlock. The plain working copy lives in `unlocked/<name>/` (git-ignored, denied by
policy.toml). No custom crypto: this wraps the `age` CLI and age-plugin-yubikey, and unpacks only plain, once-named,
size-capped files from a decrypted tar."""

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
from pathlib import Path

from .guard import CONFIG_ENV, ENV_PREFIX, PROJECT, load_policy

BUNDLES = ("human", "agent", "inventory")
OWNER_ONLY = ("human", "inventory")  # the same key rules; never unlocked under an agent
KINDS = ("primary", "spare", "recovery", "agent")
MAGIC = b"age-encryption.org/v1"
RECIPIENT = re.compile(r"age1[a-z0-9]{20,}")  # age1... and age1yubikey1...; the bech32 charset is lowercase and digits
STANZA = re.compile(rb"^-> (\S+)", re.M)
MAX_FILE_MIB = 5
MAX_FILES = 2000
AGENT_PROCESSES = ("claude", "codex", "agy", "gemini")
LAUNCHERS = ("node", "nodejs", "npm", "npx", "bun", "bunx", "deno", "python", "pnpm", "yarn", "env", "uv", "uvx", "pipx")
LAUNCHER_PATTERN = re.compile(r"python[0-9.]*")  # python, python3, python3.12
IGNORED_FILES = (".DS_Store",)  # plus editor swap and backup files, see ignored()
BREW = {"age": "age", "age-keygen": "age", "age-plugin-yubikey": "age-plugin-yubikey"}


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
    """[(owner, kind, key)] from a recipients file. Every key line needs a `# <owner> <kind>` comment just above it."""
    out, label = [], None
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line:
            continue
        if line.startswith("#"):
            label = line[1:].split()
            continue
        if not RECIPIENT.fullmatch(line):
            raise SealError(f"recipients line {n} is not an age public key")
        if not label or len(label) != 2 or label[1] not in KINDS:
            raise SealError(f"recipients line {n}: put `# <owner> <{'|'.join(KINDS)}>` on the line above the key")
        out.append((label[0].lower(), label[1], line))
        label = None
    return out


def check_recipients(name, entries, owners):
    """Problems with a bundle's recipients (docs/keys-runbook.md): an owner-only bundle names a primary for
    every owner and one offline recovery key; the agent bundle has an agent key (and may list the owners' keys) and never the
    recovery key."""
    problems = []
    keys = [k for _, _, k in entries]
    if len(set(keys)) != len(keys):
        problems.append(f"{name}: a recipient is listed twice")
    kinds = [kind for _, kind, _ in entries]
    if name in OWNER_ONLY:
        for owner in owners:
            if not any(o == owner and kind == "primary" for o, kind, _ in entries):
                problems.append(f"{name}: no primary key for {owner}")
        if kinds.count("recovery") not in (1, 2):  # two only while the recovery paper is being replaced (old + new)
            problems.append(f"{name}: one recovery key is required (two only while replacing the paper)")
        problems += [f"{name}: unknown owner {o}" for o in sorted({o for o, kind, _ in entries if kind != "recovery"} - set(owners))]
        problems += [f"{name}: an agent key must not read it" for kind in kinds if kind == "agent"]
    elif name == "agent":
        problems += ["agent: the recovery key must not read it" for kind in kinds if kind == "recovery"]
        named = {o for o, kind, _ in entries if kind not in ("agent", "recovery")}
        problems += [f"agent: unknown owner {o}" for o in sorted(named - set(owners))]
        if "agent" not in kinds:
            problems.append("agent: no agent key")
    return problems


def reseal_pending(unit, name):
    """True when only the recipients changed since the last seal: the ciphertext is still the one its sidecar records. A key change
    is committed (and an owner change merged) before a holder of a listed key can re-seal, so the gate warns and does not fail."""
    age_path, rec, _, _ = paths(unit, name)
    side = sidecar(unit, name)
    recorded = side.read_text().split() if side.exists() and rec.exists() else []
    return len(recorded) == 2 and recorded[1] == file_sha(age_path) and recorded[0] != recipients_hash(rec)


def _blob(repo, commit, rel):
    """The object id of a file at a commit, "" when there is none."""
    return _git(repo, "rev-parse", "--verify", "--quiet", f"{commit}:{rel}").stdout.strip()


ORIGIN_MAIN = "refs/remotes/origin/main"
BUNDLE_FILES = ":(glob)*/*/sealed/*"  # git's pattern for the files of every bundle, whatever the units folder is called
NO_HISTORY = ("is not sealed to the current recipients, and this clone lacks origin/main or part of its history, which would show "
              "whether a key change waits for its seal: git fetch origin (with --unshallow in a shallow clone). Before the first push of "
              "main there is none: make seal")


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
    return {line.strip() for line in listed.splitlines() if line.strip() and not line.startswith(b"#")}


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
    names = map(BUNDLE_FILE.fullmatch, _git_output(repo, "ls-tree", "-r", "--name-only", head).splitlines())
    bundles = {found[1] for found in names if found}
    files = _objects(repo, {f"{at}:{bundle}{end}" for at in (head, *bases) for bundle in bundles for end in SEALED_SUFFIXES})
    for bundle in sorted(bundles):
        (blob, text), (_, listed), (_, sealed) = (files[f"{head}:{bundle}{end}"] for end in SEALED_SUFFIXES)
        current = sealed.decode(errors="replace").split() == [hashlib.sha256(data).hexdigest() for data in (listed, text)]
        if blob and not current and blob not in [files[f"{base}:{bundle}.age"][0] for base in bases]:
            first.setdefault(bundle, head)
    why = ("may open with a removed key, and a new seal on top leaves it in the history: keep your edits aside, start again from "
           "origin/main (repeat a key change of your own there), make approve, make unlock, re-apply the edits, make seal")
    why = why if bases else NO_HISTORY
    return [f"{commit[:10]} {unit}/{name}: {name}.age {why}"
            for bundle, commit in first.items() for _, unit, _, name in [bundle.split("/")]]


def branch_bases(repo):
    """The commits where this branch left origin/main. During a merge: where the merge that it becomes left it."""
    merging = _git(repo, "rev-parse", "--verify", "--quiet", "MERGE_HEAD").stdout.split()
    return merge_bases(repo, ORIGIN_MAIN, "HEAD", *merging)


def missing_history(repo):
    """Whether this clone cannot tell where a ciphertext came from: no origin/main (or one with nothing in common), or a shallow clone,
    whose oldest commit seems to add every file."""
    return not branch_bases(repo) or _git(repo, "rev-parse", "--is-shallow-repository").stdout.strip() == "true"


def ciphertext_from_main(repo, rel, path):
    """Whether the ciphertext at `path` is the one of a commit where this branch left origin/main, and was sealed to the keys listed
    there when it reached main. That of a key change waiting for its seal is both. One written or merged since the change came from a
    branch that did not know the new keys, so the gate does not only warn. On main itself that is seen only while main is the first
    parent of the merge: a `git pull` makes it the second, so what a push adds to main is also compared (stale_bundles)."""
    ours = _git(repo, "hash-object", "--no-filters", str(path)).stdout.strip()
    sealed = Path(path).with_suffix(".sealed-to").read_text().split()[0]
    for base in branch_bases(repo):
        if not ours or _blob(repo, base, rel) != ours:
            continue
        reached = _git(repo, "log", "-1", "--no-show-signature", "--first-parent", "--format=%H", base, "--", rel).stdout.strip()
        listed = _git(repo, "show", f"{reached}:{Path(rel).with_suffix('.recipients').as_posix()}").stdout
        if sealed == hashlib.sha256(listed.encode()).hexdigest():
            return True
    return False


def bundle_warnings(unit, name):
    """Things that are allowed but should not last: a key change that is not sealed yet, and two recovery keys in an owner-only
    bundle (the old paper still opens it)."""
    rec = paths(unit, name)[1]
    pending = [f"{Path(unit).name}/{name}: the recipients changed but {name}.age is still sealed to the old keys, so a removed key "
               "still opens it: make approve, make unlock, make seal"] if reseal_pending(unit, name) else []
    try:
        entries = parse_recipients(rec.read_text()) if rec.exists() else []
    except (OSError, SealError):
        return pending
    if name in OWNER_ONLY and [kind for _, kind, _ in entries].count("recovery") > 1:
        return [*pending, f"{Path(unit).name}/{name}: two recovery keys are listed, so the old paper still opens it: finish replacing it "
                "(make remove-key, then seal again; docs/keys-runbook.md)"]
    return pending


def stanza_count(ciphertext):
    head = ciphertext.split(b"\n--- ", 1)[0]
    return len([t for t in STANZA.findall(head) if not t.endswith(b"-grease")])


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
        elif p.name.endswith(".age") and not p.read_bytes().startswith(MAGIC):
            problems.append(f"{where}/sealed/{rel}: {p.name} is not an age file (no age header)")
    return problems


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
    problems = [f"{where}: {p}" for p in check_recipients(name, entries, owners)]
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
            if interrupted_seal(unit, name):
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
    except FileExistsError as e:  # not ours, so not removed below: it may hold the only copy of someone's files
        raise SealError(f"could not create the working copy ({directory} appeared meanwhile?): {e}") from e
    except OSError as e:
        raise SealError(f"could not create the working copy {directory}: {e}") from e
    try:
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

def run_tool(cmd, **kwargs):
    """subprocess.run for age tools: a missing program is a plain message, not a traceback."""
    try:
        return subprocess.run(cmd, **kwargs)
    except FileNotFoundError as e:
        raise SealError(f"{cmd[0]} is not installed (brew install {BREW.get(cmd[0], cmd[0])})") from e


def age(args, data=None, interactive=False):
    """Run age. interactive: its messages (a YubiKey asking for a PIN or a touch) reach the terminal."""
    try:
        done = run_tool(["age", *args], input=data, stdout=subprocess.PIPE,
                        stderr=None if interactive else subprocess.PIPE, timeout=120)
    except subprocess.TimeoutExpired as e:
        raise SealError("age timed out (a YubiKey waiting for a touch or a PIN?)") from e
    if done.returncode:
        raise SealError("age failed: " + (done.stderr or b"see the message above").decode(errors="replace").strip()[:300])
    return done.stdout


def _agent_in(argv):
    """The agent program an argv names: argv[0] by path component, and every non-flag argument too when argv[0] is a launcher
    (`node .../claude-code/cli.js`, `npm exec codex`). A path component equal to an agent name or starting with `<agent>-`
    (claude-code, claude-...) counts, so any such folder in the path blocks unlock: it fails closed. Case is ignored."""
    found = set()
    first = os.path.basename(argv[0]) if argv else ""
    if first.lower() in LAUNCHERS or LAUNCHER_PATTERN.fullmatch(first.lower()):
        # every non-flag argument, and the value of `--flag=value`: `node --max-old-space-size=4096 .../claude-code/cli.js`
        toks = argv[:1] + [a.split("=", 1)[1] if a.startswith("-") else a for a in argv[1:] if not a.startswith("-") or "=" in a]
    else:
        toks = argv[:1]
    for tok in toks:
        for part in tok.lower().split("/"):  # case-insensitive: `Claude`, `CLAUDE` are agents too
            for agent in AGENT_PROCESSES:
                if part == agent or part.startswith(agent + "-"):
                    found.add(agent)
    return found


def agents_running():
    """Names of agent programs running now (accident prevention for unlock, not isolation). Fails closed: when the process
    list cannot be read, it raises."""
    try:
        done = subprocess.run(["ps", "-axo", "command="], capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError) as e:
        raise SealError(f"cannot list processes (ps failed: {e}); refusing, since agent programs cannot be ruled out") from e
    if done.returncode:
        raise SealError("cannot list processes (ps failed); refusing, since agent programs cannot be ruled out")
    found = set()
    for line in done.stdout.splitlines():
        try:
            argv = shlex.split(line)
        except ValueError:
            argv = line.split()
        found |= _agent_in(argv)
    return sorted(found)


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
    """Short fingerprint to compare out loud: the first 12 hex characters of the sha256 of the key line."""
    return hashlib.sha256(key.encode()).hexdigest()[:12]


def _entry(unit, name):
    return _approved_data().get(f"{Path(unit).resolve()}/{name}")


def read_recipients(unit, name):
    """The bytes of a bundle's recipients file, read once: show, hash and record these same bytes (a second read could see a
    file another process changed in between)."""
    return paths(unit, name)[1].read_bytes()


def recipient_changes(unit, name, raw=None):
    """Lines to show before approving: ADDED, CHANGED (same key, other owner or kind) and REMOVED keys against the last
    approved copy of this recipients file on this computer. A first approval shows every key as ADDED. `raw`: the bytes read
    once by the caller (read_recipients), the same ones it then passes to approve."""
    if raw is None:
        raw = read_recipients(unit, name)
    now = {k: (o, kind) for o, kind, k in parse_recipients(raw.decode(errors="replace"))}
    entry = _entry(unit, name)
    before = {k: (o, kind) for o, kind, k in entry.get("keys", [])} if isinstance(entry, dict) else {}
    out = []
    for k, (o, kind) in now.items():
        if k not in before:
            out.append(f"ADDED   {o} {kind} {k}  fingerprint {fingerprint(k)}")
        elif before[k] != (o, kind):
            out.append(f"CHANGED {o} {kind} {k}  fingerprint {fingerprint(k)} (was {' '.join(before[k])})")
    for k, (o, kind) in before.items():
        if k not in now:
            out.append(f"REMOVED {o} {kind} {k}  fingerprint {fingerprint(k)}")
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
    data = _approved_data()
    data[f"{Path(unit).resolve()}/{name}"] = {"sha256": hashlib.sha256(raw).hexdigest(), "keys": [list(e) for e in entries]}
    private_dir(f.parent)
    atomic_write(f, json.dumps(data, indent=1, sort_keys=True).encode())


def _approved_data():
    f = _approved_file()
    try:
        return json.loads(f.read_text()) if f.exists() else {}
    except ValueError as e:
        raise SealError(f"{f} is damaged; delete it and approve again") from e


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
                "DISCARD=1, git merge --abort, start again from origin/main (docs/keys-runbook.md, section 'Merge conflict on a .age file')"
            )


ENGINE_PATHS = ("tools", ".githooks", "foundation.mk", "Makefile", "GNUmakefile", "makefile", "policy.toml", ".claude",
                ".copier-answers.yml")  # its _src_path and _commit feed `make foundation-update`, which runs the template with --trust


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


def locked(fn):
    """Run seal, unlock or lock one at a time per unit: a second one fails at once instead of interleaving."""
    @functools.wraps(fn)
    def run(unit, *args, **kwargs):
        if not Path(unit).is_dir():
            raise SealError(f"no such unit folder: {unit}")
        fd = os.open(lock_file(unit), os.O_RDWR | os.O_CREAT, 0o600)
        try:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError as e:
                raise SealError("another seal/unlock/lock is running (wait for it to finish)") from e
            return fn(unit, *args, **kwargs)
        finally:
            os.close(fd)
    return run


@locked
def seal(unit, name, owners, force=False):
    """Seal unlocked/<name>/ to the bundle's recipients. Needs no secret. Returns True when the ciphertext was written.
    The check that the ciphertext is unchanged is made just before the write, not atomically with it: a small window
    remains in which a pull can still be overwritten (the lock only stops other seal/unlock/lock runs).
    It is rewritten when the content changed, when the recipients differ from those the ciphertext was sealed to (a key
    added or removed), or when the ciphertext on disk is not the one the working copy came from.

    Write order and crash states: the marker `sealed/.<name>.sealing` (old and new ciphertext sha and the working copy's digest,
    untracked) is written, the stamp is removed, then the ciphertext, the sidecar and the stamp are each replaced atomically, and
    the marker is removed last. A missing stamp alone never licenses overwriting a ciphertext. After a crash the marker is present and
    a plain re-seal is allowed while the ciphertext on disk is the old or the new one and the working copy is the content
    that seal was sealing (a ciphertext that arrived by a pull, or a working copy made by hand, is refused without FORCE); the gate reports
    "a previous seal was interrupted"."""
    age_path, rec, plain, stamp = paths(unit, name)
    refuse_symlinks(unit, plain)
    refuse_unmerged(unit, name)
    refuse_unreviewed_engine(unit)
    if not plain.is_dir():
        raise SealError(f"nothing to seal: {plain} does not exist (unlock first, or create the folder)")
    if not rec.exists():
        raise SealError(f"no {rec.name}: add recipients first (make add-yubikey)")
    raw = rec.read_bytes()  # read once: what is checked, found approved and sealed to are these same bytes
    parsed = parse_recipients(raw.decode(errors="replace"))
    problems = check_recipients(name, parsed, owners)
    if problems:
        raise SealError("; ".join(problems))
    if not approved(unit, name, raw):
        raise SealError(f"{rec.name} was not approved on this computer: check its keys with the other owner, then make approve")
    files = read_tree(plain)
    side = sidecar(unit, name)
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
    cipher = age([arg for _, _, key in parsed for arg in ("-r", key)], pack(files))
    age_path.parent.mkdir(parents=True, exist_ok=True)
    exclude_from_backup(plain.parent)
    marker = sealing_marker(unit, name)
    atomic_write(marker, f"pending:{before}:{hashlib.sha256(cipher).hexdigest()}:{digest(files)}".encode())
    if file_sha(age_path) != before:  # a pull or another process replaced it while age ran
        marker.unlink(missing_ok=True)
        raise SealError(f"{age_path.name} changed while sealing; nothing was written. Merge by hand: copy your edits out, "
                        "make lock DISCARD=1, make unlock, re-apply them, then seal")
    stamp.unlink(missing_ok=True)
    atomic_write(age_path, cipher, 0o644)
    written = hashlib.sha256(cipher).hexdigest()  # the sidecar and the stamp vouch for what was written, not for what is there later
    if file_sha(age_path) != written:  # a checkout put another one in its place: the stamp stays missing, so lock keeps the edits
        raise SealError(f"{age_path.name} changed while it was written; the working copy is not sealed. Merge by hand: copy your edits "
                        "out, make lock DISCARD=1, make unlock, re-apply them, then seal")
    atomic_write(side, f"{hashlib.sha256(raw).hexdigest()} {written}\n".encode(), 0o644)
    write_stamp(stamp, files, age_path, written)
    marker.unlink(missing_ok=True)
    return True


@locked
def unlock(unit, name, identity, owners):
    """Decrypt the bundle into unlocked/<name>/ with an identity file (a plain age identity, or one printed by
    `age-plugin-yubikey --identity`). An owner-only bundle is refused while an agent program runs."""
    age_path, rec, plain, stamp = paths(unit, name)
    refuse_symlinks(unit, plain)
    refuse_unmerged(unit, name)
    refuse_unreviewed_engine(unit)
    if not age_path.exists():
        raise SealError(f"{age_path.name} does not exist")
    if name in OWNER_ONLY:
        if os.environ.get("CLAUDECODE"):
            raise SealError(f"{name} data stays locked under an agent session (CLAUDECODE is set); unlock from a plain terminal")
        running = agents_running()
        if running:
            raise SealError(f"{name} data stays locked while agent programs run ({', '.join(running)}); stop them first")
    if not approved(unit, name):
        raise SealError(f"{rec.name} changed or was never approved on this computer: verify its keys, then make approve")
    if plain.exists():
        raise SealError(f"{plain} is already unlocked (make lock first)")
    if not Path(identity).is_file():
        raise SealError(f"no identity file at {identity}")
    cipher = age_path.read_bytes()  # read once: what is decrypted is what the stamp binds
    files = unpack(age(["-d", "-i", str(identity)], cipher, interactive=True))
    private_dir(plain.parent)
    os.chmod(plain.parent, 0o700)
    exclude_from_backup(plain.parent)  # before any plaintext is written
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
    if not discard and not in_step(stamp, read_tree(plain), age_path):
        raise SealError(f"{plain.name} has changes that are not sealed (make seal), or discard them: make lock DISCARD=1")
    stamp.unlink(missing_ok=True)  # first: a lock cut short leaves half a working copy, which seal must not take for the whole
    shutil.rmtree(plain)
    sealing_marker(unit, name).unlink(missing_ok=True)
    return True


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
    units = root / units_dir(root)
    if units.is_symlink():
        raise SealError(f"{units.name} is a link: its target would be backed up, not the checkout's own files")
    held = []
    for src in sealed_files(root):  # before the first copy: a link would put what it points to, maybe plaintext, in the backup
        rel = src.relative_to(root).as_posix()
        if src.parent.is_symlink() or src.parent.parent.is_symlink():
            raise SealError(f"{rel} is below a link: only ciphertext belongs in sealed/")
        try:  # one read of the file that was checked: no link, no pipe, and no swap between check and copy
            fd = os.open(src, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, "rb") as f:
                data = f.read() if stat.S_ISREG(os.fstat(f.fileno()).st_mode) else None
        except OSError as e:
            raise SealError(f"{rel} is a link or cannot be read: only ciphertext belongs in sealed/ ({e})") from e
        if data is None:
            raise SealError(f"{rel} is not a plain file: only ciphertext belongs in sealed/")
        if src.suffix == ".age" and not data.startswith(MAGIC):
            why = "is not age ciphertext (plaintext?)" if data else "is empty: it is missing or is not the one that was sealed"
            raise SealError(f"{rel} {why}: not backing it up")
        held.append((rel, data))
    sha = {rel: hashlib.sha256(data).hexdigest() for rel, data in held}
    for rel, data in held:  # a lost or empty ciphertext must not replace the good one there
        age = str(Path(rel).with_suffix(".age"))
        if rel.endswith(".sealed-to") and data.decode().split()[1:] != [sha.get(age)]:
            raise SealError(f"{age} is missing or is not the one that was sealed: put it back before a backup")
    dest.mkdir(parents=True, exist_ok=True)
    sums = []
    for rel, data in held:
        target = dest / rel
        if dest not in target.parent.resolve().parents and target.parent.resolve() != dest:  # resolve follows the links that exist
            raise SealError(f"{target.parent} leads outside the backup folder (a link?): not copying there")
        target.parent.mkdir(parents=True, exist_ok=True)
        _replace(target, data)
        sums.append(f"{sha[rel]}  {rel}")  # of what was read, so verify_backup checks the copy against it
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


def new_yubikey(name, serial=None):
    """Run age-plugin-yubikey --generate (PIN once, touch always) and return the new public recipient. Interactive."""
    if serial is not None and not re.fullmatch(r"[0-9]+", serial):
        raise SealError("--serial is the digits printed on the YubiKey")
    cmd = ["age-plugin-yubikey", "--generate", "--pin-policy", "once", "--touch-policy", "always", "--name", name]
    if serial:
        cmd += ["--serial", serial]
    done = run_tool(cmd, stdout=subprocess.PIPE, text=True)
    if done.returncode:
        raise SealError("age-plugin-yubikey failed (key plugged in? slot free?)")
    found = RECIPIENT.findall(done.stdout)
    if len(found) != 1:
        raise SealError("could not find the new recipient in the plugin's output")
    if not found[0].startswith("age1yubikey1"):
        raise SealError("the plugin printed a recipient that is not an age1yubikey1... key; nothing was added")
    return found[0]


def add_recipient(unit, names, owner, kind, key):
    """Append a labelled recipient to each named bundle's recipients file. The bundle must then be re-sealed and approved."""
    if kind not in KINDS or not re.fullmatch(r"[a-z]+", owner):
        raise SealError("owner is lowercase letters; kind is " + "|".join(KINDS))
    if not RECIPIENT.fullmatch(key):
        raise SealError("not an age public key")
    files = []
    for name in names:
        _, rec, _, _ = paths(unit, name)
        rec.parent.mkdir(parents=True, exist_ok=True)
        text = rec.read_text() if rec.exists() else ""
        if key in text.split():
            raise SealError(f"{key[:14]}... is already a recipient of {name}")
        new = text + ("" if text.endswith("\n") or not text else "\n") + f"# {owner} {kind}\n{key}\n"
        files.append((rec, new.encode()))
    _replace_all(files)


def remove_key(unit, key, owners):
    """Take one key out of every bundle that lists it, so losing one key never locks its owner out. Returns [(bundle, owner, kind,
    key, note)]. A lost primary is replaced at once by that owner's spare, relabelled primary (enroll a new spare afterwards);
    without a spare, the recovery key or the only agent key, the removal is refused until a replacement is in the file (enroll
    or make it first, remove the old one after). Nothing is written unless every bundle ends with no new problem."""
    if not RECIPIENT.fullmatch(key):
        raise SealError("not an age public key")
    files, removed = [], []
    for name in BUNDLES:
        _, rec, _, _ = paths(unit, name)
        if not rec.exists():
            continue
        text = rec.read_bytes().decode()
        entries = parse_recipients(text)
        hit = [e for e in entries if e[2] == key]
        if not hit:
            continue
        who, kind, _ = hit[0]
        rest = [e for e in entries if e[2] != key]
        lines, note = _drop_key(text.splitlines(), key), "removed"
        if kind == "recovery" and not any(k == "recovery" for _, k, _ in rest):
            raise SealError("that is the only recovery key: make the new one first (make recovery-key), then remove the old one")
        if kind == "agent" and not any(k == "agent" for _, k, _ in rest):
            raise SealError("that is the only agent key: make the new one first (make agent-key), then remove the old one")
        if kind == "primary" and name in OWNER_ONLY and not any(o == who and k == "primary" for o, k, _ in rest):
            spare = next((e for e in rest if e[0] == who and e[1] == "spare"), None)
            if not spare:
                raise SealError(f"{who} has no spare key to take over: enroll a replacement first "
                                f"(make add-yubikey OWNER={who} KIND=primary), then remove the lost key")
            lines[_label_and_key(lines, spare[2])[0]] = f"# {who} primary"
            note = f"promoted {who}'s spare to primary (enroll a new spare when you can)"
        left = check_recipients(name, parse_recipients("\n".join(lines)), owners)
        if set(left) - set(check_recipients(name, entries, owners)):
            raise SealError(f"{name}: removing it would leave: " + "; ".join(left))
        files.append((rec, ("\n".join(lines) + "\n").encode()))
        removed.append((name, who, kind, key, note))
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
    if len(found) != 1 or not re.fullmatch(r"AGE-SECRET-KEY-1[A-Z0-9]{20,}", found[0]):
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


def remove_owner(root, owner):
    """An owner leaves: drop their keys, with their labels, from every bundle of every unit (a recovery key stays), and their name from
    policy.toml [keys] owners. Everything is read and checked before the first file is written. Returns [(unit, bundle, who, kind,
    key)]. Each bundle must then be approved, unlocked, re-sealed and locked: until then the old keys still open its ciphertext."""
    policy, files, removed = policy_without_owner(root, owner), [], []
    for unit in sorted(p for p in (Path(root) / units_dir(root)).glob("*/") if p.is_dir()):
        for name in BUNDLES:
            rec = paths(unit, name)[1]
            if not rec.exists():
                continue
            text = rec.read_text()
            lines = text.splitlines()
            try:
                gone = [e for e in parse_recipients(text) if e[0] == owner and e[1] != "recovery"]
                for _, _, key in gone:
                    lines = _drop_key(lines, key)
            except SealError as e:
                raise SealError(f"{unit.name}/{name}: {e}; nothing was removed") from e
            if gone:
                files.append((rec, ("\n".join(lines) + "\n").encode()))
                removed += [(unit.name, name, *entry) for entry in gone]
    _replace_all([*files, (Path(root) / "policy.toml", policy)])  # last: while the owner is listed there, the command can be run again
    return removed


def policy_without_owner(root, owner):
    """The bytes of policy.toml with `owner` taken out of the one-line `owners = [...]` under [keys]; refuses any other shape."""
    text = (Path(root) / "policy.toml").read_text()
    want = [n for n in tomllib.loads(text).get("keys", {}).get("owners", []) if n != owner]
    line = "owners = [" + ", ".join(f'"{n}"' for n in want) + "]"
    new = re.sub(r"(?ms)(^\[keys\][ \t]*$.*?)^owners\s*=\s*\[[^\]\n]*\][ \t]*$", lambda m: m[1] + line, text, count=1)
    with contextlib.suppress(tomllib.TOMLDecodeError):
        if new != text and tomllib.loads(new)["keys"]["owners"] == want:  # else the line that matched was not the one TOML reads
            return new.encode()
    raise SealError("policy.toml has no single-line `owners = [...]` with that name under [keys]; edit it by hand")


def prove_key(recipient, identity_args):
    """Encrypt a random challenge to `recipient` and decrypt it with the key itself (`identity_args`: age's `-i FILE` or
    `-j yubikey`, which asks for the PIN and a touch). Raises unless the key returns the challenge: a recipient that cannot
    decrypt would lock its owner out once data is sealed to it."""
    challenge = os.urandom(24).hex().encode()
    locked_challenge = age(["-r", recipient], challenge)
    try:
        opened = age(["-d", *identity_args], locked_challenge, interactive=True)
    except SealError as e:
        raise SealError(f"the new key could not decrypt a test message ({e}); nothing was added") from e
    if opened != challenge:
        raise SealError("the new key returned something else than the test message; nothing was added")
