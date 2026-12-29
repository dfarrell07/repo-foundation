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
import subprocess
import sys
import tarfile
import tempfile
import tomllib
from pathlib import Path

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


def repo_settings(root):
    """(project name, env prefix, unit word) from policy.toml [repo] (written by the template from the copier answers), with
    defaults from the folder name when a key is missing."""
    try:
        with open(Path(root) / "policy.toml", "rb") as f:
            repo = tomllib.load(f).get("repo", {})
    except (OSError, tomllib.TOMLDecodeError):
        repo = {}
    name = repo.get("name") or Path(root).resolve().name.lower()
    prefix = repo.get("env_prefix") or re.sub(r"[^A-Z0-9]", "_", name.upper())
    return name, prefix, repo.get("unit_word") or "unit"


PROJECT, ENV_PREFIX, UNIT_WORD = repo_settings(Path(__file__).resolve().parents[2])
CONFIG_ENV = f"{ENV_PREFIX}_CONFIG"  # moves the config folder (approval store, locks, identity files)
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
    """Problems with a bundle's recipients (the rules of docs/foundation.md): an owner-only bundle names a primary for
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


def ciphertext_from_main(repo, rel, path):
    """Whether the ciphertext at `path` is the one of the commit where this branch left origin/main, and was sealed to the keys listed
    there when it reached main. That of a key change waiting for its seal is both. One written or merged since the change came from a
    branch that did not know the new keys, so the gate does not only warn, on main itself either."""
    base = _git(repo, "merge-base", "refs/remotes/origin/main", "HEAD").stdout.strip()
    old = _git(repo, "rev-parse", "--verify", "--quiet", f"{base}:{rel}").stdout.strip() if base else ""
    if not old or old != _git(repo, "hash-object", "--no-filters", str(path)).stdout.strip():
        return False
    reached = _git(repo, "log", "-1", "--first-parent", "--format=%H", base, "--", rel).stdout.strip()
    listed = _git(repo, "show", f"{reached}:{Path(rel).with_suffix('.recipients').as_posix()}").stdout
    return Path(path).with_suffix(".sealed-to").read_text().split()[0] == hashlib.sha256(listed.encode()).hexdigest()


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
    `*.recipients`, `*.sealed-to` and the untracked seal markers. Anything else there may be plaintext."""
    sealed = Path(unit) / "sealed"
    if not sealed.is_dir():
        return []
    where, problems = Path(unit).name, []
    for p in sorted(sealed.rglob("*")):
        rel = p.relative_to(sealed).as_posix()
        if p.is_dir() and not p.is_symlink():
            continue
        if p.is_symlink() or not p.is_file():
            problems.append(f"{where}/sealed/{rel}: a link or special file is not allowed in sealed/")
        elif re.fullmatch(r"\.[a-z]+\.sealing", p.name) and p.parent == sealed:
            continue
        elif not p.name.endswith(SEALED_SUFFIXES):
            problems.append(f"{where}/sealed/{rel}: only *.age, *.recipients and *.sealed-to belong in sealed/ (plaintext?)")
        elif p.name.endswith(".age") and not p.read_bytes().startswith(MAGIC):
            problems.append(f"{where}/sealed/{rel}: {p.name} is not an age file (no age header)")
    return problems


def check_bundle(unit, name, owners):
    """Problems for one bundle of one unit (empty when the bundle is not set up yet)."""
    age, rec, _, _ = paths(unit, name)
    if not age.exists() and not rec.exists():
        return []
    where = f"{Path(unit).name}/{name}"
    try:
        entries = parse_recipients(rec.read_text()) if rec.exists() else []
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
        if not data.startswith(MAGIC):
            problems.append(f"{where}: {age.name} is not an age file")
        elif not sidecar_current(unit, name) and sealing_marker(unit, name).exists():
            if interrupted_seal(unit, name):
                problems.append(f"{where}: a previous seal was interrupted (the working copy still holds the content): re-seal: make seal")
            else:
                try:
                    read_tree(paths(unit, name)[2])
                    readable = True
                except OSError:
                    readable = False
                except SealError:
                    readable = True
                why = ("the ciphertext or the working copy is not the one it recorded" if readable
                       else "the working copy could not be read, so it cannot be compared with it")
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
    parts = name.split("/")
    return bool(name) and not name.startswith("/") and all(p not in ("", ".", "..") for p in parts) and "\0" not in name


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


def read_tree(directory):
    """The plain files of a working copy ({path: bytes}), under the limits unpack enforces. .DS_Store, editor swap files
    (`.swp`) and backup files (`~`) are skipped."""
    files = {}
    for p in sorted(Path(directory).rglob("*")):
        if p.is_symlink():
            raise SealError(f"{p} is a symbolic link; the bundle holds plain files only")
        if p.is_file() and not ignored(p.name):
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
    directory = Path(directory)
    if directory.exists():
        shutil.rmtree(directory)
    private_dir(directory.parent)
    os.chmod(directory.parent, 0o700)
    try:
        directory.mkdir(mode=0o700)
        for rel, content in files.items():
            target = directory / rel
            for parent in reversed([q for q in target.parents if directory in q.parents or q == directory]):
                parent.mkdir(exist_ok=True, mode=0o700)
                os.chmod(parent, 0o700)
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
    return data


def _approved_data():
    f = _approved_file()
    try:
        return json.loads(f.read_text()) if f.exists() else {}
    except ValueError as e:
        raise SealError(f"{f} is damaged; delete it and approve again") from e


def approved(unit, name, raw=None):
    """True when the recipients are the ones approved on this computer. `raw`: the bytes the caller read once and goes on to use."""
    _, rec, _, _ = paths(unit, name)
    entry = _entry(unit, name)
    if isinstance(entry, dict):
        entry = entry.get("sha256")
    return entry == (hashlib.sha256(raw).hexdigest() if raw is not None else recipients_hash(rec))


# --- operations ----------------------------------------------------------------------------------------------------

def file_sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest() if Path(path).exists() else ""


def atomic_write(path, data, mode=0o600):
    """Write a file so a crash leaves the old one or the new one, never half: a temporary file in the same folder, fsync,
    rename over the target, fsync of the folder."""
    path = Path(path)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=path.name + ".", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise
    dfd = os.open(path.parent, os.O_RDONLY)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)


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


def refuse_unmerged(unit, name):
    """A ciphertext or sidecar with an unresolved merge conflict is never sealed or unlocked over. Skipped outside a git
    checkout; inside one, a git that is missing, times out or fails refuses too (the check cannot be done)."""
    if not in_git_checkout(unit):
        return
    for path in (paths(unit, name)[0], sidecar(unit, name)):
        try:
            done = subprocess.run(["git", "-C", str(Path(unit).resolve()), "ls-files", "--unmerged", "--", str(path.resolve())],
                                  capture_output=True, text=True, timeout=30)
        except (OSError, subprocess.SubprocessError) as e:
            raise SealError(f"cannot run git to check {path.name} for a merge conflict ({e}); refusing") from e
        if done.returncode:
            raise SealError(f"git could not check {path.name} for a merge conflict; refusing")
        if done.stdout.strip():
            raise SealError(
                f"{path.name} is unmerged in git (a merge conflict): resolve it by hand, not by sealing. Copy your edits out, "
                "make lock DISCARD=1, take one side of the conflict, git add it, make unlock, re-apply your edits, then seal"
            )


ENGINE_PATHS = ("tools", ".githooks", "foundation.mk", "Makefile", "GNUmakefile", "makefile", "policy.toml", ".claude",
                ".copier-answers.yml")  # its _src_path and _commit feed `make foundation-update`, which runs the template with --trust


def _git(top, *args):
    try:
        return subprocess.run(["git", "-C", str(top), *args], capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError) as e:
        raise SealError(f"cannot run git to check the engine files ({e}); refusing") from e


def refuse_unreviewed_engine(unit):
    """unlock and seal run code that can see the plain data, so they run only when the engine files (tools, hooks, Makefile,
    policy.toml, .claude) are the committed ones and the committed ones are those of origin/main, where review happens. A
    changed working file, or a branch whose engine differs from origin/main, is refused. Skipped outside a git checkout."""
    if not in_git_checkout(unit):
        return
    top = _git(Path(unit).resolve(), "rev-parse", "--show-toplevel")
    if top.returncode:
        raise SealError("git could not find the repository root; refusing")
    top = top.stdout.strip()
    present = [p for p in ENGINE_PATHS if (Path(top) / p).exists() or _git(top, "ls-files", "--", p).stdout.strip()]
    dirty = _git(top, "status", "--porcelain", "--untracked-files=all", "--", *present)
    if dirty.returncode:
        raise SealError("git could not compare the engine files with HEAD; refusing")
    if dirty.stdout.strip():
        names = ", ".join(sorted({line[3:].split("/")[0] for line in dirty.stdout.splitlines()}))
        raise SealError(f"engine files differ from HEAD ({names}): commit or revert them, and have the change reviewed on "
                        "origin/main, before sealing or unlocking")
    if _git(top, "rev-parse", "--verify", "-q", "refs/remotes/origin/main").returncode:
        raise SealError("no origin/main to compare the engine files with (git fetch origin); refusing")
    diff = _git(top, "diff", "--name-only", "refs/remotes/origin/main", "HEAD", "--", *present)
    if diff.returncode:
        raise SealError("git could not compare the engine files with origin/main; refusing")
    if diff.stdout.strip():
        raise SealError("HEAD's engine files differ from origin/main (" + ", ".join(diff.stdout.split()[:3])
                        + "): merge the reviewed change into main and pull it before sealing or unlocking")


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
    atomic_write(side, f"{hashlib.sha256(raw).hexdigest()} {file_sha(age_path)}\n".encode(), 0o644)
    write_stamp(stamp, files, age_path)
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


BACKUP_SUFFIXES = (".age", ".recipients", ".sealed-to")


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


def backup(root, dest):
    """Copy every unit's ciphertext and recipients to a folder outside the repository, with a sha256 list, and check it."""
    root, dest = Path(root).resolve(), Path(dest).resolve()
    if dest == root or root in dest.parents:
        raise SealError("the backup folder must be outside the repository")
    dest.mkdir(parents=True, exist_ok=True)
    sums = []
    for src in sorted((root / units_dir(root)).glob("*/sealed/*")):
        if src.suffix not in BACKUP_SUFFIXES:
            continue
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
        if not m or not m.group(2).endswith(BACKUP_SUFFIXES):
            raise SealError(f"malformed or unexpected line in SHA256SUMS: {ln[:80]!r}")
        if file_sha(dest / m.group(2)) != m.group(1):
            raise SealError(f"backup file differs or is missing: {m.group(2)}")
        listed.add(m.group(2))
    if root is not None:
        root = Path(root).resolve()
        found = (root / units_dir(root)).glob("*/sealed/*")
        expected = {src.relative_to(root).as_posix() for src in found if src.suffix in BACKUP_SUFFIXES}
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
    staged = []
    try:
        for name in names:  # stage every file first: a failure on a later one leaves the earlier ones untouched
            _, rec, _, _ = paths(unit, name)
            rec.parent.mkdir(parents=True, exist_ok=True)
            text = rec.read_text() if rec.exists() else ""
            if key in text.split():
                raise SealError(f"{key[:14]}... is already a recipient of {name}")
            new = text + ("" if text.endswith("\n") or not text else "\n") + f"# {owner} {kind}\n{key}\n"
            staged.append((_stage(rec, new.encode()), rec))
        while staged:
            tmp, rec = staged.pop(0)
            os.replace(tmp, rec)
    finally:
        for tmp, _ in staged:
            with contextlib.suppress(OSError):
                os.unlink(tmp)


def remove_recipients(unit, names, owner=None, key=None):
    """Drop the recipients of `owner` (every kind, the recovery key excepted) or the one `key` from each named bundle's
    recipients file, with their comment lines. Returns [(bundle, owner, kind, key)] removed. Files are replaced atomically; the
    bundle must then be approved, unlocked, re-sealed and locked, so the ciphertext stops being readable with the old keys."""
    if (owner is None) == (key is None):
        raise SealError("name an owner or a key to remove, not both")
    removed, staged = [], []
    try:
        for name in names:
            _, rec, _, _ = paths(unit, name)
            if not rec.exists():
                continue
            kept, notes = [], []  # notes: the comment lines above the next key; the last one is its label
            for line in rec.read_text().splitlines():
                text = line.strip()
                if text.startswith("#") or not text:  # a blank line between a label and its key does not hide the label
                    notes.append(line)
                    continue
                labels = [i for i, n in enumerate(notes) if n.strip().startswith("#")]
                label = notes[labels[-1]].strip()[1:].split() if labels else []
                if len(label) == 2:
                    who, kind = label[0].lower(), label[1]
                    if (key is None and who == owner and kind != "recovery") or (key is not None and text == key):
                        removed.append((name, who, kind, text))
                        kept += notes[:labels[-1]]  # the key's own label (and the blank lines after it) go with it; a free comment stays
                        notes = []
                        continue
                kept += notes
                notes = []
                kept.append(line)
            kept += notes
            staged.append((_stage(rec, ("\n".join(kept) + "\n").encode()), rec))
        while staged:
            tmp, rec = staged.pop(0)
            os.replace(tmp, rec)
    finally:
        for tmp, _ in staged:
            with contextlib.suppress(OSError):
                os.unlink(tmp)
    return removed


def remove_key(unit, key, owners):
    """Take one key out of every bundle that lists it, so losing one key never locks its owner out. Returns [(bundle, owner, kind,
    key, note)]. A lost primary is replaced at once by that owner's spare, relabelled primary (enroll a new spare afterwards);
    without a spare, the recovery key or the only agent key, the removal is refused until a replacement is in the file (enroll
    or make it first, remove the old one after). Nothing is written unless every bundle ends with no new problem."""
    if not RECIPIENT.fullmatch(key):
        raise SealError("not an age public key")
    plans, removed = [], []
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
        lines, note = text.splitlines(), "removed"
        if kind == "recovery" and not any(k == "recovery" for _, k, _ in rest):
            raise SealError("that is the only recovery key: make the new one first (make recovery-key), then remove the old one")
        if kind == "agent" and not any(k == "agent" for _, k, _ in rest):
            raise SealError("that is the only agent key: make the new one first (make agent-key), then remove the old one")
        if kind == "primary" and name in OWNER_ONLY and not any(o == who and k == "primary" for o, k, _ in rest):
            spare = next((e for e in rest if e[0] == who and e[1] == "spare"), None)
            if not spare:
                raise SealError(f"{who} has no spare key to take over: enroll a replacement first "
                                f"(make add-yubikey OWNER={who} KIND=primary), then remove the lost key")
            lines = _relabel(lines, spare[2], f"# {who} primary")
            rest = [(o, "primary" if k == "spare" and o == who and key_ == spare[2] else k, key_) for o, k, key_ in rest]
            note = f"promoted {who}'s spare to primary (enroll a new spare when you can)"
        lines = _drop_key(lines, key)
        if set(check_recipients(name, rest, owners)) - set(check_recipients(name, entries, owners)):
            raise SealError(f"{name}: removing it would leave: " + "; ".join(check_recipients(name, rest, owners)))
        plans.append((rec, "\n".join(lines) + "\n"))
        removed.append((name, who, kind, key, note))
    if not removed:
        raise SealError("that key is not a recipient of any bundle")
    staged = []
    try:
        for rec, data in plans:
            staged.append((_stage(rec, data.encode()), rec))
        while staged:
            tmp, rec = staged.pop(0)
            os.replace(tmp, rec)
    finally:
        for tmp, _ in staged:
            with contextlib.suppress(OSError):
                os.unlink(tmp)
    return removed


def _key_line(lines, key):
    found = [i for i, line in enumerate(lines) if line.strip() == key]
    if len(found) != 1:
        raise SealError("the recipients file lists that key more than once")
    return found[0]


def _label_line(lines, at):
    i = at - 1
    while i >= 0 and not lines[i].strip().startswith("#"):
        i -= 1
    return i


def _relabel(lines, key, label):
    out = list(lines)
    out[_label_line(out, _key_line(out, key))] = label
    return out


def _drop_key(lines, key):
    at = _key_line(lines, key)
    label = _label_line(lines, at)
    return [line for i, line in enumerate(lines) if i not in (at, label)]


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
    """An owner leaves: drop their keys (the recovery key excepted) from every bundle of every unit, then from policy.toml
    [keys] owners. policy.toml is checked first, so an `owners` line that cannot be edited stops this before any file changes.
    Returns [(unit, bundle, who, kind, key)]."""
    rewrite_owners(root, owner, write=False)
    out = []
    for unit in sorted(p for p in (Path(root) / units_dir(root)).glob("*/") if p.is_dir()):
        out += [(unit.name, *r) for r in remove_recipients(unit, BUNDLES, owner=owner)]
    rewrite_owners(root, owner)
    return out


def rewrite_owners(root, drop, write=True):
    """Take `drop` out of policy.toml [keys] owners (the one `owners = [...]` line under [keys]). write=False only checks that
    the line can be edited."""
    path = Path(root) / "policy.toml"
    text = path.read_text()
    section = re.search(r"^\[keys\]\s*$", text, re.M)
    line = re.compile(r"^owners\s*=\s*\[([^\]\n]*)\][ \t]*$", re.M)
    found = line.search(text, section.end()) if section else None
    if not found:
        raise SealError("policy.toml has no single-line `owners = [...]` under [keys]; edit it by hand")
    names = [n for n in re.findall(r'"([a-z]+)"', found.group(1)) if n != drop]
    new = "owners = [" + ", ".join(f'"{n}"' for n in names) + "]"
    if not write:
        return
    atomic_write(path, (text[:found.start()] + new + text[found.end():]).encode(), 0o644)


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
