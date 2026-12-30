"""PreToolUse guard for Claude Code (`.claude/settings.json` runs it before every tool call). Shared file: change it in
repo-foundation. What it refuses, what to do instead and what it cannot stop: docs/guard.md.

It reads one event and exits 2 (block, with the reason) or 0 (allow). Whatever is unexpected blocks: malformed input, a crash, a minute
without an answer. File tools are judged by the resolved path, any other tool by each field that looks like a path, a shell command by its
text (a SOFT boundary: no shell is parsed) and, where it deletes, moves, resets or copies files, by what is on the disk.
Standard library only; run it as `python3 -I tools/foundation/guard.py < event.json`.
"""

import fnmatch
import functools
import glob
import itertools
import json
import os
import re
import shlex
import signal
import subprocess
import sys
from pathlib import Path
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parents[2]
if __name__ == "__main__" and sys.version_info < (3, 11):  # from the Dock or launchd, a Mac's PATH finds only Apple's Python
    # no tomllib: go on with a newer one, before the event is read. So this file has to parse on Python 3.9.
    import shutil
    PLACES = f"{os.environ.get('PATH') or '/usr/bin'}:/opt/homebrew/bin:/usr/local/bin:/home/linuxbrew/.linuxbrew/bin"
    for minor in range(30, 10, -1):  # not the one in .venv: an installed package may have written there
        newer = shutil.which(f"python3.{minor}", path=PLACES)
        if newer and subprocess.run([newer, "-ISc", "import tomllib"], capture_output=True, stdin=subprocess.DEVNULL).returncode == 0:
            os.execv(newer, [newer, "-I", "-S", *sys.argv])  # noqa: S606
    print("blocked: the guard needs Python 3.11 or later, and found none (docs/guard.md)", file=sys.stderr)
    sys.exit(2)
import tomllib  # noqa: E402

PATH_FIELD = {
    "Read": "file_path", "Write": "file_path", "Edit": "file_path", "MultiEdit": "file_path", "NotebookEdit": "notebook_path",
    "LSP": "filePath",
}
WRITE_TOOLS = {"Write", "Edit", "MultiEdit", "NotebookEdit"}
PATCH_FILE = re.compile(r"^[^\S\n]*\*\*\* (?:Add File|Update File|Delete File|Move to): (.*\S)", re.M)  # a Codex apply_patch header
SEARCH_TOOLS = {"Glob", "Grep"}
SHELL_TOOLS = {"Bash", "Monitor", "PowerShell", "exec_command"}  # exec_command: Codex
# An unrecognised tool is named for writing by a piece of its name, the server's too (`mcp__text-editor__open`), or by a word of its last
# part, and for reading by the first word there (`mcp__fs__read_file`, `git_diff`, `directory_tree`). With neither it counts as writing.
WRITING_PIECE = re.compile(r"writ|edit|save|create|delete|remove|move|rename|append|patch|put", re.I)
WRITING_WORDS = {"apply", "change", "copy", "fix", "insert", "modify", "replace", "set", "touch", "truncate", "update"}
READING_WORDS = {"analyze", "blame", "describe", "diff", "fetch", "find", "get", "inspect", "lint", "list", "lsp", "open", "query", "read",
                 "search", "show", "stat", "status", "trace", "tree", "view"}

DENIED_DIRS = {"unlocked", "private", "originals"}  # in any path, inside this project or outside it (another checkout)
SEALED_DIR = "sealed"  # readable (ciphertext), never written by an agent
KEY_NAMES = ("identity*", "*.key", "*.pem")  # matched against the file name, in any folder


def load_policy(root):
    try:
        with open(Path(root) / "policy.toml", "rb") as f:
            return tomllib.load(f)
    except (OSError, ValueError, RecursionError):
        return {}


def project_names(root):
    """(project name, env prefix) from policy.toml [repo]; the name picks ~/.config/<name>, the prefix <PREFIX>_CONFIG."""
    repo = load_policy(root).get("repo")
    # only text counts: this runs before main(), and an error here would end with a status that lets the call through
    name, prefix = (value if isinstance(value, str) else "" for value in
                    ((repo.get("name"), repo.get("env_prefix")) if isinstance(repo, dict) else ("", "")))
    name = name or Path(root).resolve().name.lower()
    return name, prefix or re.sub(r"[^A-Z0-9]", "_", name.upper())


def files_stay_private(file):
    """The project's answer to that question of the template; without a clear no, they do."""
    try:
        with open(file, "rb") as f:
            return tomllib.load(f).get("private_files") is not False
    except (OSError, ValueError, RecursionError):
        return True


PRIVATE_FILES = files_stay_private(Path(__file__).with_name("project.toml"))
PROJECT, ENV_PREFIX = project_names(ROOT)
CONFIG_PARTS = (".config", PROJECT)  # ~/.config/<project>: approval store, identity files, locks
CONFIG_ENV = f"{ENV_PREFIX}_CONFIG"  # moves that folder
WORDS_PARTS = (".config", "foundation", "scan-words")  # the private words of a person, for every project on this computer
STORE_WHY = "the approval store, identity files and private words are for a person"
MACOS_SYSTEM = {"var", "tmp", "etc"}  # /private/var, /private/tmp, /private/etc: where macOS keeps /var, /tmp and /etc
MACOS_PRIVATE = re.compile(rf"^/private/(?=(?:{'|'.join(sorted(MACOS_SYSTEM))})(?:/|$))")
# Project-relative; never written by an agent: the guard, its settings, the engine (sealing, scans, drift), the git hooks, the make rules
# that run them and policy.toml (the guard reads the allowed hosts, the words and the project name from it, so an edit would loosen it).
# Shared files change only by a copier update that is reviewed; GNUmakefile would shadow Makefile.
SELF_PROTECTED = ((".claude",), (".codex",), ("tools", "foundation"), (".githooks",), ("policy.toml",), ("foundation.mk",),
                  ("GNUmakefile",), (".venv",),  # untracked, yet its python runs the hooks and the key commands
                  (".git", "config"), (".git", "config.worktree"), (".git", "hooks"), (".git", "info", "scan-words"))


SELF_WHY = ("the guard, the engine under tools/foundation, the git hooks and settings, policy.toml, foundation.mk, .venv and the agent "
            "settings are changed by a person (a shared file by a pull request to repo-foundation, .venv by `make install`)")
SELF_HINTS = (  # what to do instead, by what the refused part of a command holds
    (r"\.venv(?![\w./-]*/python)", "`make install` or `python3 -m venv --clear .venv` makes .venv anew"),
    (r"launch\.py", "a step of the engine runs through make: `make check`, `make scan-range`"),
    (r"--fix", "name the project's own folder: `ruff check --fix tools/<package>`"),
    (r"(?:python3?|perl|awk|node)(?![\w-])", "to read one use `cat` or the Read tool"),
    (r"git\s(?!.*commit)", "name the project's own files, not the whole tree or a shared one"),
    (r"\.claude/worktrees/", "to write a file in a worktree `cd` into it first, or use the Write tool"),
    (r"", "a text that only names one goes into a file: the Write tool, `git commit -F file`"))
DATA_HINTS = (
    (r"(?<![\w.-])gh\s", "in a text for GitHub write the name of the folder without a slash, and no file in it"),
    (r"git\s.*(?:commit|tag)", "a message that names it goes into a file, `git commit -F file`"),
    (r"git\s.*clean", "to leave a folder out: `git clean -e private`"),
    (r"", "to look at a file use the Read tool, to search use Grep: both check the path"))


def hint(text, hints):
    return next(say for pattern, say in hints if re.search(pattern, text, re.S))


def fold(text):
    """Case-fold where the file system is case-insensitive by default (macOS, Windows)."""
    return text.casefold() if sys.platform in ("darwin", "win32") else text


if fold("A") == "A":  # make reads makefile before Makefile: where the two names differ, a new lowercase one would replace the rules
    SELF_PROTECTED += (("makefile",),)


def config_dirs():
    found = [os.path.join(os.path.expanduser("~"), *parts) for parts in (CONFIG_PARTS, WORDS_PARTS[:-1])]
    if os.environ.get(CONFIG_ENV):
        found.append(os.path.abspath(os.path.expanduser(os.environ[CONFIG_ENV])))
    return [fold(os.path.normpath(p)) for p in found] + [fold(os.path.realpath(p)) for p in found]


class GitSilent(Exception):
    """Git is missing or did not answer in time: what depends on it is refused, with this text."""


def git_says(folder, *args, limit=5, check=False):
    try:
        return os.fsdecode(subprocess.run(["git", "-C", str(folder), *args], capture_output=True, timeout=limit, check=check,
                                          stdin=subprocess.DEVNULL).stdout)
    except subprocess.TimeoutExpired:
        raise GitSilent(f"git did not answer in {limit} s: try again") from None
    except subprocess.CalledProcessError:
        raise GitSilent(f"git fails in {folder}: see what `git status` says there") from None
    except OSError as err:
        raise GitSilent(f"git does not start ({err.strerror}): this call needs it") from None


def roots_of(root):
    return {fold(os.path.normpath(str(root))), fold(os.path.realpath(str(root)))}


def key_name(name):
    return any(fnmatch.fnmatchcase(name, pattern) for pattern in KEY_NAMES)


def path_parts(form):
    """The folder and file names of an absolute path; the `private` of a macOS system path (/private/var ...) is not a name."""
    parts = [p for p in form.split(os.sep) if p]
    if len(parts) > 1 and parts[0] == "private" and parts[1] in MACOS_SYSTEM and form.startswith(os.sep):
        parts = parts[1:]
    return parts


def refusal(form, roots, write):
    """Why the absolute, normalised, folded path `form` is refused, or None. The protected folder names count wherever they
    appear, so another checkout or worktree of this project is as protected as this one."""
    for cfg in config_dirs():
        if form == cfg or form.startswith(cfg + os.sep):
            return STORE_WHY
    if key_name(os.path.basename(form)):
        return "identity and key files are for a person"
    parts = path_parts(form)
    if DENIED_DIRS & set(parts):
        return "unlocked, private and original data are for a person"
    if write and SEALED_DIR in parts:
        return "sealed bundles change only through the seal commands, run by a person"
    inside = [base for base in roots if form.startswith(base + os.sep)]
    if inside:  # only the deepest checkout root counts: a worktree under <main>/.claude/worktrees is its own project
        base = max(inside, key=len)
        rel = tuple(form[len(base) + 1:].split(os.sep))
        if any(key_name(p) for p in rel):
            return "identity and key files are for a person"
        if write and any(rel[:len(own)] == tuple(fold(n) for n in own) for own in SELF_PROTECTED):
            return SELF_WHY
    return None


UNSET_VARIABLE = re.compile(r"\$(?:[A-Za-z_]|\{)")  # what expandvars leaves behind; a `$` in a file name (price$5) is not one


def check_path(raw, cwd, write, root):
    """Refusal text for one path as the tool names it, or None. Every spelling is checked: as written, with `$VAR` and `~`
    expanded, lexically normalised (`..` folded) and symlink-resolved (the target of a link into private data is private)."""
    if not raw or "\0" in raw or "`" in raw:
        return "the path is empty or malformed"
    expanded = os.path.expandvars(raw)
    if UNSET_VARIABLE.search(expanded):
        return "the path holds a variable that is not set"
    full = [os.path.join(cwd, os.path.expanduser(spelling)) for spelling in {raw, expanded}]
    forms, roots = {form for name in full for form in (os.path.normpath(name), os.path.realpath(name))}, roots_of(root)
    if write:  # the guard and settings of another worktree of this project are as protected as this one's
        try:
            roots |= {fold(p) for p in checkouts(root)}
        except GitSilent:  # a path that is in no other checkout is judged without it
            for form in forms:
                top = next((top for top in (form, *map(str, Path(form).parents)) if os.path.lexists(os.path.join(top, ".git"))), None)
                if top and fold(top) not in roots:
                    raise
    return next(filter(None, (refusal(fold(form), roots, write) for form in forms)), None)


def specific(part):
    """Whether a glob part aims at a name rather than at nearly anything: it starts with a literal character or holds a literal
    run of 3 or more (`p*`, `?rivate`, `[p]rivate`, `*vate`; not `*e*`, `?*`, `[a-z]*`, which routine searches use)."""
    plain = re.sub(r"\[[^\]]*\]", "?", part)
    return plain[:1] not in ("*", "?", "[", "{") or any(len(run) >= 3 for run in re.split(r"[*?\[\]{}]", plain))


def check_pattern(text):
    """A glob or search pattern is not a path: refuse one whose parts name a denied folder, key file or the config dir."""
    flat = fold(text).replace("\\", "/")
    flat = MACOS_PRIVATE.sub("/", flat)
    if CONFIG_WORD.search(flat):
        return STORE_WHY
    for part in re.split(r"[/{},]", flat):
        if part.strip("*") and specific(part) and any(fnmatch.fnmatchcase(name, part) for name in DENIED_DIRS):
            return "unlocked, private and original data are for a person"
        if key_name(part):
            return "identity and key files are for a person"
    return None


GLOB_CHARS = re.compile(r"[*?\[{]")


@functools.cache  # one listing per event: decide() clears it, and a long patch asks for every file
def checkouts(root):
    """This checkout and its other git worktrees (no repository leaves just this one)."""
    found = {os.path.normpath(str(root)), os.path.realpath(str(root))}
    for line in git_says(root, "worktree", "list", "--porcelain").splitlines():
        if line.startswith("worktree "):
            found |= {os.path.normpath(line[9:]), os.path.realpath(line[9:])}
    return found


def protected_dirs(checkout):
    """The protected folders that exist directly in a checkout: private/, originals/ and <units_dir>/*/unlocked."""
    found = [os.path.join(checkout, name) for name in ("private", "originals")]
    found += glob.glob(os.path.join(glob.escape(checkout), "*", "*", "unlocked"))
    return [p for p in found if os.path.isdir(p)]


def check_search_dir(raw, cwd, root):
    """Refusal text for a directory a search starts in, or None. A folder inside this project is searched as usual. Any other
    folder is refused when it holds a protected folder directly (another checkout, a clone) or is above one (the parent of a
    worktree, the home folder over this project)."""
    expanded = os.path.expandvars(raw)
    if UNSET_VARIABLE.search(expanded) or "\0" in raw or "`" in raw:
        return "the path is empty or malformed"
    own, known = roots_of(root), None
    for spelling in {raw, expanded}:
        full = os.path.join(cwd, os.path.expanduser(spelling))
        for form in {os.path.normpath(full), os.path.realpath(full)}:
            folded = fold(form)
            if any(folded == base or folded.startswith(base + os.sep) for base in own):
                continue
            known = known if known is not None else [fold(p) for checkout in checkouts(root) for p in protected_dirs(checkout)]
            above = folded.rstrip(os.sep) + os.sep
            if protected_dirs(form) or any(p.startswith(above) for p in known):
                return "a search there would reach unlocked, private or original data, which is for a person"
    return None


def pattern_start(pattern):
    """The folder a glob starts in: its leading components up to the first one with a wildcard."""
    parts = pattern.replace("\\", "/").split("/")
    keep = []
    for part in parts:
        if GLOB_CHARS.search(part):
            break
        keep.append(part)
    if keep == parts and len(keep) > 1:
        keep = keep[:-1]  # a glob that names one file: its folder
    return "/".join(keep) or ("/" if pattern.startswith("/") else ".")


# Bash: a coarse check on the command text. It never parses the shell, so quoting, variables, globs and interpreters
# defeat it; it catches the plain commands an agent writes by habit.
NAME = "|".join(sorted(DENIED_DIRS))
TOKEN = re.compile(r"""'[^']*'|"[^"]*"|[^\s;|&<>()]+""")
TEMPORARY = re.compile(r"(?:/private)?(?:/var)?/(?:tmp/[^/]+|var/folders)/")  # a copy of a project may lie there
SYSTEM_PATH = re.compile(r"/(?:tmp|var|usr|opt|etc|private/(?:var|tmp|etc))(?:/|$)")  # not this project's folders
NOT_PLAIN = re.compile(r"[{}*?\[$~`\\'\"]")  # a word with one of these may name anything, whatever it starts with
SEGMENT_END = re.compile(r";|&&|\|\||(?<!>)\||\n|(?<![>&])&(?![>&])")  # ; && || | newline and a lone &
CD_WORD = re.compile(rf"\b(?:cd|pushd)\s+['\"](?:\./)?(?:{NAME})\b", re.I)
KEY_WORD = re.compile(r"(?<![\w-])identity[-._]|/identity|[\w-]\.(?:key|pem)(?![\w-])", re.I)
CONFIG_WORD = re.compile(rf"\.config/(?:foundation|{re.escape(PROJECT)})\b|{re.escape(CONFIG_ENV)}", re.I)
COMMANDS = re.compile(
    r"(?<![\w-])g?make(?![\w-])(?:(?!(?<![\w-])g?make(?![\w-]))[^;&|\n])*?(?<=[\s'\"])"  # up to the next `make`: linear on a long line
    r"(?:seal|reseal|unlock|lock|approve|approve-trust|add-yubikey|add-keys|recovery-key|remove-key)"
    r"(?![\w=.-])"
    r"|-m\s*tools\.foundation\b|tools/foundation/__main__",
    re.I,
)
COPIER = re.compile(  # skips the downgrade check
    r"(?<![\w-])copier(?![\w-])(?:(?!(?<![\w-])copier(?![\w-]))[^;&|\n])*?(?<=\s)(?:update|copy|recopy)(?![\w-])", re.I)
# git, its options (some take a value: -C dir, -c k=v), then the command. A value that is `git` or ends in `/git` is left to the match that
# starts there, so a long line is read once.
GIT = r"git\s+(?:-\S+\s+(?:(?!(?:\S*/)?git\s)[^-\s;&|]\S*\s+)?)*"
SEALED_WORD = re.compile(r"(?<![\w.-])sealed/|/sealed(?![\w.-])|\*[\w.-]*\.(?:age|recipients|sealed-to)(?![\w.-])", re.I)
SELF_WORD = re.compile(  # also bare: `cp x .claude`
    r"(?<![\w.-])\.(?:claude|codex|githooks)(?![\w.-])|(?<![\w-])(?:guard|seal|scan|history|drift|launch)\.py(?![\w-])"
    r"|(?<![\w.-])(?:foundation\.mk|GNUmakefile|policy\.toml)(?![\w.-])"
    r"|(?<![\w.-])\.git/+(?:config|hooks|info/+scan-words)(?![\w-])"
    r"|(?<![\w.-])tools/foundation(?![\w.-])"  # the engine folder
    r"|(?<![\w-])(?<!\w/)tools/?(?![\w./*?\[{-])", re.I)  # and its parent (`git rm -r tools`), not tools/report.py or fix/tools
MEASURED = re.compile(r"^(\s*(?:\S*python3?\s+-m\s+)?(?:\S*/)?pytest\s(?:.*\s)?)--cov[= ]tools(?=\s|$)", re.S)  # only reads that folder
TO_NEXT_CD = r"(?:(?!(?<![\w.-])(?:cd|pushd)\s)[^;&|\n])*"  # linear on a long line
SELF_DIR = re.compile(  # later words are relative to it
    rf"(?<![\w.-])(?:cd|pushd)\s{TO_NEXT_CD}(?:\.claude|\.codex|\.githooks|tools/foundation|\.git/+hooks)", re.I)
# After a `cd` to one of these folders, or below it, a shorter name reaches what is protected
SELF_ABOVE = re.compile(r"(?<![\w.-])(?:cd|pushd)\s+(?:-\S+\s+)*['\"]?(?:[^\s;&|'\"]*/)?(tools|\.git)(?![\w.-])", re.I)
SHORTER = {above: re.compile(rf"(?<![\w./-])(?:\.{{1,2}}/+)*(?={names}(?![\w.-]))", re.I)
           for above, names in (("tools", "foundation"), (".git", "(?:config|hooks)"))}
SELF_RUN = re.compile(r"^\s*python3?\s+(?:-[ISP]\s+)*\S*guard\.py(?![\w-])", re.I)  # running the guard on an event reads it
SELF_WRITING = re.compile(
    r"(?<![\w.-])(?:tee|cp|mv|rm|rmdir|dd|ln|touch|install|truncate|chmod|chown|shred|unlink|rsync|patch|perl|awk|python3?|curl|wget|node|tar|unzip|sponge)(?![\w.-])|(?<!\S)-delete(?!\S)"
    rf"|(?<![\w.-]){GIT}(?:checkout|restore|reset|clean|apply|rm|mv|switch)(?![\w.-])|--output|--in-place"
    r"|(?<![\w.-])sed(?![\w.-])(?:(?!(?<![\w.-])sed\s)[^;&|\n])*\s-[A-Za-z]*i",  # up to the next `sed`: linear on a long line
    re.I,
)
WRITING = re.compile(  # beside a sealed file: also a name that is part of a longer one (`python3.11`)
    rf"{SELF_WRITING.pattern}|(?<![\d&])>|\b{GIT}(?:checkout|restore|reset|clean|apply|rm|mv|switch)\b"
    r"|\b(?:tee|cp|mv|rm|rmdir|sed|dd|ln|touch|install|truncate|chmod|shred|unlink|rsync|perl|awk|python3?)\b", re.I)


SED_WRITES = re.compile(  # the command `w file` of sed, and the same after `s/a/b/`
    r"(?:(?:^|[\s;'\"{])w\s*['\"]?\S*|[^\w\s.-][gpiIme0-9]*w(?:\s+\S*)?)"
    r"(?:\.claude|\.githooks|(?:guard|seal|scan|history|drift|launch)\.py|foundation\.mk|GNUmakefile|policy\.toml|tools/foundation)")


def plain_system_path(word):
    """Whether the word is a path under /tmp, /var, /usr, /opt, /etc or a macOS system folder that no `..`, brace, glob,
    variable or `~` can bend elsewhere, and in no `private` of a copy in a temporary folder."""
    path = os.path.normpath(word)
    return (word.startswith("/") and not NOT_PLAIN.search(word) and ".." not in word.split("/") and bool(SYSTEM_PATH.match(path))
            and not (TEMPORARY.match(path) and DENIED_DIRS & {part.casefold() for part in TEMPORARY.sub("", path, count=1).split("/")}))


def names_denied_folder(text):
    """Whether a word of the command is a path, or a bare unquoted word, that has a denied folder as one of its parts."""
    for token in TOKEN.findall(text):
        word = token.strip("'\"")
        if token[0] in "'\"" and "/" not in word:
            continue  # a quoted word without a slash is a pattern or prose, not a path
        if plain_system_path(word):
            continue  # /tmp/x/private/y, /private/var/folders/...
        if "{" not in word and ".." not in word:
            # one with a glob or a variable, or behind `-d` or `TMPDIR=`
            word = MACOS_PRIVATE.sub("/", re.sub(r"^(?:-\w|--[\w-]+=|[A-Za-z_]\w*=)(?=/)", "", word))
        word = re.sub(r"^-[Cdt](?=\w)", "", word)  # `tar -Cprivate`, `patch -dprivate`
        if DENIED_DIRS & {part.casefold() for part in re.split(r"[/\\=,:{}\s()$`]", word)}:
            return True
    return False


PUBLISHED = re.compile(  # in prose `private` and `public/private` are plain words, and `item.key` is code
    rf"(?<![\w-])(?:{NAME})/|(?<![\s'\"(]public)(?<![\s'\"(]locked)/(?:{NAME})(?![\w-])|(?<![\w-])identity[-._]\w|/identity"
    r"|(?<![\w-])(?!(?<!/)(?:item|entry|event|node|row|self)\.key)[\w-]+\.(?:key|pem)(?![\w-])", re.I)
LAYOUT = re.compile(r"(?<![\w./~-])unlocked/(?:human|inventory)/?(?!\.?[\w/*?-])")  # what every unit has, and no unit or file is named


def names_data(text):
    """Whether a text for GitHub names a denied folder as a folder, a key or identity file or the config folder."""
    return bool(CONFIG_WORD.search(text) or PUBLISHED.search(LAYOUT.sub("", text)))


ENGINE_NAMES = ("tools", "tools/foundation", "tools/foundation/guard.py")
PROTECTED_NAMES = (*ENGINE_NAMES, ".claude/settings.json", ".githooks/pre-commit", "policy.toml", "foundation.mk", "GNUmakefile")


def reaches_engine(word, restoring=False):
    """Whether a path or pathspec word covers tools/foundation: `.`, `:/`, a glob that matches it (`t*/foundation`). In a restore any
    pattern counts that can match a protected file, also one that matches nearly everything (`**`, `?*`, `[a-z]*`)."""
    if re.match(r":(?:/*[!^]|\([^)]*exclude)", word):
        return True  # alone, `:!docs` means everything but docs
    word = os.path.normpath(re.sub(r"^:(?:\([^)]*\)|/*:?)", "", word))  # `:`, `:/:`, `.//` and `docs/..` are the whole tree too
    if word in (".", "*"):
        return True
    if restoring and len(word) > 1000:
        return True  # longer than the path of any file here, and slow to read as a pattern
    if restoring:  # read broadly: `[...]` is any character, and `\t` a t
        word = re.sub(r"\[[!^]?\]?(?:\[:\w+:\]|[^\]])*\]", "?", word.replace("\\", "")).casefold()
        return bool(re.search(r"[*?]", word)) and any(fnmatch.fnmatchcase(name.casefold(), word) for name in PROTECTED_NAMES)
    if not re.search(r"[*?\[{]", word) or not re.search(r"[A-Za-z]", re.sub(r"\[[^\]]*\]|\{[^}]*\}", "", word)):
        return False
    return any(fnmatch.fnmatchcase(name, word) for name in ENGINE_NAMES)


def shell_words(segment):
    """The words of a segment, read with shell quoting, in up to three ways: `(` and `)` apart from them, as part of them, and with each
    unquoted-looking `$(...)` as one word, so that `git -C $(pwd) checkout` hides nothing. One that does not parse has none: it is left to
    the text patterns."""
    short = segment
    for _ in range(4):  # nested ones from the inside out
        short = re.sub(r"\$\([^()]*\)|`[^`]*`", "x", short)
    readings = []
    ways = {(segment, "()"), (segment, ""), (short, "")} if re.search(r"[()`]", segment) else {(segment, "")}
    for text, apart in ways:
        lexer = shlex.shlex(text, posix=True, punctuation_chars=apart)
        lexer.whitespace_split, lexer.commenters = True, ""
        try:
            readings.append(list(lexer))
        except ValueError:
            continue
    return readings


def git_calls(words):
    """(command, its arguments) of every `git` in the words of a segment: `git -C 'my dir' commit -n`."""
    for at, word in enumerate(words):
        if word.rsplit("/", 1)[-1] == "git":
            i = at + 1
            while i < len(words) and words[i].startswith("-"):
                i += 2 if words[i] in GIT_OPTION_VALUE else 1
            if i < len(words):
                yield words[i], words[i + 1:]


def restores_engine(segment):
    """Whether a segment writes a pattern that reaches the engine, or restores the whole tree from another revision
    (`git checkout <rev> .`, `git restore --source=<rev> .`): either brings back an older guard."""
    for words in shell_words(segment):
        reaching = {w for w in words if reaches_engine(w, restoring=True)}  # looked up once: a long line may hold many `git`
        for command, args in git_calls(words) if reaching else ():
            if command not in ("rm", "mv", "clean", "restore", "checkout"):
                continue
            end = args.index("--") if "--" in args else len(args)
            paths, named = args[end + 1:], [w for w in args[:end] if not w.startswith("-") or w == "-"]
            if command in ("rm", "mv", "clean") or (command == "restore" and any(re.match(r"-[A-Za-z]*s|--so", w) for w in args)):
                paths = paths or named
            elif command == "checkout" and named:
                paths = paths or named[1:]  # the first is the revision, or the one path of a plain `git checkout .`
            else:
                continue
            if not reaching.isdisjoint(paths):
                return True
    return False


def glob_names_engine(segment):
    return any(re.search(r"[*?\[{]", w) and "$" not in w and reaches_engine(w) and w not in ("*", "./*")
               for words in shell_words(segment) for w in words)


def writes_self(text, inside=False):
    """The part of a command that writes to the guard or `.claude/`, or None: a redirect into it, or a writing command in a segment that
    names it (or that follows a `cd` into it, or runs `inside` it). Reading it is fine: cat, sed -n, git diff, running the guard on an
    event."""
    in_venv, above = False, ""
    text = without_left_out_venv(text)
    for segment in SEGMENT_END.split(text):
        if above:
            segment = SHORTER[above].sub(f"{above}/", segment)
        above = found[1].lower() if (found := SELF_ABOVE.search(segment)) else above
        inside = inside or bool(SELF_DIR.search(segment))
        in_venv = in_venv or bool(VENV_DIR.search(segment))
        named = inside or bool(SELF_WORD.search(MEASURED.sub(r"\1", segment)))
        for target in re.findall(r">+\|?\s*(\S+)", segment):
            if SELF_WORD.search(target) or ((inside or in_venv) and not target.startswith("&") and target != "/dev/null"):
                return segment
        if named and SELF_WRITING.search(SELF_RUN.sub("", segment)):
            return segment
        if VENV_REDIRECT.search(segment) or ((in_venv or VENV_WORD.search(segment)) and FILE_COMMAND.search(segment)):
            return segment
        if restores_engine(segment) or (SELF_WRITING.search(segment) and glob_names_engine(segment)):
            return segment
    return text if re.search(r"(?<![\w.-])sed(?![\w.-])", text) and SED_WRITES.search(text) else None


def without_left_out_venv(text):
    """A command without the words by which `find`, rsync or tar leaves .venv out, and without a pytest expression, which may
    hold the word `touch`. In any other form such a word may pick .venv: `find . -path ./.venv -prune -exec`, `-not -path ... -o -exec`."""
    if ".venv" not in text:
        return text
    text = PYTEST_K.sub(r"\1x", FIND_PAST_VENV.sub(find_past_venv, text))
    return RSYNC_OR_TAR.sub(lambda found: found[0] if TAKES_AWAY.search(found[0]) else EXCLUDES_VENV.sub("", found[0]), text)


FIND_TESTS = r"(?:-(?:i?name|type|maxdepth|mindepth|size|mtime|newer)\s+[^\s();&|$`]+\s+)*"
FIND_PAST_VENV = re.compile(  # one find from the top that only runs sed or deletes, with no `-o` or bracket that turns the words around
    rf"((?<![\w./-])find\s+\./?\s+{FIND_TESTS})(?:(?:-not|!)\s+-path\s+([\"'])\./\.venv/\*\2|(?P<prune>-path\s+([\"']?)\./\.venv\4\s+-prune\s+-o))\s+"
    rf"(?=(?P<tests>{FIND_TESTS})(?:-exec\s+g?sed\s(?:(?!\{{\}}|-exec)[^;&|\n])*\{{\}}\s+(?:\+|\\;)"
    r"|(?P<deletes>-delete|-exec\s+rm\s+(?:-[rf]+\s+)?\{\}\s+(?:\+|\\;)))\s*(?:$|[;&|\n]))")


def find_past_venv(found):
    """What is left of such a find. One that deletes has to say by which name (`check_clears` judges what that takes), and `-delete` goes
    into a folder that `-prune` leaves out."""
    named = re.search(r"-i?name\s", found[1] + found["tests"]) and not found["prune"]
    return found[1] if named or not found["deletes"] else found[0]


RSYNC_OR_TAR = re.compile(r"(?<![\w.-])(?:rsync|g?tar)(?=\s)[^;&|\n]*")
TAKES_AWAY = re.compile(r"\s--(?:delete-e|rem)")  # rsync deletes what it excludes, tar what it packed; it takes a short form too
EXCLUDES_VENV = re.compile(r"\s--exclude[= ]([\"']?)(?:\./)?\.venv/?\1(?=\s|$)")
PYTEST_K = re.compile(r"((?<![\w.-])pytest\s(?:(?!pytest\s)[^;&|\n\"'$`<>])*?(?<=\s)-k\s+)([\"'])[\w ()]*\2(?=\s|$)")


# A file command beside the name .venv, or a redirect into it. Running what is in it (python, ruff, pip) stays allowed, and so
# does `venv --clear .venv`. Two searches, not one pattern: linear on a long line.
VENV_WORD = re.compile(r"(?:(?<![\w.-])|(?<=\s-o))\.venv(?![\w.-])", re.I)
VENV_DIR = re.compile(rf"(?<![\w.-])(?:cd|pushd)\s{TO_NEXT_CD}(?<![\w.-])\.venv(?![\w.-])", re.I)
# Where a word is the command: the start, after a bracket, `!` or a `-c` quote, and behind assignments and wrappers. `*+`: a wrapper is read
# in one way only, since each of a long line of `timeout -k env` has two. A Python before 3.11 does not know it, but never gets here.
AS_COMMAND = (r"(?:^|[({`!]|(?<![\w-])-[a-z]{0,3}c\s+[\"']"
              r"|(?<![\w-])(?=(?:sudo|env|command|then|do|-exec|-execdir|xargs)\s))\s*(?:(?:\w+=\S*|sudo(?:\s+-\S+)*|env|command|time|timeout(?:\s+-\S+)*\s+\S+"
              r"|nice|nohup|if|then|do|else|while|!|-exec(?:dir)?|xargs(?:\s+-\S+(?:\s+(?:\d+|\{\}))?)*)\s+)*+(?:[\w./-]{0,200}/)?")
FILE_COMMAND = re.compile(
    r"(?:(?<![\w./=-])|(?<=bin/))(?:tee|cp|mv|rm|ln|dd|touch|truncate|chmod|rsync|unlink|tar|unzip|curl|wget)(?=[\s<>]|$)"
    # words that are also everyday arguments (`pytest -k patch`): only as the command
    rf"|{AS_COMMAND}g?(?:patch|shred|sponge|rmdir|install)(?=[\s<>\"']|$)"  # `install` too: not `pip install`
    r"|(?:^\s*|[\[(]\s*|-[a-z]{0,3}c\s+)[\"'](?:cp|mv|rm|ln|dd|tee|touch|truncate|chmod|unlink)[\"']"  # a quoted command word
    r"|(?<!\S)-delete(?!\S)"  # find
    r"|(?<![\w.-])g?sed(?=\s)(?:(?!(?<![\w.-])g?sed\s)[^;&|\n])*?\s(?:-[A-Za-z]*i|--in-place)", re.I)
VENV_REDIRECT = re.compile(r">+\|?\s*[^\s;&|<>]*(?<![\w.-])\.venv/", re.I)
AGE_DECRYPT = re.compile(r"(?<![\w.-])r?age(?=\s)(?:(?!(?<![\w.-])r?age\s)[^;&|\n])*?(?:\s--decrypt|\s-[A-Za-z]*d[A-Za-z]*)(?![\w-])", re.I)
SKIP_HOOKS = re.compile(
    rf"(?<![\w-])--no-v(?!erb)[a-z]*(?![\w-])|(?<![\w.-]){GIT}commit(?=\s)[^;&|\n]*\s-[A-Za-z]*n[A-Za-z]*(?![\w-])"
    r"|core\.hookspath|GIT_CONFIG_(?:COUNT|PARAMETERS|KEY|VALUE)",
    re.I,
)
SHOWS_HOOKS = re.compile(r"(?<![\w.-])git config (?:--(?:local|global) )?--get core\.hooksPath(?=[ \t]*(?:$|[;&|)\n]|2>))", re.I)
GIT_ALIAS = re.compile(  # an alias can hide `commit -n`
    r"(?<![\w.-])git(?![\w-])(?:(?!(?<![\w.-])git(?![\w-])).)*(?<![\w-])alias\.[\w-]", re.I | re.S)
GIT_OPTION_VALUE = {"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--exec-path", "--super-prefix", "--config-env"}


def git_skips_hooks(segment):
    """Whether a segment runs `git commit` with -n (also `-sn`)."""
    for words in shell_words(segment):
        skipping = {w for w in words if re.fullmatch(r"-[A-Za-z]*n[A-Za-z]*", w) or w.startswith("--no-v")}
        for command, args in git_calls(words) if skipping else ():
            if command == "commit" and not skipping.isdisjoint(args[:args.index("--")] if "--" in args else args):
                return True
    return False


HEREDOC_HINT = ("; if only the text of a heredoc names it, write that file in a call of its own with the Write tool "
                "(a text for GitHub leaves it out)")


# --- plain commands ----------------------------------------------------------------------------------------------------
# A command is plain when all of it is understood here: words that are bare or quoted, with nothing for the shell to expand but a glob
# inside a word, separators and simple redirects. Only a plain command is read more leniently than it is written:
# - a worktree Claude Code made and a checker that only reads are taken for what they are (`spelled_out`);
# - when it is also made only of the programs and options listed here, nothing in it runs or opens a commit message, a search pattern or the
#   body of a heredoc, so each of these is left out (`carried`).
# Any other command is checked exactly as it is written.
TMP_FILE = r"(?:/tmp/[\w-][\w.-]*)"  # directly in /tmp, so no file of a project
BARE = r"(?:~(?=/)|[\w./:@%+,^-])[\w./:=@%+,^~*?-]*+"
ATOM = re.compile(rf"""[ \t]++ | (?P<end>&&|\|\||[;|\n])
  | [0-9]?>&[0-9](?=[\s;|]|$) | [0-9]?>>?\ ?/dev/null(?=[\s;|]|$)
  | (?P<aside>[0-9]?>>?\ ?{TMP_FILE})(?=[\s;|]|$)
  | (?P<into>>>?\ ?{BARE})(?=[\s;|]|$)
  | <<\ ?'(?P<tag>\w+)'(?P<file>(?:\ *>>?\ ?{BARE})?)\ *(?P<body>\n(?:(?!(?P=tag)(?:\n|$)).*\n)*+)(?P=tag)(?=\n|$)
  | (?P<word>"\$\(cat\ <<'(?P<mark>\w+)'\n(?P<text>(?:(?!(?P=mark)\n).*\n)*+)(?P=mark)\n[ \t]*\)"
    |(?:'[^']*+'|"[^"$`\\]*+"|{BARE})++)(?=[\s;|&]|$)
""", re.X)

NONE = r"(?!)"
GREP = (r"--exclude(?:-dir)?", r"-[ABCm]|--include",
        r"-[abchilnoqrsvwxzEFGHILPRTU]+|-[ABCm]?[0-9]+|--(?:colou?r|line-number|ignore-case|cached|untracked)")
GIT_FLAG = r"--(?:signoff|amend|no-edit|all|quiet|verbose|allow-empty|oneline|stat|graph|decorate|patch|name-only|list)"
GH = (r"-[tb]|--title|--body|--notes", r"-[BHRlarF]|--(?:base|head|repo|label|assignee|reviewer|body-file|notes-file|milestone)",
      r"-d|--(?:draft|fill|squash|merge|rebase|delete-branch|approve|comment|request-changes|prerelease|latest)")
OPTIONS = {  # program: its options with a value that is text (or a folder to stay out of), with another value, without one
    "git commit": (r"-[asvq]*m|--message", r"-F|--file|--author|--date|--fixup", rf"-[asvq]+|{GIT_FLAG}"),
    "git tag": (r"-[as]*m|--message", r"-F|--file|--sort", rf"-[aslf]+|{GIT_FLAG}"),
    "git log": (r"--grep", r"-n|--format|--author|--since|--until", rf"-p|-[0-9]+|{GIT_FLAG}"),
    "git push": (NONE, NONE, r"-[uf]+|--(?:force-with-lease|set-upstream|tags|delete|dry-run)"),
    "git pull": (NONE, NONE, r"--(?:rebase|ff-only|prune)"), "git fetch": (NONE, NONE, r"--(?:prune|tags|all)"),
    "gh repo": (r"--visibility", r"-R|--repo", r"--accept-visibility-change-consequences"),
    "gh pr": GH, "gh issue": GH, "gh release": GH, "grep": GREP, "egrep": GREP, "fgrep": GREP, "git grep": (NONE, *GREP[1:]),
    "rg": (NONE, r"-[ABCmtTgrEMj]|--(?:type|glob|context|max-count|color)",
           r"-[chilnopqsuvwxFHILNPSU]+|-[ABCm]?[0-9]+|--(?:hidden|no-ignore|files-with-matches|line-number|ignore-case)"),
    "jq": (NONE, NONE, r"-[rcesnMS]+"), "ls": (r"--ignore", NONE, r"-(?:(?![ITw])\w)+|--color"),
    "find": (r"-not -(?:path|name)", r"-(?:path|name|iname|type|maxdepth|mindepth|newer|mtime|size)", r"-print0?|-o|-prune|-empty"),
    "which": (NONE, NONE, r"-a"), "type": (NONE, NONE, NONE), "command -v": (NONE, NONE, NONE),
    "git check-ignore": (NONE, NONE, r"-[vq]+"), "echo": (NONE, NONE, r"-.*"),
    "git clean": (r"-e|--exclude", NONE, r"-[ndfxq]+|--(?:force|dry-run|quiet)"),
}
FIRST_IS_TEXT = {"grep", "egrep", "fgrep", "git grep", "rg", "jq"}  # the pattern or the filter; of the next, every word is only a name
ONLY_NAMES = {"echo", "which", "type", "command -v", "git check-ignore"}
QUIET = re.compile(  # programs that run nothing they are given: their words stay, and are checked
    r"cd|cat|head|tail|wc|uniq|cut|printf|true|pwd|diff|test|mkdir|touch|sha256sum"
    r"|git (?:add|status|diff|show|switch|checkout|branch|stash|blame|rev-parse|ls-files|merge|restore|rm|mv|worktree)")
LISTED = re.compile(  # their options that read a list of files to open, or write a file
    r"(?:git )?[\w-]+ --(?:o|stdin|pathspec-f)|sha256sum -(?:-|\w*)c|wc --f")
RUNNER = re.compile(  # programs that run code of the project, but no text of this command, unless a file or a pipe brings it
    r"make(?: [\w./][\w=./-]*)*|(?:source|\.) \S+/activate|(?:\S*/)?python3?(?: -[IP])* (?:-m [\w.]+|[\w./][\w./-]*\.py)(?: .*)?", re.S)
HOOKED = re.compile(r"git (?:-C .*? )?(?:commit|push|merge|pull)\b", re.S)  # these run the hooks, and so the project's own tools
OUTSIDE = re.compile(TMP_FILE)  # any other file may be such a tool, or may be read by one
PAGE = re.compile(r".*\.(?:md|txt|rst)", re.S)  # any other file that a heredoc fills may be run later
MESSAGE_FILE = re.compile(  # but for a message or a text for GitHub that is read here
    rf"(?:git (?:-C \S+ )?(?:commit|tag)|gh) (?:.* )?(?:-F|--(?:file|body-file|notes-file))[ =]({TMP_FILE})(?= |$)", re.S)
GH_FILE = re.compile(r"gh (?:.* )?(?:-F|--(?:body|notes)-file)[ =]", re.S)
READER = re.compile(  # commands with a name that can write, which here only read their arguments
    r"(?:\S*/)?python3?(?: -[IP])* (?:-m (?:ruff check|mypy|compileall)(?: (?:-q|[\w./][\w./-]*))*"
    r"|tools/foundation/launch\.py tools\.(?:foundation check|(?!(?i:foundation))\w+ (?:check|report)))"
    r"|cp(?: -[ap]+)? [\w./][\w./-]* /tmp/[\w-]+\.(?:py|toml|json|mk|md|txt|bak)"
    r"|git (?:restore|checkout --) tools/foundation(?:/[\w./-]*)?")  # undoes an edit, as `git restore .` does
PYTEST = re.compile(r"(?:(?:\S*/)?python3?(?: -[IP])* -m |(?:\S*/)?)pytest (?!.*(?<= )-- ).*", re.S)
NESTED = re.compile(rf"(?:~/|/)?(?:(?!(?:{NAME})/)[\w.-]+/)*\.claude/(?:worktrees|projects)/[\w-][\w.-]*(?=(?:/[^*?]*)?$)", re.I)
IN_GIT = re.compile(r"(?!--exclude-dir=\.git$)(?:^|.*[/=])\.git(?:/(?!\*)|$)", re.I | re.S)  # its files hold messages and settings
SETS_UP = re.compile(r"(?:^|[ >/])(?:\.(?:\.|git)(?:/|$)|(?:\.git)?config$)", re.I)  # a redirect out of the folder or into such settings

COPIES = re.compile(  # with one of these words, such a file may replace a shared one or be lost, unless `cp` copies below a worktree
    r"(?!cp(?: -[apr]+)? [\w./][\w./-]* [\w./-]*\.claude/worktrees/[\w-]+/\.?\w[\w./-]*$)"
    r"(?!(?:unzip -l|git(?: -C \S+)? apply --check) [\w./][\w./-]*$)"  # these two only read
    rf"(?:.*\s)?(?:\S*/)?(?:cp|mv|ln|rsync|(?<!make )install|tar|unzip|tee|dd|patch|{GIT}apply|rm(?=.*\.claude/))(?!\S)", re.S)
LOSES = re.compile(r"(?=.*\.claude/projects/).*?(?<![\w-])(?:rm|truncate|unlink|shred)(?!\S)", re.S)


def plain_commands(command):
    """The commands of a plain command as [(separator before, words as (written, value), redirects, files written, text of its heredocs)],
    or None. A redirect to a file directly in /tmp is only among the files."""
    found, words, into, saved, body, before, at = [], [], [], [], "", "", 0
    while at < len(command):
        atom = ATOM.match(command, at)
        if not atom:
            return None
        if atom["mark"] and ")" in atom["text"] and re.search(r'[`$"\\]', atom["text"]):
            return None  # the bash of a Mac (3.2) may end `$(` at a bracket in the text, and run what follows
        if atom["word"]:
            words.append((atom["word"], re.sub(r"'([^']*)'|\"([^\"]*)\"", lambda m: m[1] or m[2] or "", atom["word"])))
        elif atom["into"] or atom["aside"] or atom["tag"]:
            into.append(atom["into"] or atom["file"] or "")
            body += atom["body"] or ""
            target = (atom["into"] or atom["aside"] or atom["file"]).split(">")[-1].strip()
            saved += [target] if target else []
        elif atom["end"] and (words or into or atom["end"] != "\n"):  # a line may go on after `|` or `&&`
            found.append((before, words, into, saved, body))
            words, into, saved, body, before = [], [], [], "", atom["end"]
        at = atom.end()
    return [*found, (before, words, into, saved, body)]


def spelled_out(words, copies):
    """The words as written, but for a worktree and the name of a program that only reads."""
    line = " ".join(value for _, value in words)
    if READER.fullmatch(line):
        words = [("read", "read"), *words[1:]]
    if PYTEST.fullmatch(line):  # the words that pick tests by their names
        words = [("x", "x") if before[1] == "-k" else word for before, word in zip([("", ""), *words], words, strict=False)]
    if copies:
        return [raw for raw, _ in words]
    return [NESTED.sub(".", raw) if len(raw) < 1000 and NESTED.match(raw) else raw for raw, _ in words]  # a longer word is no path


def carried(words, texts):
    """`texts` (a command's words, to be checked) with TEXT for what the command only carries. None: a program or option not listed."""
    values = [value for _, value in words]
    skip = 2 if values[:2] == ["git", "-C"] else 0
    name = " ".join([values[0], *values[skip + 1:skip + 2]])
    skip += 2
    if name not in OPTIONS and not QUIET.fullmatch(name):
        name, skip = values[0], 1
    if name not in OPTIONS:
        return texts if QUIET.fullmatch(name) and not any(LISTED.match(f"{name} {value}") for value in values) else None
    text, valued, flags = OPTIONS[name]
    out, first, options, at, last = texts[:skip], name in FIRST_IS_TEXT, True, skip, 0
    while at < len(words):
        value, raw = values[at], texts[at]
        at += 1
        if options and value == "-not" and at < len(words):
            value, raw, at = f"-not {values[at]}", f"-not {texts[at]}", at + 1
        option, given, _ = value.partition("=")
        if options and value == "--":
            options = False
            out.append(raw)
        elif not options or not value.startswith("-") or value == "-":
            if value.startswith("$(") or first and name == "jq" and re.search(r"\b(?:import|include)\b", value):
                return None  # what `$(...)` gives may start with a dash; these two words of jq open a file
            last = at if first or name in ONLY_NAMES else last
            out.append("TEXT" if last == at else raw)
            first = False
        elif re.fullmatch(text, option) and (given or name != "ls"):  # on a Mac, `ls notes --ignore x` lists x
            whole = raw if given else " ".join([raw, *texts[at:at + 1]])
            shown = OPTIONS[name] is GH and names_data(whole)  # GitHub publishes it at once, and no scan reads it
            out.append(whole if shown else f"{option} TEXT")
            at += not given
            last = at
        elif re.fullmatch(valued, option):
            if not given and at < len(words) and values[at].startswith("-"):
                return None  # some programs take no value there
            out += [raw] if given else [raw, *texts[at:at + 1]]
            at += not given
        elif re.fullmatch(flags, option):
            out.append(raw)
        else:
            return None
    # a glob may stand for several words: up to the last text left out, nothing would be where it seems
    return None if any(re.search(r"[*?]", re.sub(r"'[^']*'|\"[^\"]*\"", "", raw)) for raw in texts[:last]) else out


def said(command):
    """What the checks read of a command: the command as it is written, or a plain one without what it only names or carries."""
    commands = plain_commands(command)
    if commands is None or any(any(".." in value.split("/") or IN_GIT.match(value) for _, value in words) or any(map(SETS_UP.search, into))
                               for _, words, into, _, _ in commands):
        return command
    plain = [" ".join(value for _, value in words) for _, words, _, _, _ in commands]
    copies = any(COPIES.match(line) and not READER.fullmatch(line) for line in plain) or LOSES.match(command)
    written = [spelled_out(words, copies) for _, words, _, _, _ in commands]
    messages = {found[1] for found in map(MESSAGE_FILE.match, plain) if found}
    lean, runs, saves, heredoc, planted, script = [], False, False, "", False, False
    for (before, words, _, saved, body), texts, line in zip(commands, written, plain, strict=True):
        less = carried(words, texts) if words else []
        if line.startswith("echo "):  # what it says is judged like a heredoc, where it could not stay in the command
            less = texts if less is None or check_text(line[5:]) is None else less
            body += f"{line[5:]}\n" if less is not texts else ""
        if less is None and before != "|" and not body and RUNNER.fullmatch(line):
            less, runs = texts, True
        elif saved or body:
            saves = True
        runs = runs or planted and bool(HOOKED.match(line))
        heredoc += body
        if heredoc:  # also `cat /tmp/x > tools/y` after it
            planted = planted or not all(map(OUTSIDE.fullmatch, saved))
            script = script or not all(PAGE.fullmatch(name) or name in messages for name in saved)
        lean.append(less)
    if (runs and saves or None in lean and (heredoc or "$(" in command)  # what the command holds could be run or opened
            or any(map(GH_FILE.match, plain)) and names_data(heredoc)):  # or published
        return command
    if None in lean or script:
        lean = written
    text = "".join(f"{before} {' '.join([*texts, *into])} " for (before, _, into, _, _), texts in zip(commands, lean, strict=True)).strip()
    return f"{text} <<'TEXT'\n{heredoc}TEXT" if script else text  # a file that may be run later: what is in it is checked too


QUOTED = re.compile(r"""  # a quote in a comment or in the body of a heredoc opens no quoted word
    \\. | (?<![^\s;&|(])\#[^\n]*
  | (?<!<)<<-?\ ?(?P<q>['"]?)(?P<mark>\w+)(?P=q)(?P<rest>(?:(?!<<)[^\n])*)\n(?:(?!\t*(?P=mark)(?:\n|$))[^\n]*\n)*+
  | (?P<message>(?<!\S)(?:-[A-Za-z]*[mtb]|--message|--title|--body|--grep)(?:=|\s+))?(?P<word>'[^']*'|"(?:\\.|[^"\\])*+")
""", re.S | re.X)


# A message given as `"$(cat <<'EOF' ...)"` is one word. The bash of a Mac (3.2) also reads the quotes and brackets in it, so it is taken
# for one only when these come in pairs and nothing else in it means something to a shell.
MESSAGE_DOC = re.compile(r"""\"\$\(cat\ <<'(\w+)'\n(?P<text>(?:(?!\1\n)[^`$'\\\n]*\n)*+)\1\n[ \t]*\)\"""", re.X)
PAIRED = re.compile(r"""(?: [^()"\#] | (?<=\S)\# | "[^"]*+" | \((?: [^()"\#] | (?<=\S)\# | "[^"]*+" )*+\) )*+""", re.X)


def without_quoted_ends(command):
    """The command with no `;`, `|` or `&` in a quoted word, for the checks split the text there (`sed -i 's|a|b|' policy.toml`). A message,
    the body of a heredoc and what a quoted word of several lines says are left out: read as one line, they would name too much."""
    def plainer(found):
        if found["mark"]:
            return f"<<{found['mark']}{without_quoted_ends(found['rest'])}\n"
        if found["message"]:
            return " "
        return found[0] if not found["word"] else "''" if "\n" in found[0] else re.sub(r"[;|&]", "%", found[0])
    return QUOTED.sub(plainer, MESSAGE_DOC.sub(lambda m: "''" if PAIRED.fullmatch(m["text"]) else m[0], command))


def stands_above(cwd, root):
    """The `cd` to `tools` or `.git` that a command does without, which runs in one or up to two folders below it."""
    return next((f"cd {above} && " for above, name in (("tools", "foundation"), (".git", "hooks")) for up in ("", "../", "../../")
                 if check_path(f"{up}{name}/x", cwd, True, root) == SELF_WHY), "")


def check_command(command, inside=None):
    """Refusal text for a shell command, or None: as it is written, and with no separator in a quoted word. `inside`: why nothing may be
    written in the folder where it runs."""
    return next(filter(None, (check_text(text, inside) for text in dict.fromkeys((command, without_quoted_ends(command))))), None)


SHELL = re.compile(r"(?:\S*/)?(?:(?:ba|z|da|k)?sh|(eval))")


def given_to_shells(command, depth=0):
    """What a command gives a shell to run: the text of `bash -lc '...'` and `eval '...'`, and what these give one in turn."""
    if depth > 5:
        raise ValueError("a shell in a shell in a shell ...")
    given = {}
    for segment in quoted_segments(command) if re.search(r"(?:sh|eval)\s", command) else ():
        for words in shell_words(segment):
            at = next((i for i, word in enumerate(words) if SHELL.fullmatch(word)), len(words))
            option = at if words[at:at + 1] == ["eval"] else next(
                (i for i in range(at, len(words)) if re.fullmatch(r"-[A-Za-z]*c[A-Za-z]*", words[i])), len(words))
            given |= dict.fromkeys(words[option + 1:option + 2])
    return [text for word in given for text in (word, *given_to_shells(word, depth + 1))]


def check_text(text, inside=None):
    if AGE_DECRYPT.search(text):
        return "decrypting is done by the unlock commands, run by a person (an agent never runs `age -d`)"
    if SKIP_HOOKS.search(SHOWS_HOOKS.sub("", text)) or GIT_ALIAS.search(text) or any(
            git_skips_hooks(seg) for seg in SEGMENT_END.split(text)):
        return ("the git hooks are not skipped or moved (--no-verify, git commit -n, core.hooksPath, a git alias): correct what the hook "
                "reports; `make install-git` sets the hooks, `git config --get core.hooksPath` shows them (a commit message that names one "
                "goes into a file, `git commit -F file`)")
    if COMMANDS.search(text):
        return ("sealing, unlocking and approving run in a person's terminal, not under an agent (a text that only names a step: "
                "the Write tool, `git commit -F file`)")
    if COPIER.search(text):
        return "an update of the shared files comes as a pull request from repo-foundation"
    if CONFIG_WORD.search(text):
        return f"{STORE_WHY} ({hint(text, DATA_HINTS)})"
    if KEY_WORD.search(text):
        return f"identity and key files are for a person ({hint(text, DATA_HINTS)})"
    if CD_WORD.search(text) or names_denied_folder(text):
        return f"the command names unlocked, private or original data, which is for a person ({hint(text, DATA_HINTS)})"
    if SEALED_WORD.search(text) and WRITING.search(re.sub(r"\d?>&\d", "", text)):
        return "sealed bundles change only through the seal commands, run by a person (to copy them: `make backup`; to read one: `cat`)"
    found = writes_self(text, bool(inside))
    return f"{inside or SELF_WHY}: {hint(found, SELF_HINTS)}" if found else None


# --- what a clean-up takes with it ------------------------------------------------------------------------------------
# `rm -rf units/a`, `git clean -fdx` or `git worktree remove` does not name what it destroys. So for a command that deletes, moves or resets
# files the disk is asked, not the text: is there something in the way that no commit holds, or that only a person changes?
REMOVES = r"(?:\S*/)?(?:rm|mv|shred|unlink|trash)"
CLEARS = re.compile(rf"{REMOVES}|(?:\S*/)?(?:find|rsync|sed|git|cd|pushd|popd|cp|scp|ditto|tar|zip|patch|[ef]?grep|rg)")
COPIES_FOLDERS = {  # the options with which it does
    "cp": r"-\w*[rRa]\w*|--recursive|--archive", "scp": r"-\w*r\w*", "rsync": r"-\w*[ra]\w*|--recursive|--archive", "ditto": r".*",
    "tar": r"-?\w*[cru]\w*|--(?:create|append|update)", "zip": r"-\w*r\w*|--recurse-paths"}
GREP_RUNS = r"-[A-Za-z]*[rR]\w*|--(?:dereference-)?recursive"
SEARCHES = {"grep": GREP_RUNS, "egrep": GREP_RUNS, "fgrep": GREP_RUNS, "rg": r"-[A-Za-z]*u|--no-ignore\S*"}  # rg skips what git ignores
COPIED, PATCHED, RESTORED, READ = {"copied"}, {"patched"}, {"restored"}, {"read"}  # in place of the states of files
PATCH_HEADER = re.compile(rb"^(diff --git|---|\+\+\+|rename to|copy to) (.+)", re.M)
RUNS_ANOTHER = {"sudo", "env", "time", "timeout", "nohup", "nice", "xargs", "command", "exec"}
SHELL_WORDS = {"do", "then", "else", "if", "while", "!", "{"}
FIND_REMOVES = re.compile(rf"(?:.* )?(?:-delete |-(?:exec|ok)\S* (?:{REMOVES}|\S*sh -c .*\brm) )", re.S)
ONLY_READS = re.compile(r"(?:\S*/)?(?:[ef]?grep|test|cat|echo|wc|head)")
HEREDOC_BODY = re.compile(r"(?<!sh )<<-?\s*(['\"]?)(\w+)\1(.*)\n(?:.*\n)*?\s*\2(?=\n|$)")
HERE, TOP = re.compile(r"\$\(pwd\)|\$PWD\b|\$\{PWD\}"), "$(git rev-parse --show-toplevel)"
VARIABLE = re.compile(r"""(?<![\w-])(\w+)(?: in ([^;\n`(]+)|=("[^"`(]*"|'[^']*'|[^\s;&|`("']+))""")  # set in the command itself
ONLY_HERE = ("--no-optional-locks", "status", "--porcelain", "-z", "--ignored=matching", "-uall", "--no-renames", "--",
             *(f":(glob,icase)**/{name}/**" for name in (*sorted(DENIED_DIRS), SEALED_DIR)))


def contains(folder, path):
    return fold(path + os.sep).startswith(fold(folder.rstrip(os.sep) + os.sep))


def checkout_of(path, known):
    return max((folder for folder in known if contains(folder, path)), key=len, default=None)


def only_here(checkout):
    """(state, file, the folder that protects it) of what a checkout holds and no commit does: all in unlocked, private and originals, and
    the new or changed files of a sealed bundle. The state is that of `git status`; a git that fails raises, which blocks the call."""
    if not os.path.lexists(os.path.join(checkout, ".git")):
        return
    for entry in filter(None, git_says(checkout, *ONLY_HERE, limit=10, check=True).split("\0")):
        state, name, parts = entry[:2] if entry[:2] in ("!!", "??") else "changed", entry[3:], entry[3:].split("/")
        at = next((i for i, part in enumerate(parts[:-1]) if part.casefold() in DENIED_DIRS | {SEALED_DIR}), None)
        if at is not None and (parts[at].casefold() != SEALED_DIR or name.endswith((".age", ".recipients", ".sealed-to"))):
            found = os.path.join(checkout, name)
            for path in [found] if os.path.isfile(found) else (os.path.join(top, n) for top, _, names in os.walk(found) for n in names):
                yield state, path, os.path.join(checkout, *parts[:at + 1])


def named_paths(words, here):
    """The paths that words name for a shell in the folder `here`: `{a,b}`, `*`, `~` and variables count. A link itself is not followed."""
    for word in (os.path.expanduser(os.path.expandvars(word)) for word in words if word):
        if len(here + word) > 4096 or word.count("{") > 5:
            raise ValueError("a path is too long to follow")
        if found := re.search(r"\{([^{}]*,[^{}]*)\}", word):
            yield from named_paths([word[:found.start()] + part + word[found.end():] for part in found[1].split(",")], here)
            continue
        for path in glob.glob(os.path.join(glob.escape(here), word)) or [os.path.join(here, word)]:
            head, name = os.path.split(path)
            yield os.path.realpath(path) if name in ("", ".", "..") else os.path.join(os.path.realpath(head), name)


def operands(args, *valued):
    return [word for before, word in zip(["", *args], args, strict=False) if not word.startswith("-") and before not in valued]


def patched(args, here, top, command):
    """The paths below `top` that the patch files in `args` change, or a patch in the command itself. One from a pipe is not read."""
    line = " ".join(args)
    if re.search(r"(?<!\S)--(?:check|stat|numstat|summary|dry-run)(?!\S)", line) and "--apply" not in args:
        return
    strip = re.search(r"(?<!\S)(?:-p ?|--strip[= ])(\d)", line)
    below = next((after if word in ("-d", "--directory") else re.sub("^(?:-d|--directory=)", "", word)
                  for word, after in zip(args, [*args[1:], ""], strict=False) if re.match(r"-d|--directory(?:=|$)", word)), "")
    below = os.path.realpath(os.path.join(top, os.path.expanduser(below)))
    names = [re.sub(r"^(?:<|-i|--input=)", "", word) for word in args]
    files = filter(os.path.isfile, [*named_paths(names, here), *named_paths(names, below)])  # patch goes to its `-d` first
    for patch in itertools.chain([command.encode(errors="replace")], (Path(file).read_bytes() for file in files)):
        for kind, names in set(PATCH_HEADER.findall(patch)):
            cut = max(int(strip[1]) if strip else 1, 1) - (b" to" in kind)  # the names of a rename have no `a/` in front
            for name in os.fsdecode(names).replace('"', "").split():
                for n in {0, cut}:  # git also takes a patch without `a/`
                    yield os.path.normpath(os.path.join(below, *name.split("/")[n:]))


def brought_back(command, rest, here, top):
    """The paths that `git restore --source=<rev>` or `git checkout <rev> <path>` puts back as another revision has them. With none named,
    git finds none either, and nothing is returned."""
    end = rest.index("--") if "--" in rest else len(rest)
    named, paths = operands(rest[:end]), operands(rest[end:])
    if command == "restore":
        found = re.search(r"(?<!\S)(?:-\w*?s|--so\w*)[ =]?([^\s-]\S*)", " ".join(rest[:end]))
        paths = [*named, *paths]
    else:
        found = re.match(r"\S+", " ".join(named))
        paths = paths or named[1:]
    if not found or not paths:
        return []
    said = git_says(here, "diff", "--name-only", "--no-renames", "--no-relative", "-z", "--end-of-options", found[found.re.groups], "--",
                    *paths, *named_paths(paths, here))
    return [os.path.join(top, name) for name in said.split("\0") if name]


def git_clears(args, here, known, whole):
    """(states, paths, kept) of a git command that deletes, moves or resets files: it takes what is in such a state (see `only_here`) in
    this checkout, or for None whatever is there, as `rm` does, but for the folders named `kept`."""
    if args[:1] == ["-C"]:
        here = next(named_paths(args[1:2], here), here)
    command, rest = next(git_calls(["git", *args]), ("", []))
    flags = {word for before, word in zip(["", *rest], rest, strict=False) if word[:1] == "-" and before not in ("-e", "--exclude", "-m")}
    letters = "".join(word[1:] for word in flags if re.fullmatch(r"-[A-Za-z]+", word))
    paths, top = operands(rest, "-e", "--exclude"), [checkout_of(here, known) or here]
    if command == "worktree" and paths[:1] == ["remove"]:  # git also takes the end of a path for the whole
        return None, [*named_paths(paths[1:], here), *(folder for folder in known for path in paths[1:] if folder.endswith("/" + path))], ()
    if command == "mv":
        return None, named_paths(paths[:-1], here), ()
    if command in ("apply", "am"):
        return PATCHED, patched(rest, here, top[0], whole), ()
    if command in ("checkout", "restore") and (older := brought_back(command, rest, here, top[0])):
        return RESTORED, older, ()
    if command == "clean" and "n" not in letters and "--dry-run" not in flags:
        kept = {given.rstrip("/") for option, given in itertools.pairwise(rest) if option in ("-e", "--exclude")}
        if "X" in letters or not all(re.fullmatch(r"[\w.-]+", name) for name in kept):  # with -X these go, and `!x` takes one back
            kept = ()
        return {"!!"} if "X" in letters else {"!!", "??"} if "x" in letters else {"??"}, named_paths(paths or ["."], here), kept
    if command == "stash" and not {"list", "show", "pop", "apply", "drop", "clear", "branch"} & set(rest[:1]):  # a later `drop` loses it
        files = operands(rest[1:], "-m", "-um", "-am", "--message") if rest[:1] == ["push"] else []
        states = {"changed"} | ({"??"} if "u" in letters or "--include-untracked" in flags else set())
        return states | {"!!", "??"} if "a" in letters or "--all" in flags else states, named_paths(files, here) if files else top, ()
    if "--hard" in flags or command in ("checkout", "switch") and ("f" in letters or {"--force", "--discard-changes"} & flags):
        return {"changed"}, top, ()
    if command in ("checkout", "restore", "rm") and ("--worktree" in flags or not {"--staged", "-S", "--cached"} & flags):
        return {"changed"}, named_paths(paths, here), ()
    return None, [], ()


def find_names(args, piped):
    """The name patterns that limit what a removing `find` takes, or none for all it walks: those that hold where it removes (or prints, for
    `xargs`), in every part between `-o`. A test after that does not narrow it, nor does a negated one. An `-exec grep` removes nothing."""
    removes = {"-delete"} | ({"-print", "-print0", "-printf"} if piped else set())
    words, taken = iter(args), []

    def group(limit):
        parts, now, negated = [], limit, False
        for word in words:
            if word == ")":
                break
            if word in ("!", "-not"):
                negated = not negated
                continue
            if word in ("-o", "-or", ","):
                parts.append(now)
                now = limit
            elif word in ("-name", "-iname", "-path", "-ipath"):
                name = [f"*/{next(words, '').removeprefix('./').lstrip('/').casefold()}"]
                now = now or ([] if negated else name)
            elif word == "(":
                inner = group(now)
                now = now or ([] if negated else inner)
            elif word in ("-exec", "-execdir", "-ok", "-okdir"):
                program = []
                for part in words:  # its arguments are no tests: `grep -o x`
                    if part == ";" or part == "+" and program[-1:] == ["{}"]:
                        break
                    program.append(part)
                if piped or not ONLY_READS.fullmatch(" ".join(program[:1])):
                    taken.append(now)
            elif word in removes:
                taken.append(now)
            negated = False
        parts.append(now)
        return sum(parts, []) if all(parts) else []

    whole = group([])
    parts = taken or [whole]
    return sum(parts, []) if all(parts) else []


def clears(command, cwd, known):
    """(states, paths, kept, names) for each part of a command that deletes, moves or resets files. Of what is below the paths, only what
    one of the `names` matches goes (a `find`), without names all of it, but for the folders in `kept`. `cd` is followed."""
    here, closed, whole, command = cwd, False, command, HEREDOC_BODY.sub(r"\3", command)
    for name, each, one in [found.groups() for found in itertools.islice(VARIABLE.finditer(command), 20)]:
        value = f"{{{','.join(each.split() * 2)}}}" if each else one.strip("'\"")  # that of a `for` stands for all its words
        command = re.sub(rf"\$(?:{name}\b|\{{{name}\}})", lambda _, value=value: value, command)
    piped = re.search(rf"\|\s*xargs(?:\s+-\S+|\s+\d+)*\s+{REMOVES}\s", command + " ")
    for segment in quoted_segments(command):
        here = cwd if closed else here
        closed = segment.rstrip().endswith(")") and "(" not in segment  # a subshell ends, and its `cd` with it
        text = HERE.sub(lambda _: here, segment).replace(TOP, checkout_of(here, known) or here)  # noqa: B023  (used at once)
        text = re.sub(r"^[\s(]*(?:\w+=\"?\$\()?", "", REDIRECT.sub(" ", text))
        text = re.sub(r"(?:(?<=\\[) ])|(?<![\\) ]))[) ]+$", "", text)
        try:
            words = shlex.split(text, comments=True)
        except ValueError:  # an open quote
            words = re.split(r"[\s'\"]+", text)
        while words and (words[0] in SHELL_WORDS or re.match(r"\w+=", words[0])):
            words = words[1:]
        at = next((i for i, word in enumerate(words) if CLEARS.fullmatch(word)), None)
        if at is None or at and words[0] not in RUNS_ANOTHER:
            continue
        name, args = words[at].rsplit("/", 1)[-1], words[at + 1:]
        if name in ("cd", "pushd", "popd"):
            back = name == "popd" or args[:1] == ["-"]
            here = cwd if back else next(named_paths(operands(args) or ["~"], here), here)
        elif name == "git":
            yield *git_clears(args, here, known, whole), ()
        elif name == "patch":
            yield PATCHED, patched(args, here, here, whole), (), ()
        elif name == "find":
            if "-empty" not in args and (piped or FIND_REMOVES.match(" ".join(args) + " ")):
                args = [word for word in args if word not in ("-H", "-L", "-P")]
                starts = list(itertools.takewhile(lambda word: word[:1] not in ("-", "!", "("), args))
                yield None, named_paths(starts or ["."], here), (), find_names(args, piped)
        elif name in SEARCHES:
            if any(re.fullmatch(SEARCHES[name], word) for word in args):
                end = args.index("--") if "--" in args else len(args)
                valued = [word for word in args if re.fullmatch(r"-\w*[efmABCgt]|--(?:include|exclude|exclude-dir|regexp|file)", word)]
                paths = operands(args[:end], *valued) + args[end + 1:]
                paths = paths if any(re.match(r"-\w*[ef]$|-[ef]|--(?:regexp|file)", word) for word in args) else paths[1:]
                left_out = re.findall(r"--exclude-dir[= ](\S+)", " ".join(args))
                yield READ, named_paths(paths or ["."], here), left_out, ()
        elif name in COPIES_FOLDERS:
            if name == "rsync" and any(word.startswith("--del") for word in args):
                yield None, named_paths(operands(args)[-1:], here), (), ()
            if any(re.fullmatch(COPIES_FOLDERS[name], word) for at, word in enumerate(args) if not at or word[:1] == "-"):  # `tar cf x .`
                start = next(named_paths([args[args.index("-C") + 1]], here), here) if "-C" in args[:-1] else here
                paths = operands(args, "-C", "-t", "--target-directory", "--exclude")
                into = name not in ("tar", "zip") and not (name == "cp" and any(re.match(r"-\w*t|--target", word) for word in args))
                yield COPIED, named_paths(paths[:-1] if into else paths, start), (), ()  # as with `mv`, the last is where to
        elif name != "sed" or any(word.startswith(("-i", "--in-place")) for word in args):
            paths = operands(args, "-t", "--target-directory")
            into = name == "mv" and not any(word.startswith(("-t", "--target-directory")) for word in args)  # the last is where to
            yield None, named_paths(paths[:-1] if into else paths, here), (), ()


def check_clears(command, cwd, root):
    """Refusal text for a command that deletes, moves or resets what no commit holds, or what only a person changes, or that copies a folder
    with such data in it, or None."""
    if not re.search(r"\b(?:rm|mv|shred|unlink|trash|find|rsync|sed|clean|worktree|stash|reset|checkout|switch|restore"
                     r"|cp|scp|ditto|tar|zip|apply|am|patch)\b", command) and not (
            re.search(r"\b(?:[ef]?grep|rg)\s", command) and re.search(r"\s-(?:[A-Za-z]*[rRu]|-\S*recursive|-no-ignore)", command)):
        return None  # most commands: the disk is not asked
    known = {os.path.realpath(path) for path in checkouts(root)}
    protected, held, lost = roots_of(root) | {fold(path) for path in known}, {}, set()

    def reached(target, path, names):
        shown = f"/{os.path.relpath(path, os.path.dirname(target))}/".casefold()
        steps = [[text[:i] for i, char in enumerate(text) if i and char == "/"] for text in (shown, f"{path}/".casefold())]
        return contains(target, path) and (not names or any(  # a pattern with folders (`-path`) may start above the target
            fnmatch.fnmatchcase(step, name) for name in names for step in itertools.chain(*steps[:1 + ("/" in name[2:])])))

    for states, paths, kept, names in clears(command, os.path.realpath(cwd), known):
        for target in paths:
            if states in (PATCHED, RESTORED) and (why := refusal(fold(target), protected, True)):
                shown = os.path.relpath(target, root)
                return (f"the patch changes {shown}: {why}. Take that file out of the patch" if states == PATCHED else
                        f"this puts {shown} back as another revision has it: {why}. Name only the other files")
            if states in (PATCHED, RESTORED) or not os.path.lexists(target):
                continue
            if states == READ:  # only while something is unlocked: private/ may always be there, and a search from the top is daily work
                below = [folder for checkout in known for folder in protected_dirs(checkout) if contains(target, folder)]
                found = [os.path.relpath(folder, root) for folder in below
                         if folder.endswith("unlocked") and any(files for _, _, files in os.walk(folder))]
                if found and "unlocked" not in kept:
                    return (f"this would read what a person unlocked: {', '.join(found[:5])}. Search with `git grep`, or leave it out: "
                            "`grep -r --exclude-dir=unlocked`")
                continue
            inside, whole = checkout_of(target, known), states in (None, COPIED)
            for store in filter(os.path.isdir, config_dirs()) if whole else ():
                if any(reached(target, path, names) for path in (store, *glob.glob(f"{glob.escape(store)}/*"))):
                    return f"this would take {store} along: {STORE_WHY}. Name only what is to go"
            if states is None and inside and target != inside and not names and (why := refusal(fold(target), protected, True)):
                return why
            for checkout in {inside, *(folder for folder in known if whole and contains(target, folder))} - {None}:
                worktree = contains(target, checkout) and os.path.isfile(os.path.join(checkout, ".git"))  # one may go, the repository not
                owned = [os.path.join(*own) for own in SELF_PROTECTED] if states is None and not worktree else []
                if names and owned:  # by a name, a find also takes a single file below these folders
                    owned += git_says(checkout, "ls-files", "-z", "--", *owned).split("\0")[:-1]
                if any(os.path.lexists(own) and reached(target, own, names) for own in (os.path.join(checkout, own) for own in owned)):
                    return SELF_WHY
                if checkout not in held:
                    held[checkout] = list(only_here(checkout))
                found = {os.path.relpath(folder, root) for state, path, folder in held[checkout]
                         if (whole or state in states) and reached(target, path, names)
                         and not set(kept) & set(os.path.relpath(path, checkout).split(os.sep)[:-1])}
                if states == COPIED and (found := sorted(name for name in found if os.path.basename(name).casefold() in DENIED_DIRS)):
                    return (f"this would copy what is not for an agent: {', '.join(found[:5])}. For a copy of the checkout use "
                            "`git worktree add` or `git clone`; else name only folders without such data")
                lost |= found if states != COPIED else set()
    return (f"this would delete, move or reset what no commit holds: files in {', '.join(sorted(lost)[:5])}. Name only what is to go. A "
            "sealed file is safe once it is committed; unlocked, private and original files are put away by an owner") if lost else None


WORD_LEFT = r"(?:(?<![A-Za-z0-9])|(?-i:(?<=[a-z0-9])(?=[A-Z])))"  # a start, or a lower-to-upper camelCase step
WORD_RIGHT = r"(?:s?(?![A-Za-z0-9])|(?-i:(?<=[a-z0-9])(?=[A-Z])))"  # an end (a plural s allowed), or a camelCase step


BETWEEN = r"(?:[-_.,/+\s]|%20)+"  # the words of a phrase, as an address (`Elm Street, Springfield`) or a link (`elm+street`) has them


def word_pattern(word):
    """Regex for one protected word as a whole part (scan.py uses it too)."""
    parts = BETWEEN.join(re.escape(part) for part in re.split(BETWEEN, word.strip()))
    return WORD_LEFT + parts + WORD_RIGHT


def word_hit(text, words):
    """Whether text holds one of the words as a whole part: `_`, `-`, `.`, `/`, spaces and a camelCase step separate parts, and a
    plural `s` counts, so `alarm_panel`, `the-alarm`, `alarmPanel` and `alarms` hit and `alarmist` does not. Case-insensitive."""
    return any(re.search(word_pattern(w), text, re.I) for w in words if isinstance(w, str) and w.strip())


def protected_words(policy):
    """policy.toml [identifiers] words (an owner-filled list of names that must not leave) and [scan] words (sealed words)."""
    return list(policy.get("identifiers", {}).get("words", [])) + list(policy.get("scan", {}).get("words", []))


def words_files(root):
    """The list of this computer, and that of the clone: in a worktree `.git` is a file, and its info folder the main checkout's."""
    clone = Path(root) / (git_says(root, "rev-parse", "--git-common-dir").strip() or ".git")
    return Path(os.path.expanduser("~"), *WORDS_PARTS), clone / "info" / "scan-words"


def words_kept_here(root):
    """The words that a person keeps out of the published policy.toml. A file that cannot be read raises, which blocks the call."""
    lines = []
    for file in words_files(root):
        try:
            lines += file.read_text().splitlines()
        except FileNotFoundError:
            continue
        except (OSError, ValueError):
            raise ValueError(f"{file} cannot be read as text") from None
    return [line.strip() for line in lines if not line.startswith("#")]


HOLDS_WORD = "a protected word (policy.toml [scan] words or [identifiers] words, or scan-words on this computer)"


def host_allowed(host, policy):
    host = (host or "").casefold().rstrip(".")
    allow = [str(a).casefold() for a in policy.get("net", {}).get("allow", [])]
    return bool(host) and any(host == a or host.endswith("." + a) for a in allow)


REDIRECT = re.compile(r"\d*>>?&?\s*\S*")
# What curl and wget may be given: the flags listed here (a name not listed is refused, whatever its form: a proxy, a connect-to or
# resolve override, a config or input-file flag), the value of a listed value flag, and URLs on a listed host. A bare host or an
# extra word is refused as well. A value flag may be written `--flag value` or `--flag=value`.
WEB_FLAGS = {
    "curl": {"--silent", "--show-error", "--fail", "--fail-with-body", "--location", "--head", "--include", "--insecure", "--verbose",
             "--no-progress-meter", "--compressed", "--globoff", "--remote-name", "--progress-bar", "--http1.1", "--http2", "--ipv4",
             "--ipv6", "--no-buffer", "--no-keepalive"},
    "wget": {"--quiet", "--no-verbose", "--no-clobber", "--continue", "--no-check-certificate", "--server-response", "--spider",
             "--no-cache", "--no-cookies", "--content-disposition", "--show-progress"},
}
WEB_VALUE_FLAGS = {"curl": {"--output", "--max-time", "--retry", "--retry-delay", "--connect-timeout", "--max-redirs", "--header",
                            "--request", "--user-agent", "--write-out", "--range"},
                   "wget": {"--output-document", "--tries", "--timeout", "--output-file", "--header", "--user-agent", "--read-timeout"}}
WEB_SHORT = {"curl": "sSfLIivkgNO#qV", "wget": "qvncSN"}  # letters without a value
WEB_SHORT_VALUE = {"curl": "omrHXAwy", "wget": "OoTtU"}  # letters that take the next word (-m: curl's --max-time)
# Settings that move curl or wget elsewhere: a proxy, a config file or its folder (`CURL_HOME`, `.curlrc`), written anywhere in the command
WEB_ENV = re.compile(
    r"(?<![\w-])(?:[A-Za-z0-9]*_proxy|CURL_[A-Z_]+|WGETRC|XDG_CONFIG_HOME|HOME|SSL_CERT_\w+)=|[._]?(?:curlrc|wgetrc)\b", re.I)


def url_host(url):
    """The host the URL names, read the way curl does (userinfo ends at the last `@` before the first `/`, `?` or `#`), or None for
    anything that is not a plain http(s) URL (whitespace, control characters and backslashes are refused: clients differ on them)."""
    if re.search(r"[\s\\\x00-\x1f\x7f]", url):
        return None
    try:
        parts = urlsplit(url)
        parts.port  # noqa: B018  (a bad port raises)
    except ValueError:
        return None
    return parts.hostname if parts.scheme.lower() in ("http", "https") else None


def web_command_ok(segment, policy):
    """Whether every word that follows curl or wget in this segment (read with shell quoting) is a listed flag, the value of a listed
    value flag, or a URL whose host is listed under [net] allow."""
    try:
        words = shlex.split(REDIRECT.sub(" ", segment))
    except ValueError:
        return False
    names = [w.rsplit("/", 1)[-1].lower() for w in words]
    tool = next((n for n in names if n in ("curl", "wget")), None)
    if tool is None:
        return False
    skip = False
    for word in words[names.index(tool) + 1:]:
        if skip:
            skip = False
        elif word.startswith("--"):
            flag, has_value = word.split("=", 1)[0], "=" in word
            if flag in WEB_VALUE_FLAGS[tool]:
                skip = not has_value
            elif flag not in WEB_FLAGS[tool] or has_value:
                return False
        elif word.startswith("-") and len(word) > 1:
            for at, letter in enumerate(word[1:], 1):  # a value letter takes the rest of the word (`-oout`, `-O-`) or the next word
                if letter in WEB_SHORT_VALUE[tool]:
                    skip = at == len(word) - 1
                    break
                if letter not in WEB_SHORT[tool]:
                    return False
        elif not host_allowed(url_host(word), policy):
            return False
    return not skip


WRAPPED = re.compile(r"(?<!\\)((?:\\\\)*)\\\n")  # the end of a line that goes on in the next one
WRAPPED_POWERSHELL = re.compile(WRAPPED.pattern + r"|`\r?\n")
OUTBOUND = re.compile(r"(?<![\w.-])(?:curl|wget)(?![\w-])", re.I)
GH_GIST = re.compile(r"(?<![\w.-])gh\s+(?:-\S+\s+)*gist(?![\w-])", re.I)
GH_MERGE = re.compile(  # --admin passes checks that are red; --auto waits for the required one only, not for `Key lists unchanged`
    r"(?<![\w.-])gh\s(?:(?!(?<![\w.-])gh\s)[^;&|\n])*?\smerge\s(?:(?!(?<![\w.-])gh\s)[^;&|\n])*?(?<!\S)['\"]?--(?:admin|auto)(?![\w-])")
PUBLISHING = re.compile(
    rf"(?<![\w.-]){GIT}(?:commit|branch|checkout|switch|push|tag|worktree)(?![\w-])|(?<![\w.-])gh(?![\w-])", re.I)


MORE_READERS = re.compile(r"/(?:collaborators|teams|keys|pages|transfer)(?:/|$)")
REPOSITORY = re.compile(r"(?:https?://[^/]+)?/?(?:repos/[^/]+|repositories)/[^/]+/?", re.I)
FIELD = re.compile(r"(?:-[fF]|--(?:raw-)?field=)?(visibility|private)=(.*)", re.S)


def opens_project(words):
    """Whether the words of a command have `gh` show a repository to everybody, or to somebody more."""
    args = words[next((i for i, word in enumerate(words) if word.rsplit("/", 1)[-1] == "gh"), len(words)) + 1:]
    line, names = " ".join(args), [word for word in args if not word.startswith("-")]
    if names[:2] == ["repo", "list"] and not re.search(r"[`$(]", line):
        return False
    if names[:1] == ["repo"]:
        shown = set(re.findall(r"(?<!\S)--visibility[ =](\S*)", line))
        return bool(shown - {"private"} or {"--public", "--internal"} & set(args)) or names[1:3] == ["deploy-key", "add"]
    methods = {name.upper() for name in re.findall(r"(?<!\S)(?:-X|--method)[ =]?(\w+)", line)}  # without one, a field makes it a POST
    writes = methods - {"GET", "DELETE"} if methods else re.search(r"(?<!\S)(?:-[fF]|--(?:raw-)?field|--input)", line)
    if names[:1] != ["api"] or not writes:
        return False  # it only reads, or takes a reader away
    fields = [found.groups() for found in map(FIELD.fullmatch, args) if found]
    whole = "--input" in line and any(map(REPOSITORY.fullmatch, names))  # what the file says is not read
    return whole or any(map(MORE_READERS.search, names)) or any(
        value != {"visibility": "private", "private": "true"}[name] for name, value in fields)


def quoted_segments(command):
    """The command split at `;`, `&&`, `||`, `|`, a lone `&` and a newline that are not inside quotes (`curl 'https://x/?a=1&b=2'`)."""
    out, start, quote, i = [], 0, "", 0
    while i < len(command):
        char = command[i]
        if char == "\\" and quote != "'":
            i += 2
            continue
        if quote:
            quote = "" if char == quote else quote
        elif char in "'\"":
            quote = char
        else:
            match = SEGMENT_END.match(command, i)
            if match:
                out.append(command[start:i])
                start = i = match.end()
                continue
        i += 1
    out.append(command[start:])
    return out if not quote else SEGMENT_END.split(command)  # an open quote: split as the pattern does


def check_outbound(tool, tool_input, command, root):
    """Refusal text when a web tool or a command would send text out: to a host not in policy.toml [net] allow, or carrying a
    protected word (a search query, a commit message, a branch name). The words are never echoed."""
    policy = load_policy(root)
    if tool in ("WebFetch", "WebSearch"):
        if tool == "WebFetch" and not host_allowed(url_host(text_field(tool_input, "url")), policy):
            return "fetching a page sends text out: list its host under [net] allow in policy.toml (a person edits it)"
        if tool == "WebSearch" and "websearch" not in [str(a).casefold() for a in policy.get("net", {}).get("allow", [])]:
            return "a web search sends text out: list \"websearch\" under [net] allow in policy.toml (a person edits it)"
        if word_hit(" ".join(str(v) for v in tool_input.values()), protected_words(policy) + words_kept_here(root)):
            return f"the request holds {HOLDS_WORD}"
        return None
    if PRIVATE_FILES and re.search(r"(?<![\w.-])gh\s", tool_input["command"]) and any(
            opens_project(words) for segment in quoted_segments(tool_input["command"]) for words in shell_words(segment)):
        return "the files of this project stay private, and with this they may be read by more people: a person does that"
    if GH_MERGE.search(command):
        return "a merge waits for every check: use `gh pr checks --watch`, then `gh pr merge` without --admin and --auto"
    if GH_GIST.search(command):
        return "a gist publishes text: a person does that"
    if OUTBOUND.search(command):
        segments = [seg for seg in quoted_segments(command) if OUTBOUND.search(seg)]
        if "\n" in command or WEB_ENV.search(command) or not all(web_command_ok(seg, policy) for seg in segments):
            return ("curl and wget send text out: give them only flags and URLs on a host listed under [net] allow in policy.toml "
                    "(a person edits it), only listed flags, no bare hosts, no config, proxy or connect-to settings")
    if (OUTBOUND.search(command) or PUBLISHING.search(command)) and word_hit(
            tool_input["command"], protected_words(policy) + words_kept_here(root)):
        return f"the command holds {HOLDS_WORD} in a commit message, branch name, web request or PR text: leave it out"
    return None


def text_field(tool_input, key, required=True):
    """The string at `key`, None when optional and absent; a wrong type or a missing required field raises ValueError."""
    if key not in tool_input:
        if required:
            raise ValueError(f"the tool call has no {key}")
        return None
    if not isinstance(tool_input[key], str):
        raise ValueError(f"the tool call's {key} is not text")
    return tool_input[key]


def name_words(name):
    """The words of a field or tool name in lower case: `sourceFile` and `source_file` are source, file."""
    return re.findall(r"[a-z]+", re.sub(r"(?<=[a-z])(?=[A-Z])", "_", name).casefold())


def named_for_writing(tool):
    return bool(WRITING_PIECE.search(tool) or WRITING_WORDS & set(name_words(tool.rsplit("__", 1)[-1])))


def named_for_reading(tool):
    words = [w for w in name_words(tool.rsplit("__", 1)[-1]) if w not in ("git", "directory", "file")]
    review = "comment" in words and bool({"review", "pull"} & set(words))  # a comment on GitHub names the file that it is about
    return review or bool(READING_WORDS & set(words[:1]))


PATH_KEY = re.compile(r"path", re.I)
PATH_LIKE_LAST_WORD = {"file", "files", "source", "sources", "destination", "destinations", "uri", "uris", "target", "targets"}


FILE_URI = re.compile(r"\A\s*file:(?://(?:localhost(?=/))?)?", re.I)
FILE_ADDRESS = re.compile(r"\s*file:(?:/|\S+\s*$)", re.I)  # in a field of any name; prose may start with `file: ` or `file:line of`


def path_like(key):
    """Whether a field name says it holds a path: `path` anywhere in it, or `file`, `source`, `destination`, `uri` or
    `target` as its last word (`file`, `sourceFile`, `dest_uri`, not `file_text` or `profile`)."""
    if PATH_KEY.search(key):
        return "path"
    words = name_words(key)
    return "like" if words and words[-1] in PATH_LIKE_LAST_WORD else None


def check_unrecognised(tool, tool_input, cwd, root):
    """A tool this guard does not know (MCP, a later addition): every field that looks like a path is checked as one. A
    field with `path` in its name that is not text (or a list of text) is refused; for the other names, other types are skipped."""
    paths = []
    for key, value in tool_input.items():
        named = path_like(key)
        values = value if isinstance(value, list) else [value]
        for item in values:
            kind = named or ("like" if isinstance(item, str) and FILE_ADDRESS.match(item) else None)
            if not kind or item is None or item == "" or (kind == "like" and re.match(r"https?://(?!.*\.\.)", str(item), re.I | re.S)):
                continue  # an optional field left out, the top folder, a web address
            if isinstance(item, str):
                file = FILE_URI.sub("", item)
                paths.append(file)
                if file != item:  # an address: also decoded, with and without what may be a query or a fragment
                    paths += [unquote(file), unquote(re.split(r"[?#]", file)[0])]
                    # also as written where a tool could take that for a path: a `..` folds `file:` away, or something here is named so
                    if ".." in item or (isinstance(cwd, str) and os.path.isabs(cwd)
                                        and os.path.lexists(os.path.join(cwd, item.split("/", 1)[0]))):
                        paths.append(item)
            elif kind == "path":
                raise ValueError(f"the tool call's {key} is not text")
    if not paths:
        return None  # nothing path-like to check
    if not isinstance(cwd, str) or not os.path.isabs(cwd):
        raise ValueError("the event has no absolute cwd")
    changes = named_for_writing(tool)
    write = changes or not named_for_reading(tool)
    for path in paths:
        # EnterWorktree and the git tools are given the folder of a checkout, which for a worktree is below .claude
        folder = os.path.realpath(os.path.join(cwd, path))
        names_checkout = write and not changes and os.path.lexists(os.path.join(folder, ".git")) and folder in checkouts(root)
        found = check_path(path, cwd, write and not names_checkout, root)
        if found:
            return found
    return None


CD_TARGET = re.compile(r"""(?<![\w.-])(?:cd|pushd)\s+(?:-[-LP]?\s+)*(?:'([^'\n]+)'|"([^"\n]+)"|([^\s;&|<>'"]+))""")


def check_patch(patch, cwd, root):
    # Codex takes the name as written (" /../private/x" is inside the project), another reader may trim it: check both
    names = (name for path in PATCH_FILE.findall(patch) for name in (path, path.strip()))
    return next(filter(None, (check_path(name, cwd, True, root) for name in names)), None)


def decide(event, root=ROOT):
    """Refusal text for a tool event, or None to allow. Raises ValueError for a malformed event."""
    checkouts.cache_clear()
    if not isinstance(event, dict):
        raise ValueError("the event is not an object")
    tool, tool_input, cwd = event.get("tool_name"), event.get("tool_input"), event.get("cwd")
    if not isinstance(tool, str) or not isinstance(tool_input, dict):
        raise ValueError("the event has no tool_name and tool_input")
    if tool in ("WebFetch", "WebSearch"):
        return check_outbound(tool, tool_input, None, root)
    if tool == "ExitWorktree":
        return check_clears(f'git worktree remove "{TOP}"', cwd, root) if tool_input.get("action") == "remove" else None
    # an unlisted tool that carries a command (Codex has several) is a shell too
    # every such field (a list of words joined), each checked by itself: one must not hide another
    values = [tool_input[key] for key in ("command", "cmd", "chars") if isinstance(tool_input.get(key), (str, list))]
    if any(isinstance(value, list) and not all(isinstance(word, str) for word in value) for value in values):
        raise ValueError("a command list holds something that is not text")
    typed = [value if isinstance(value, str) else shlex.join(value) for value in values if value != []]
    patched = tool == "apply_patch" or (tool == "Edit" and "file_path" not in tool_input
                                        and str(tool_input.get("command", "")).startswith("*** Begin Patch"))
    if not (patched or tool in PATH_FIELD or tool in SEARCH_TOOLS or tool in SHELL_TOOLS):
        found = check_unrecognised(tool, tool_input, cwd, root)  # its paths, and then its command if it carries one
        if found or not typed:
            return found
    if not isinstance(cwd, str) or not os.path.isabs(cwd):
        raise ValueError("the event has no absolute cwd")
    if patched:  # the files are named in the patch's header lines
        patches = [text_field(tool_input, key) for key in ("command", "input") if key in tool_input] or [text_field(tool_input, "input")]
        folder = os.path.join(cwd, os.path.expanduser(text_field(tool_input, "workdir", required=False) or ""))
        if not any(PATCH_FILE.search(patch) for patch in patches):
            return "the patch names no file"
        return next(filter(None, (check_patch(patch, folder, root) for patch in patches)), None)
    if tool in PATH_FIELD:
        return check_path(text_field(tool_input, PATH_FIELD[tool]), cwd, tool in WRITE_TOOLS, root)
    if tool in SEARCH_TOOLS:
        where = text_field(tool_input, "path", required=False)
        pattern = text_field(tool_input, "pattern")  # Glob: a path glob; Grep: a regular expression, not checked
        glob_filter = text_field(tool_input, "glob", required=False)  # Grep's file filter
        found = check_path(where, cwd, False, root) if where else None
        for text in (pattern if tool == "Glob" else None, glob_filter):
            leaves_out = tool == "Grep" and text and re.fullmatch(r"![^\s,!]+", text)  # one glob: a list may also hold one to search
            found = found or (check_pattern(text) if text and not leaves_out else None)
        if found:
            return found
        base = os.path.join(cwd, os.path.expanduser(os.path.expandvars(where))) if where else cwd
        found = check_search_dir(base, cwd, root)
        return found or (check_search_dir(pattern_start(pattern), base, root) if tool == "Glob" else None)
    own = tool in ("Bash", "Monitor", "PowerShell")
    workdir = None if own else text_field(tool_input, "workdir", required=False)
    if not own and len(typed) > 1:
        one = ({**event, "tool_input": {"command": text, **({"workdir": workdir} if workdir else {})}} for text in typed)
        return next(filter(None, (decide(event, root) for event in one)), None)
    command = text_field(tool_input, "command") if own or not typed else typed[0]
    if workdir:  # Codex: where the command runs, so judged as a `cd` there
        command = f"cd {shlex.quote(workdir)} && {command}"
    if "*** Begin Patch" in command:  # a patch handed to a shell: its paths count from every folder the command goes through
        shell = re.sub(r"(?m)^[+-].*$", "", command)  # not the patch's own lines
        targets = [os.path.expanduser(m[1] or m[2] or m[3]) for m in CD_TARGET.finditer(shell)]
        if len(targets) > 12:  # each folder is checked: a hook that runs out of time lets the call through
            return "too many folder changes beside a patch: run them apart"
        folders = {cwd: None}
        for start in range(len(targets)):  # the earlier cds may have been in a subshell
            folder = cwd
            for target in targets[start:]:
                folder = os.path.join(folder, target)
                folders[folder] = None
        found = next(filter(None, (check_patch(command, folder, root) for folder in folders)), None)
        if found:
            return found
    text = command if tool == "PowerShell" else said(command)
    wrapped = WRAPPED_POWERSHELL if tool == "PowerShell" else WRAPPED
    readings = [(command, text)]
    if wrapped.search(text):  # and with the wrapped lines joined: as the shell does it, and with a space, so that no comment hides a word
        readings += [(wrapped.sub(rf"\1{glue}", command), wrapped.sub(rf"\1{glue}", text)) for glue in ("", " ")]
    readings += [(given, said(given)) for _, text in readings for given in given_to_shells(text)]
    at_top = fold(os.path.normpath(cwd)) in roots_of(root)  # an earlier `cd` stays
    inside, above = (None, "") if at_top else (check_path("x", cwd, True, root), stands_above(cwd, root))
    for whole, text in readings:
        found = check_command(above + text, inside)
        if found and re.search(r"<<\s*['\"]?\w", text):
            found += HEREDOC_HINT
        found = (found or (check_clears(whole, cwd, root) if tool != "PowerShell" else None)
                 or check_outbound(tool, {"command": whole}, text, root))
        if found:
            return found
    return None


def main(stream=None, root=ROOT):
    """0 allows, 2 blocks. Anything unexpected blocks: Claude Code lets a call through on every other failure status."""
    try:
        event = json.load(stream or sys.stdin)
        why = decide(event, root)
    except Exception as err:  # fail closed, whatever went wrong
        why = str(err) if isinstance(err, GitSilent) else f"the guard could not read this tool call ({type(err).__name__}: {err})"
    if why:
        print(f"blocked: {why} (docs/guard.md)", file=sys.stderr)
        return 2
    return 0


def give_up(*_):
    os.write(2, b"blocked: the guard found no answer within a minute; name fewer files, or say it in a shorter command (docs/guard.md)\n")
    os._exit(2)


if __name__ == "__main__":
    signal.signal(signal.SIGALRM, give_up)
    signal.alarm(60)  # a hook that runs out of Claude Code's time blocks only where it knows `onFailure` (2.1.295)
    sys.exit(main())
