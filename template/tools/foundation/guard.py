"""PreToolUse guard for Claude Code (`.claude/settings.json` runs it before every tool call). Shared file: change it in
repo-foundation. What is and is not enforced: docs/guard.md.

It decides by path and by tool class, and exits 2 (block) or 0 (allow):
- Read, Write, Edit, MultiEdit, NotebookEdit, LSP: the file path is resolved (`~`, `$HOME`, `..`, symlinks, case on macOS)
  and refused when a folder in it is `unlocked`, `private` or `originals` (in this project or in another checkout of it),
  or it is the approval store or an identity file (`~/.config/<project>`, `identity*`, `*.key`, `*.pem`). Writes into
  `sealed/` are refused too (reading ciphertext is fine), and so are writes to this guard and to `.claude/`.
- Glob, Grep: the search path and the glob text are checked the same way. A search whose path (or the fixed start of a glob) is
  another checkout's folder holding a protected folder, or is at or above a protected folder, is refused too.
- Any other tool: each field whose name has `path` in it, or ends in `file`, `source`, `destination`, `uri` or `target`, or that holds
  a `file:` address, is checked like a file path (a `path` field that is not text is refused).
- Bash, Monitor, PowerShell: a coarse text check of the command (see `check_command`). Bash is a SOFT boundary: no shell parsing is
  claimed, so a determined command can slip past. The hard limits are file permissions, the OS and the unlock refusals.
- Malformed input (not JSON, wrong types, a missing field of a checked tool) is refused, and so is a crash.
Standard library only; run it as `python3 -I tools/foundation/guard.py < event.json`.
"""

import fnmatch
import glob
import itertools
import json
import os
import re
import shlex
import subprocess
import sys
import tomllib
from pathlib import Path
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parents[2]

PATH_FIELD = {
    "Read": "file_path", "Write": "file_path", "Edit": "file_path", "MultiEdit": "file_path", "NotebookEdit": "notebook_path",
    "LSP": "filePath",
}
WRITE_TOOLS = {"Write", "Edit", "MultiEdit", "NotebookEdit"}
SEARCH_TOOLS = {"Glob", "Grep"}
SHELL_TOOLS = {"Bash", "Monitor", "PowerShell"}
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


PROJECT, ENV_PREFIX = project_names(ROOT)
CONFIG_PARTS = (".config", PROJECT)  # ~/.config/<project>: approval store, identity files, locks
CONFIG_ENV = f"{ENV_PREFIX}_CONFIG"  # moves that folder
MACOS_SYSTEM = {"var", "tmp", "etc"}  # /private/var, /private/tmp, /private/etc: where macOS keeps /var, /tmp and /etc
# Project-relative; never written by an agent: the guard, its settings, the engine (sealing, scans, drift), the git hooks, the make rules
# that run them and policy.toml (the guard reads the allowed hosts, the words and the project name from it, so an edit would loosen it).
# Shared files change only by a copier update that the owner reviews; GNUmakefile would shadow Makefile.
SELF_PROTECTED = ((".claude",), ("tools", "foundation"), (".githooks",), ("policy.toml",), ("foundation.mk",), ("GNUmakefile",))


SELF_WHY = ("the guard, the engine under tools/foundation, the git hooks, policy.toml, foundation.mk and the agent settings "
            "are changed by a person")
SELF_COMMAND_WHY = (SELF_WHY + " (a command that names .claude, .githooks, policy.toml, guard.py, seal.py or foundation.mk next to a "
                    "writing word is refused, a commit message too: put the message in a file and run `git commit -F file`)")


def fold(text):
    """Case-fold where the file system is case-insensitive by default (macOS, Windows)."""
    return text.casefold() if sys.platform in ("darwin", "win32") else text


if fold("A") == "A":  # make reads makefile before Makefile: where the two names differ, a new lowercase one would replace the rules
    SELF_PROTECTED += (("makefile",),)


def config_dirs():
    found = [os.path.join(os.path.expanduser("~"), *CONFIG_PARTS)]
    if os.environ.get(CONFIG_ENV):
        found.append(os.path.abspath(os.path.expanduser(os.environ[CONFIG_ENV])))
    return [fold(os.path.normpath(p)) for p in found] + [fold(os.path.realpath(p)) for p in found]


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
            return "the approval store and identity files are for a person"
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
    roots = roots_of(root)
    if write:  # the guard and settings of another worktree of this project are as protected as this one's
        roots |= {fold(p) for p in checkouts(root)}
    for spelling in {raw, expanded}:
        full = os.path.join(cwd, os.path.expanduser(spelling))
        for form in (os.path.normpath(full), os.path.realpath(full)):
            why = refusal(fold(form), roots, write)
            if why:
                return why
    return None


def specific(part):
    """Whether a glob part aims at a name rather than at nearly anything: it starts with a literal character or holds a literal
    run of 3 or more (`p*`, `?rivate`, `[p]rivate`, `*vate`; not `*e*`, `?*`, `[a-z]*`, which routine searches use)."""
    plain = re.sub(r"\[[^\]]*\]", "?", part)
    return plain[:1] not in ("*", "?", "[", "{") or any(len(run) >= 3 for run in re.split(r"[*?\[\]{}]", plain))


def check_pattern(text):
    """A glob or search pattern is not a path: refuse one whose parts name a denied folder, key file or the config dir."""
    flat = fold(text).replace("\\", "/")
    flat = re.sub(rf"^/private/(?={'|'.join(MACOS_SYSTEM)}(?:/|$))", "/", flat)  # /private/var/folders/...: macOS system folders
    if "/".join(CONFIG_PARTS) in flat:
        return "the approval store and identity files are for a person"
    for part in re.split(r"[/{},]", flat):
        if part.strip("*") and specific(part) and any(fnmatch.fnmatchcase(name, part) for name in DENIED_DIRS):
            return "unlocked, private and original data are for a person"
        if key_name(part):
            return "identity and key files are for a person"
    return None


GLOB_CHARS = re.compile(r"[*?\[{]")


def checkouts(root):
    """This checkout and its other git worktrees (a missing git, or no repository, leaves just this one)."""
    found = {os.path.normpath(str(root)), os.path.realpath(str(root))}
    try:
        listing = subprocess.run(["git", "-C", str(root), "worktree", "list", "--porcelain"], capture_output=True, text=True,
                                 timeout=5, check=False, stdin=subprocess.DEVNULL).stdout
    except (OSError, subprocess.SubprocessError):
        listing = ""
    for line in listing.splitlines():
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
    own = roots_of(root)
    known = [fold(p) for checkout in checkouts(root) for p in protected_dirs(checkout)]
    for spelling in {raw, expanded}:
        full = os.path.join(cwd, os.path.expanduser(spelling))
        for form in {os.path.normpath(full), os.path.realpath(full)}:
            folded = fold(form)
            if any(folded == base or folded.startswith(base + os.sep) for base in own):
                continue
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
SYSTEM_PATH = re.compile(r"/(?:tmp|var|usr|opt|etc|private/(?:var|tmp|etc))(?:/|$)")  # not this project's folders
NOT_PLAIN = re.compile(r"[{}*?\[$~`\\'\"]")  # a word with one of these may name anything, whatever it starts with
SEGMENT_END = re.compile(r";|&&|\|\||(?<!>)\||\n|(?<![>&])&(?![>&])")  # ; && || | newline and a lone &
CD_WORD = re.compile(rf"\b(?:cd|pushd)\s+['\"](?:\./)?(?:{NAME})\b", re.I)
KEY_WORD = re.compile(r"(?<![\w-])identity[-._]|/identity|[\w-]\.(?:key|pem)(?![\w-])", re.I)
CONFIG_WORD = re.compile(rf"\.config/{re.escape(PROJECT)}\b|{re.escape(CONFIG_ENV)}", re.I)
COMMANDS = re.compile(
    r"(?<![\w-])g?make(?![\w-])(?:(?!(?<![\w-])g?make(?![\w-]))[^;&|\n])*?(?<=[\s'\"])"  # up to the next `make`: linear on a long line
    r"(?:seal|unlock|lock|approve|approve-trust|add-inventory|add-yubikey|recovery-key|agent-key|remove-key|remove-owner|foundation-update)"
    r"(?![\w=.-])"
    r"|-m\s*tools\.foundation\b|tools/foundation/__main__",
    re.I,
)
COPIER = re.compile(  # skips the downgrade check
    r"(?<![\w-])copier(?![\w-])(?:(?!(?<![\w-])copier(?![\w-]))[^;&|\n])*?(?<=\s)(?:update|copy|recopy)(?![\w-])", re.I)
# git, its options (some take a value: -C dir, -c k=v), then the command. A value that is `git` or ends in `/git` is left to the match that
# starts there, so a long line is read once.
GIT = r"git\s+(?:-\S+\s+(?:(?!(?:\S*/)?git\s)[^-\s;&|]\S*\s+)?)*"
SEALED_WORD = re.compile(r"(?<![\w.-])sealed/|/sealed(?![\w.-])", re.I)
SELF_WORD = re.compile(  # also bare: `cp x .claude`
    r"(?<![\w.-])\.(?:claude|githooks)(?![\w.-])|(?<![\w-])(?:guard|seal|scan|history|drift|launch)\.py(?![\w-])"
    r"|(?<![\w.-])(?:foundation\.mk|GNUmakefile|policy\.toml)(?![\w.-])"
    r"|(?<![\w.-])tools/foundation(?![\w.-])"  # the engine folder
    r"|(?<![\w-])(?<!\w/)tools/?(?![\w./*?\[{-])", re.I)  # and its parent (`git rm -r tools`), not tools/report.py or fix/tools
SELF_DIR = re.compile(r"(?<![\w.-])(?:cd|pushd)\s[^;&|\n]*(?:\.claude|\.githooks|tools/foundation)", re.I)  # later words are relative to it
SELF_RUN = re.compile(r"^\s*python3?\s+(?:-I\s+)?\S*guard\.py(?![\w-])", re.I)  # running the guard on an event reads it
SELF_WRITING = re.compile(
    r"(?<![\w.-])(?:tee|cp|mv|rm|rmdir|dd|ln|touch|install|truncate|chmod|chown|shred|unlink|rsync|patch|perl|awk|python3?|curl|wget|node|tar|unzip|sponge)(?![\w.-])"
    rf"|(?<![\w.-]){GIT}(?:checkout|restore|reset|clean|apply|rm|mv|switch)(?![\w.-])|--output|--in-place"
    r"|(?<![\w.-])sed(?![\w.-])(?:(?!(?<![\w.-])sed\s)[^;&|\n])*\s-[A-Za-z]*i",  # up to the next `sed`: linear on a long line
    re.I,
)
WRITING = re.compile(
    r"(?<![\d&])>|\b(?:tee|cp|mv|rm|rmdir|sed|dd|ln|touch|install|truncate|chmod|shred|unlink|rsync|perl|awk|python3?)\b"
    rf"|\b{GIT}(?:checkout|restore|reset|clean|apply|rm|mv|switch)\b",
    re.I,
)


SED_WRITES = re.compile(  # the command `w file` of sed, and the same after `s/a/b/`
    r"(?:(?:^|[\s;'\"{])w\s*['\"]?\S*|[^\w\s.-][gpiIme0-9]*w(?:\s+\S*)?)"
    r"(?:\.claude|\.githooks|(?:guard|seal|scan|history|drift|launch)\.py|foundation\.mk|GNUmakefile|policy\.toml|tools/foundation)")


def plain_system_path(word):
    """Whether the word is a path under /tmp, /var, /usr, /opt, /etc or a macOS system folder that no `..`, brace, glob,
    variable or `~` can bend elsewhere. (A symlink made earlier in /tmp can still lead back into a project: a soft spot.)"""
    return (word.startswith("/") and not NOT_PLAIN.search(word) and ".." not in word.split("/")
            and bool(SYSTEM_PATH.match(os.path.normpath(word))))


def names_denied_folder(text):
    """Whether a word of the command is a path, or a bare unquoted word, that has a denied folder as one of its parts."""
    for token in TOKEN.findall(text):
        word = token.strip("'\"")
        if token[0] in "'\"" and "/" not in word:
            continue  # a quoted word without a slash is a pattern or prose, not a path
        if plain_system_path(word):
            continue  # /tmp/x/private/y, /private/var/folders/...
        if DENIED_DIRS & {part.casefold() for part in re.split(r"[/\\=,:{}\s()$`]", word)}:
            return True
    return False


PUBLISHED = re.compile(  # in prose `private` and `public/private` are plain words, and `item.key` is code
    rf"(?<![\w-])(?:{NAME})/|(?<![\s'\"(]public)(?<![\s'\"(]locked)/(?:{NAME})(?![\w-])|(?<![\w-])identity[-._]\w|/identity"
    r"|(?<![\w-])(?!(?<!/)(?:item|entry|event|node|row|self)\.key)[\w-]+\.(?:key|pem)(?![\w-])", re.I)


def names_data(text):
    """Whether a text for GitHub names a denied folder as a folder, a key or identity file or the config folder."""
    return bool(CONFIG_WORD.search(text) or PUBLISHED.search(text))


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


def writes_self(text):
    """Whether a command writes to the guard or `.claude/`: a redirect into it, or a writing command in a segment that names it
    (or that follows a `cd` into it). Reading it (cat, sed -n, git diff, running the guard on an event) is fine."""
    inside = False
    for segment in SEGMENT_END.split(text):
        inside = inside or bool(SELF_DIR.search(segment))
        named = inside or bool(SELF_WORD.search(segment))
        for target in re.findall(r">+\|?\s*(\S+)", segment):
            if SELF_WORD.search(target) or (inside and not target.startswith("&") and target != "/dev/null"):
                return True
        if named and SELF_WRITING.search(SELF_RUN.sub("", segment)):
            return True
        if restores_engine(segment) or (SELF_WRITING.search(segment) and glob_names_engine(segment)):
            return True
    return bool(re.search(r"(?<![\w.-])sed(?![\w.-])", text) and SED_WRITES.search(text))


AGE_DECRYPT = re.compile(r"(?<![\w.-])r?age(?=\s)(?:(?!(?<![\w.-])r?age\s)[^;&|\n])*?(?:\s--decrypt|\s-[A-Za-z]*d[A-Za-z]*)(?![\w-])", re.I)
SKIP_HOOKS = re.compile(
    rf"(?<![\w-])--no-v[a-z]*(?![\w-])|(?<![\w.-]){GIT}commit(?=\s)[^;&|\n]*\s-[A-Za-z]*n[A-Za-z]*(?![\w-])"
    r"|core\.hookspath|GIT_CONFIG_(?:COUNT|PARAMETERS|KEY|VALUE)",
    re.I,
)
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


READ_HINT = "to look at a file use the Read tool, to search use Grep: both check the path"
HEREDOC_HINT = ("; if only the text of a heredoc names it, write that file in a call of its own with the Write tool "
                "(a text for GitHub leaves it out)")


MESSAGE_ARG = re.compile(r"""(?<!\S)(?:-[A-Za-z]*[mtb]|--message|--title|--body|--grep)(?:=|\s+)(?:'[^']*'|"[^"]*")""")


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
    "gh pr": GH, "gh issue": GH, "gh release": GH, "grep": GREP, "egrep": GREP, "fgrep": GREP, "git grep": (NONE, *GREP[1:]),
    "rg": (NONE, r"-[ABCmtTgrEMj]|--(?:type|glob|context|max-count|color)",
           r"-[chilnopqsuvwxFHILNPSU]+|-[ABCm]?[0-9]+|--(?:hidden|no-ignore|files-with-matches|line-number|ignore-case)"),
    "jq": (NONE, NONE, r"-[rcesnMS]+"), "ls": (r"--ignore", NONE, r"-(?:(?![ITw])\w)+|--color"),
    "find": (r"-not -(?:path|name)", r"-(?:path|name|iname|type|maxdepth|mindepth|newer|mtime|size)", r"-print0?|-o|-prune|-empty"),
    "which": (NONE, NONE, r"-a"), "type": (NONE, NONE, NONE), "command -v": (NONE, NONE, NONE),
    "git check-ignore": (NONE, NONE, r"-[vq]+"),
}
FIRST_IS_TEXT = {"grep", "egrep", "fgrep", "git grep", "rg", "jq"}  # the pattern or the filter; of the next, every word is only a name
ONLY_NAMES = {"which", "type", "command -v", "git check-ignore"}
QUIET = re.compile(  # programs that run nothing they are given: their words stay, and are checked
    r"cd|cat|head|tail|wc|uniq|cut|echo|printf|true|pwd|diff|test|mkdir|touch|sha256sum"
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
    r"|tools/foundation/launch\.py tools\.(?!(?i:foundation))\w+ (?:check|report))"
    r"|cp(?: -[ap]+)? [\w./][\w./-]* /tmp/[\w-]+\.(?:py|toml|json|mk|md|txt|bak)")
NESTED = re.compile(rf"(?:~/|/)?(?:(?!(?:{NAME})/)[\w.-]+/)*\.claude/(?:worktrees|projects)/[\w-][\w.-]*(?=(?:/[^*?]*)?$)", re.I)
IN_GIT = re.compile(r"(?:^|[/=])\.git(?:/(?!\*)|$)", re.I)  # Git's own files hold messages, settings and hooks
SETS_UP = re.compile(r"(?:^|[ >/])(?:\.(?:\.|git)(?:/|$)|(?:\.git)?config$)", re.I)  # a redirect out of the folder or into such settings

COPIES = re.compile(  # with one of these words, such a file may replace a shared one or be lost, unless `cp` copies below a worktree
    r"(?!cp(?: -[apr]+)? [\w./][\w./-]* [\w./-]*\.claude/worktrees/[\w-]+/\.?\w[\w./-]*$)"
    r"(?!(?:unzip -l|git(?: -C \S+)? apply --check) [\w./][\w./-]*$)"  # these two only read
    rf"(?:.*\s)?(?:\S*/)?(?:cp|mv|ln|rsync|install|tar|unzip|tee|dd|patch|{GIT}apply|rm(?=.*\.claude/))(?!\S)", re.S)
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
    if READER.fullmatch(" ".join(value for _, value in words)):
        words = [("read", "read"), *words[1:]]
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
    if commands is None or any(any(".." in value.split("/") or IN_GIT.search(value) for _, value in words) or any(map(SETS_UP.search, into))
                               for _, words, into, _, _ in commands):
        return command
    plain = [" ".join(value for _, value in words) for _, words, _, _, _ in commands]
    copies = any(COPIES.match(line) and not READER.fullmatch(line) for line in plain) or LOSES.match(command)
    written = [spelled_out(words, copies) for _, words, _, _, _ in commands]
    messages = {found[1] for found in map(MESSAGE_FILE.match, plain) if found}
    lean, runs, saves, heredoc, planted, script = [], False, False, "", False, False
    for (before, words, _, saved, body), texts, line in zip(commands, written, plain, strict=True):
        less = carried(words, texts) if words else []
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
    if (runs and saves or script or None in lean and (heredoc or "$(" in command)  # what the command holds could be run or opened
            or any(map(GH_FILE.match, plain)) and names_data(heredoc)):  # or published
        return command
    if None in lean:
        lean = written
    return "".join(f"{before} {' '.join([*texts, *into])} "
                   for (before, _, into, _, _), texts in zip(commands, lean, strict=True)).strip()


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


FIND_REMOVES = {"-delete", "-exec", "-execdir", "-ok", "-okdir"}
TREE_PROGRAMS = {"rm", "mv", "chmod", "chown", "shred", "rsync"}  # they change what is under a folder they are given
SHELLS = {"sh", "bash", "zsh", "dash", "eval"}
LIMIT = 50_000  # files and matches looked at for one command; more is refused, so the hook never stalls
BUILT = {".venv", "__pycache__", "node_modules"}  # tool output: nothing of the project's own
BRACES = re.compile(r"\{([^{}]*,[^{}]*)\}")
QUOTED_BRACES = str.maketrans("{},", "\x01\x02\x03")  # a quoted brace expands nothing
PLAIN_BRACES = str.maketrans("\x01\x02\x03", "{},")
TOO_MANY = "this names too many files to check: name the folder or narrow the pattern"
FIND_WHY = "this find would remove or change protected files (the guard, policy.toml, hooks, sealed or private data)"


HEREDOC_START = re.compile(r"""<<(?!<)-?[ \t]*(?:'([^'\n]+)'|"([^"\n]+)"|(\\?)([^\s;&|<>()'"`]+))""")
SUBSTITUTED = re.compile(r"\$\(((?:[^()]|\([^()]*\))*)\)|`([^`]*)`")
BODY_READERS = SHELLS | {"ksh", "source", "."}  # programs that run the heredoc they are given


class Word:
    """One word as the shell reads it: `text` with the quotes gone, `pattern` with every quoted glob character escaped."""

    def __init__(self):
        self.text, self.pattern, self.respelled, self.redirected = "", "", False, False

    def add(self, chars, quoted):
        self.text += chars
        self.pattern += glob.escape(chars).translate(QUOTED_BRACES) if quoted else chars
        self.respelled |= quoted


def simple_commands(command):
    """The words of each simple command: split at operators outside quotes, comments dropped, redirect targets marked."""
    commands, words, word, quote, redirect, i = [], [], None, "", False, 0
    heredocs, line = [], 0  # (end word, expands) of the bodies after this line, and its first command

    def end_word():
        nonlocal word, redirect
        if word is not None:
            word.redirected, redirect = redirect, False
            words.append(word)
        word = None

    while i < len(command):
        char = command[i]
        if char == "\\" and quote != "'" and i + 1 < len(command):
            if command[i + 1] != "\n":
                word = word or Word()
                word.add(command[i + 1], True)
            i += 2
            continue
        if quote:
            if char == quote:
                quote = ""
            else:
                word.add(char, True)
        elif char in "'\"":
            quote, word = char, word or Word()
            word.respelled = True
        elif char == "#" and word is None:
            i = command.find("\n", i) if "\n" in command[i:] else len(command)
            continue
        elif char in " \t\r":
            end_word()
        elif char == ">" or (char == "&" and command[i + 1 : i + 2] == ">"):
            end_word()
            redirect = True
            while command[i + 1 : i + 2] in (">", "|", "&"):
                i += 1
        elif char == "<":
            end_word()
            if found := HEREDOC_START.match(command, i):
                heredocs.append((found[1] or found[2] or found[4], bool(found[4]) and not found[3]))
                i = found.end()
                continue
            while command[i + 1 : i + 2] == "<":
                i += 1
        elif char in ";&|\n()`":
            end_word()
            if char == "\n":
                run = any(  # any word, so a wrapper hides no shell; `.` only as the program
                    w.text.rsplit("/", 1)[-1] in BODY_READERS - {"."} or (w is c[0] and w.text == ".")
                    for c in [*commands[line:], words] for w in c
                )
                for end, expands in [] if run else heredocs:
                    if closed := re.compile(rf"^\t*{re.escape(end)}$", re.M).search(command, i + 1):
                        for found in SUBSTITUTED.finditer(command[i + 1 : closed.start()] if expands else ""):
                            commands += simple_commands(found[1] or found[2] or "")  # the body is data; these run
                        i = closed.end()
                heredocs, line = [], len(commands) + 1
            commands.append(words)
            words, redirect = [], False
        else:
            word = word or Word()
            word.add(char, False)
        i += 1
    end_word()
    return [c for c in [*commands, words] if c]


def braced(pattern):
    """The words the braces of a pattern expand to; a range, or more than 64 words, is read as `*`."""
    pattern = re.sub(r"\{[^{},]*\.\.[^{},]*\}", "*", pattern)
    out = [pattern]
    while any(BRACES.search(w) for w in out):
        found = [(w, BRACES.search(w)) for w in out]
        out = [w[: m.start()] + part + w[m.end() :] if m else w for w, m in found for part in (m[1].split(",") if m else [""])]
        if len(out) > 64:
            while BRACES.search(pattern):
                pattern = BRACES.sub("*", pattern)
            return [pattern]
    return out


def expanded(word, cwd):
    """(the paths a word names, whether they are glob matches), or (None, True) for too many of them."""
    paths, globbed = [], False
    for spelled in braced(word.pattern):
        spelled = re.sub(r"\[\[:\w+:\]\]", "?", spelled.translate(PLAIN_BRACES)).replace("[^", "[!")
        spelled = re.sub(r"^\$(PWD|\{PWD\})(?=/|$)", lambda _: glob.escape(cwd), spelled)
        if spelled.startswith("~"):
            spelled = os.path.expanduser(spelled)
        matches = []
        if GLOB_CHARS.search(spelled):
            found = glob.iglob(os.path.join(glob.escape(cwd), spelled), recursive=True)  # `**` as with globstar
            matches = list(itertools.islice(found, LIMIT + 1))
            if len(matches) > LIMIT:
                return None, True
        globbed |= bool(matches)
        paths += matches or [re.sub(r"\[([*?\[])\]", r"\1", spelled)]  # nothing matched: the word itself, unescaped
    return paths, globbed


def protected(path, roots):
    return any(refusal(fold(form), roots, True) for form in (os.path.normpath(path), os.path.realpath(path)))


class Scan:
    """What one command is judged with: the protected roots, the folders already walked and the files looked at."""

    def __init__(self, root):
        self.roots = roots_of(root) | {fold(p) for p in checkouts(root)}
        self.walked, self.seen = {}, 0


def protected_files(base, scan):
    """The files at or below `base` that an agent never writes; None when there are too many files to look at."""
    base = os.path.abspath(base)
    if base in scan.walked:
        return scan.walked[base]
    found = []
    for top, dirs, files in os.walk(base):
        dirs[:] = [d for d in dirs if d not in BUILT | {".git"}]
        scan.seen += len(files) + len(dirs)
        if scan.seen > LIMIT:
            return None
        found += [p for p in (os.path.join(top, f) for f in files) if protected(p, scan.roots)]
    scan.walked[base] = found
    return found


def find_names(texts):
    """The -name patterns that bound what a `find` reaches, or [] when something else can: every `-o` branch needs one
    before its action. A negated test only narrows; a negated group or `,` is not followed."""
    if "," in texts or any(texts[i + 1 : i + 2] == ["("] for i, t in enumerate(texts) if t in ("!", "-not")):
        return []
    names, branch, acted, unbounded = [], [], False, False
    for at, text in enumerate([*texts, "-o"]):
        if text in ("-o", "-or"):
            if unbounded or (acted and not branch) or not (branch or acted):
                return []
            names, branch, acted = names + branch, [], False
        elif text in FIND_REMOVES:
            unbounded |= not branch
            acted = True
        elif text in ("-name", "-iname") and at + 1 < len(texts) and texts[at - 1] not in ("!", "-not"):
            pattern = fold(texts[at + 1]).replace("[^", "[!")
            if "\\" not in pattern and "[[:" not in pattern:
                branch.append(pattern)
    return names


def find_removes(args, cwd, scan):
    """Refusal for a `find` (its arguments) that deletes, or runs a writing program on, a protected file."""
    texts = [a.text for a in args]
    runs = any(
        t in FIND_REMOVES - {"-delete"} and i + 1 < len(texts)
        and (SELF_WRITING.search(" ".join(texts[i + 1 :])) or texts[i + 1].rsplit("/", 1)[-1] in SHELLS)
        for i, t in enumerate(texts)
    )
    # -delete takes no full folder, so a plain `-type d` removes no file
    folders_only = [texts[i + 1 : i + 2] for i, t in enumerate(texts) if t == "-type"] == [["d"]]
    folders_only &= not {"!", "-not", "-o", "-or", ","} & set(texts)
    if not runs and ("-delete" not in texts or folders_only):
        return None
    starts = []
    for word in args:
        if word.text in ("-H", "-L", "-P") and not starts:
            continue
        if word.text.startswith(("-", "(", "!")):
            break
        starts.append(word)
    names = find_names(texts)
    for base in [p for w in starts for p in (expanded(w, cwd)[0] or ["."])] or ["."]:
        base = os.path.join(cwd, base)
        files = protected_files(base, scan)
        if files is None:
            return TOO_MANY
        for path in files:
            parts = [os.path.basename(os.path.abspath(base)), *os.path.relpath(path, base).split(os.sep)]
            if not names or any(fnmatch.fnmatchcase(fold(part), name) for part in parts for name in names):
                return FIND_WHY
    return None


def check_words(words, cwd, scan, root):
    """Refusal for one simple command, judged by the files its words name."""
    texts = [w.text for w in words]
    program = next((t.rsplit("/", 1)[-1] for t in texts if not re.match(r"\w+=", t) and t not in ("sudo", "env", "command")), "")
    for at, text in enumerate(texts):
        if text.rsplit("/", 1)[-1] == "find" and (why := find_removes(words[at + 1 :], cwd, scan)):
            return why
    named = {t.rsplit("/", 1)[-1].lower() for t in texts}  # any word: `sudo -u x rm`, `xargs -0 sh -c`
    if named & SHELLS:  # the script of `sh -c` and `eval`
        for text in texts[1:]:
            if " " in text and (why := check_resolved(text, cwd, root, scan)):
                return why
    bare = " ".join(t for t in texts if not re.search(r"\s", t))  # prose in one argument names no program
    writes = program != "git" and SELF_WRITING.search(SELF_RUN.sub("", bare))  # git pathspecs: restores_engine
    for word in words:
        if not (writes or word.redirected):
            continue
        values = [word]
        if found := re.match(r"(?:of=|--?[\w-]+=)(?=.)", word.pattern):
            values.append(value := Word())
            value.text, value.pattern, value.respelled = word.text[found.end() :], word.pattern[found.end() :], word.respelled
        for value in values:
            paths, globbed = expanded(value, cwd)
            scan.seen += len(paths or [])
            if paths is None or scan.seen > LIMIT:
                return TOO_MANY
            if not (globbed or value.respelled or paths != [value.text]):
                continue  # written plainly: the text patterns judge it
            for path in filter(None, paths):
                full = os.path.join(cwd, path)
                if "\0" not in path and protected(full, scan.roots):  # a name as it is: no `$VAR` in it is expanded
                    return SELF_WHY
                turned = any(re.match(r"--target|--del|--remove-source|-[a-su-z]*t", t) for t in texts) if "mv" in named else \
                    any(t.startswith(("--del", "--remove-source")) for t in texts)
                into = bool(named & {"mv", "rsync"}) and word is words[-1] and not turned  # a destination is added to, not replaced
                built = BUILT & set(Path(os.path.normpath(full)).parts[len(Path(cwd).parts) :])
                if named & TREE_PROGRAMS and not into and not built and "\0" not in path and os.path.isdir(full) \
                        and (below := protected_files(full, scan)) != []:
                    return TOO_MANY if below is None else SELF_WHY
    return None


def check_resolved(command, cwd, root, scan=None):
    """Refusal for a writing command judged by the files its words name: quotes read, braces and globs expanded in `cwd`."""
    commands = simple_commands(command)
    if not commands:
        return None
    scan = scan or Scan(root)
    return next(filter(None, (check_words(words, cwd, scan, root) for words in commands)), None)


def check_command(command):
    """Refusal text for a shell command, or None: as it is written, and with no separator in a quoted word."""
    return next(filter(None, map(check_text, dict.fromkeys((command, without_quoted_ends(command))))), None)


def check_text(text):
    bare = MESSAGE_ARG.sub(" ", text)  # what a commit message or PR title says is not a command (copier update, alias.x)
    if AGE_DECRYPT.search(text):
        return "decrypting is done by the unlock commands, run by a person (an agent never runs `age -d`)"
    if SKIP_HOOKS.search(text) or GIT_ALIAS.search(bare) or any(
            git_skips_hooks(seg) for seg in SEGMENT_END.split(text)):
        return ("the git hooks are not skipped or moved (--no-verify, git commit -n, core.hooksPath, a git alias): ask the owner "
                "(a commit message that names one goes into a file, `git commit -F file`)")
    if COMMANDS.search(text) or COPIER.search(bare):
        return "sealing, unlocking and approving run in a person's terminal, not under an agent"
    if CONFIG_WORD.search(text):
        return f"the approval store and identity files are for a person ({READ_HINT})"
    if KEY_WORD.search(text):
        return f"identity and key files are for a person ({READ_HINT})"
    if CD_WORD.search(text) or names_denied_folder(text):
        return ("the command names unlocked, private or original data, which is for a person "
                f"(a commit message that names it goes into a file, `git commit -F file`; a PR or issue text leaves it out; {READ_HINT})")
    if SEALED_WORD.search(text) and WRITING.search(re.sub(r"\d?>&\d", "", text)):
        return "sealed bundles change only through the seal commands, run by a person"
    if writes_self(text):
        return SELF_COMMAND_WHY
    return None


WORD_LEFT = r"(?:(?<![A-Za-z0-9])|(?-i:(?<=[a-z0-9])(?=[A-Z])))"  # a start, or a lower-to-upper camelCase step
WORD_RIGHT = r"(?:s?(?![A-Za-z0-9])|(?-i:(?<=[a-z0-9])(?=[A-Z])))"  # an end (a plural s allowed), or a camelCase step


def word_pattern(word):
    """Regex for one protected word as a whole part (scan.py uses it too)."""
    parts = r"[-_\s.]+".join(re.escape(part) for part in re.split(r"[-_\s.]+", word.strip()))
    return WORD_LEFT + parts + WORD_RIGHT


def word_hit(text, words):
    """Whether text holds one of the words as a whole part: `_`, `-`, `.`, `/`, spaces and a camelCase step separate parts, and a
    plural `s` counts, so `alarm_panel`, `the-alarm`, `alarmPanel` and `alarms` hit and `alarmist` does not. Case-insensitive."""
    return any(re.search(word_pattern(w), text, re.I) for w in words if isinstance(w, str) and w.strip())


def protected_words(policy):
    """policy.toml [identifiers] words (an owner-filled list of names that must not leave) and [scan] words (sealed words)."""
    return list(policy.get("identifiers", {}).get("words", [])) + list(policy.get("scan", {}).get("words", []))


def words_kept_here(root):
    """The words of .git/info/scan-words, which a person keeps out of the published policy.toml (in a worktree `.git` is a file, and
    the info folder is that of the main checkout). A file that cannot be read raises, which blocks the call."""
    git = subprocess.run(["git", "-C", str(root), "rev-parse", "--git-common-dir"], capture_output=True, text=True, timeout=5, check=False,
                         stdin=subprocess.DEVNULL).stdout.strip()
    try:
        lines = (Path(root) / (git or ".git") / "info" / "scan-words").read_text().splitlines()
    except FileNotFoundError:
        return []
    except (OSError, ValueError):
        raise ValueError(".git/info/scan-words cannot be read as text") from None
    return [line.strip() for line in lines if not line.startswith("#")]


HOLDS_WORD = "a protected word (policy.toml [scan] words or [identifiers] words, or .git/info/scan-words)"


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
PUBLISHING = re.compile(
    rf"(?<![\w.-]){GIT}(?:commit|branch|checkout|switch|push|tag|worktree)(?![\w-])|(?<![\w.-])gh(?![\w-])", re.I)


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


FILE_URI = re.compile(r"\s*file:(?://(?:localhost(?=/))?)?", re.I)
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
                paths.append(item)
                if FILE_URI.match(item):  # also as the file it names, with and without what may be a query or a fragment
                    file = FILE_URI.sub("", item)
                    paths += [unquote(file), unquote(re.split(r"[?#]", file)[0])]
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
        names_checkout = write and not changes and os.path.realpath(os.path.join(cwd, path)) in checkouts(root)
        found = check_path(path, cwd, write and not names_checkout, root)
        if found:
            return found
    return None


def decide(event, root=ROOT):
    """Refusal text for a tool event, or None to allow. Raises ValueError for a malformed event."""
    if not isinstance(event, dict):
        raise ValueError("the event is not an object")
    tool, tool_input, cwd = event.get("tool_name"), event.get("tool_input"), event.get("cwd")
    if not isinstance(tool, str) or not isinstance(tool_input, dict):
        raise ValueError("the event has no tool_name and tool_input")
    if tool in ("WebFetch", "WebSearch"):
        return check_outbound(tool, tool_input, None, root)
    known = tool in PATH_FIELD or tool in SEARCH_TOOLS or tool in SHELL_TOOLS
    if not known:
        return check_unrecognised(tool, tool_input, cwd, root)
    if not isinstance(cwd, str) or not os.path.isabs(cwd):
        raise ValueError("the event has no absolute cwd")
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
    command = text_field(tool_input, "command")
    text = command if tool == "PowerShell" else said(command)
    wrapped = WRAPPED_POWERSHELL if tool == "PowerShell" else WRAPPED
    readings = [(command, text)]
    if wrapped.search(text):  # and with the wrapped lines joined: as the shell does it, and with a space, so that no comment hides a word
        readings += [(wrapped.sub(rf"\1{glue}", command), wrapped.sub(rf"\1{glue}", text)) for glue in ("", " ")]
    for whole, text in readings:
        found = check_command(text) or (check_resolved(text, cwd, root) if tool != "PowerShell" else None)
        if found and re.search(r"<<\s*['\"]?\w", text):
            found += HEREDOC_HINT
        found = found or check_outbound(tool, {"command": whole}, text, root)
        if found:
            return found
    return None


def main(stream=None, root=ROOT):
    """0 allows, 2 blocks. Anything unexpected blocks: Claude Code lets a call through on every other failure status."""
    try:
        event = json.load(stream or sys.stdin)
        why = decide(event, root)
    except Exception as err:  # fail closed, whatever went wrong
        print(f"blocked: the guard could not read this tool call ({type(err).__name__}: {err})", file=sys.stderr)
        return 2
    if why:
        print(f"blocked: {why} (docs/guard.md)", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
