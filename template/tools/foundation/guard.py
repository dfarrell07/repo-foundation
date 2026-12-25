"""PreToolUse guard for Claude Code (`.claude/settings.json` runs it before every tool call). Shared file: change it in
repo-foundation. What is and is not enforced: docs/guard.md.

It decides by path and by tool class, and exits 2 (block) or 0 (allow):
- Read, Write, Edit, MultiEdit, NotebookEdit, LSP: the file path is resolved (`~`, `$HOME`, `..`, symlinks, case on macOS)
  and refused when a folder in it is `unlocked`, `private` or `originals` (in this project or in another checkout of it),
  or it is the approval store or an identity file (`~/.config/<project>`, `identity*`, `*.key`, `*.pem`). Writes into
  `sealed/` are refused too (reading ciphertext is fine), and so are writes to this guard and to `.claude/`.
- Glob, Grep: the search path and the glob text are checked the same way. A search whose path (or the fixed start of a glob) is
  another checkout's folder holding a protected folder, or is at or above a protected folder, is refused too.
- Any other tool: each field whose name has `path` in it, or ends in `file`, `source`, `destination`, `uri` or `target`, is
  checked like a file path (a `path` field that is not text is refused).
- Bash, Monitor, PowerShell: a coarse text check of the command (see `check_command`). Bash is a SOFT boundary: no shell parsing is
  claimed, so a determined command can slip past. The hard limits are file permissions, the OS and the unlock refusals.
- Malformed input (not JSON, wrong types, a missing field of a checked tool) is refused, and so is a crash.
Standard library only; run it as `python3 -I tools/foundation/guard.py < event.json`.
"""

import fnmatch
import glob
import json
import os
import re
import shlex
import subprocess
import sys
import tomllib
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[2]

PATH_FIELD = {
    "Read": "file_path", "Write": "file_path", "Edit": "file_path", "MultiEdit": "file_path", "NotebookEdit": "notebook_path",
    "LSP": "filePath",
}
WRITE_TOOLS = {"Write", "Edit", "MultiEdit", "NotebookEdit"}
SEARCH_TOOLS = {"Glob", "Grep"}
SHELL_TOOLS = {"Bash", "Monitor", "PowerShell"}
WRITING_TOOL_NAME = re.compile(r"write|edit|save|create|delete|remove|move|rename|append|patch|put", re.I)  # an unrecognised tool

DENIED_DIRS = {"unlocked", "private", "originals"}  # in any path, inside this project or outside it (another checkout)
SEALED_DIR = "sealed"  # readable (ciphertext), never written by an agent
KEY_NAMES = ("identity*", "*.key", "*.pem")  # matched against the file name, in any folder


def project_names(root):
    """(project name, env prefix) from policy.toml [repo]; the name picks ~/.config/<name>, the prefix <PREFIX>_CONFIG."""
    try:
        with open(Path(root) / "policy.toml", "rb") as f:
            repo = tomllib.load(f).get("repo", {})
    except (OSError, ValueError):
        repo = {}
    name = repo.get("name") or Path(root).resolve().name.lower()
    return name, repo.get("env_prefix") or re.sub(r"[^A-Z0-9]", "_", name.upper())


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
COPIER = re.compile(r"(?<![\w-])copier(?![\w-])[^;&|\n]*?(?<=\s)(?:update|copy|recopy)(?![\w-])", re.I)  # skips the downgrade check
GIT = r"git\s+(?:-\S+\s+(?:[^-\s;&|]\S*\s+)?)*"  # git, its options (some take a value: -C dir, -c k=v), then the command
SEALED_WORD = re.compile(r"(?<![\w.-])sealed/|/sealed(?![\w.-])", re.I)
SELF_WORD = re.compile(  # also bare: `cp x .claude`
    r"(?<![\w.-])\.(?:claude|githooks)(?![\w.-])|(?<![\w-])(?:(?<=foundation/)|(?<!\w/))(?:guard|seal|scan|history|drift|launch)\.py(?![\w-])"
    r"|\$\w+/(?:guard|seal|scan|history|drift|launch)\.py(?![\w-])"  # a folder in a variable may be the engine; tools/demo/scan.py is not
    r"|(?<![\w.-])(?:foundation\.mk|GNUmakefile|policy\.toml)(?![\w.-])"
    r"|(?<![\w.-])tools/foundation(?![\w.-])"  # the engine folder
    r"|(?<![\w-])(?<!\w/)tools/?(?![\w./*?\[{-])", re.I)  # and its parent (`git rm -r tools`), not tools/report.py or fix/tools
SELF_DIR = re.compile(r"(?<![\w.-])(?:cd|pushd)\s[^;&|\n]*(?:\.claude|\.githooks|tools/foundation)", re.I)  # later words are relative to it
SELF_RUN = re.compile(  # these read the engine: the guard on an event, checkers, the project's own command (`make check`), a copy to /tmp
    r"^\s*(?:\S*/)?python3?\s+(?:-[IP]\s+)*(?:\S*guard\.py(?![\w-])|-m\s+(?:ruff\s+check(?![^;&|\n]*\s--(?:fix|unsafe|output|add))|mypy|compileall)\s"
    r"|tools/foundation/launch\.py\s+tools\.(?!foundation)\w+\s)"
    r"|^\s*cp\s+(?:-[aprRfnv]+\s+)?[^\s$`-]\S*\s+/tmp/(?!\S*\.\.)[\w./-]+\s*$", re.I)
SELF_WRITING = re.compile(
    r"(?<![\w.-])(?:tee|cp|mv|rm|rmdir|dd|ln|touch|install|truncate|chmod|chown|shred|unlink|rsync|patch|perl|awk|python3?|curl|wget|node|tar|unzip|sponge)(?![\w.-])"
    rf"|(?<![\w.-]){GIT}(?:checkout|restore|reset|clean|apply|rm|mv|switch)(?![\w.-])|--output|--in-place"
    r"|(?<![\w.-])sed(?![\w.-])[^;&|\n]*\s-[A-Za-z]*i",
    re.I,
)
WRITING = re.compile(
    r"(?<![\d&])>|\b(?:tee|cp|mv|rm|rmdir|sed|dd|ln|touch|install|truncate|chmod|shred|unlink|rsync|perl|awk|python3?)\b"
    rf"|\b{GIT}(?:checkout|restore|reset|clean|apply|rm|mv|switch)\b",
    re.I,
)


ELSEWHERE = re.compile(r"\d?>&\d|\d?>>?\s*/(?:dev/null|tmp/(?!\S*\.\.)[\w./-]+)(?=[\s;&|)]|$)")  # a redirect that cannot reach sealed/


def plain_system_path(word):
    """Whether the word is a path under /tmp, /var, /usr, /opt, /etc or a macOS system folder that no `..`, brace, glob,
    variable or `~` can bend elsewhere. (A symlink made earlier in /tmp can still lead back into a project: a soft spot.)"""
    return (word.startswith("/") and not NOT_PLAIN.search(word) and ".." not in word.split("/")
            and bool(SYSTEM_PATH.match(os.path.normpath(word))))


LEAVES_OUT = re.compile(  # an option that keeps a command out of a folder, and `git check-ignore`
    r"""(?<!\S)(?:--(?:exclude|exclude-dir|ignore)[= ]|(?:-not|!|\\!) +-(?:path|name) +|"""
    r"""git +check-ignore +(?:-\w+ +)*)['"]?[\w./*-]+['"]?(?=\s|$)"""
    r"""|(?<!\S)-(?:path|name) +['"]?[\w./*-]+['"]? +-prune(?=\s|$)""")


def names_denied_folder(text):
    """Whether a word of the command is a path, or a bare unquoted word, that has a denied folder as one of its parts."""
    text = LEAVES_OUT.sub(" ", text)
    for token in TOKEN.findall(text):
        word = token.strip("'\"")
        if token[0] in "'\"" and "/" not in word:
            continue  # a quoted word without a slash is a pattern or prose, not a path
        if plain_system_path(word):
            continue  # /tmp/x/private/y, /private/var/folders/...
        if DENIED_DIRS & {part.casefold() for part in re.split(r"[/\\=,:{}\s()$`]", word)}:
            return True
    return False


ENGINE_NAMES = ("tools", "tools/foundation", "tools/foundation/guard.py")
WHOLE_TREE = {".", "./", ":/", "*", "./*"}


def reaches_engine(word):
    """Whether a path or pathspec word covers tools/foundation: `.`, `:/`, a glob that matches it (`t*/foundation`)."""
    word = re.sub(r"^:(?:\((?:top|glob|literal)[^)]*\)|/)", "", word) or "."
    if word.startswith((":!", ":^", ":(exclude")):
        return False
    word = word[2:] if word.startswith("./") and len(word) > 2 else word
    if word in WHOLE_TREE:
        return True
    if not re.search(r"[*?\[{]", word) or not re.search(r"[A-Za-z]", re.sub(r"\[[^\]]*\]|\{[^}]*\}", "", word)):
        return False
    return any(fnmatch.fnmatchcase(name, word.rstrip("/")) for name in ENGINE_NAMES)


def restores_engine(segment):
    """Whether a segment writes a pattern that reaches the engine, or restores the whole tree from another revision
    (`git checkout <rev> -- .`, `git restore --source=<rev> .`): either brings back an older guard."""
    try:
        words = shlex.split(segment)
    except ValueError:
        return False
    git = next((i for i, w in enumerate(words) if w.rsplit("/", 1)[-1] == "git"), None)
    if git is not None:
        i = git + 1
        while i < len(words) and words[i].startswith("-"):
            i += 2 if words[i] in GIT_OPTION_VALUE else 1
        sub, rest = (words[i], words[i + 1:]) if i < len(words) else ("", [])
        if sub in ("checkout", "restore", "reset", "rm", "mv", "clean", "apply", "switch"):
            before, _, after = (rest[:rest.index("--")], "--", rest[rest.index("--") + 1:]) if "--" in rest else (rest, "", [])
            specs = after or ([w for w in rest if not w.startswith("-")] if sub in ("restore", "rm", "mv", "clean") else [])
            fromrev = any(w == "-s" or w.startswith(("--source", "-s")) for w in rest if w.startswith("-")) if sub == "restore" else (
                sub == "checkout" and bool([w for w in before if not w.startswith("-")]) and bool(after))
            if sub in ("rm", "mv", "clean") or fromrev:
                if any(reaches_engine(w) for w in specs):
                    return True
    return False


def glob_names_engine(segment):
    try:
        words = shlex.split(segment)
    except ValueError:
        return False
    return any(re.search(r"[*?\[{]", w) and "$" not in w and reaches_engine(w) and w not in WHOLE_TREE for w in words)


# A worktree Claude Code made for an agent, and its own notes under ~/.claude/projects: neither is this project's settings folder
NESTED = re.compile(r"\.claude/(?:worktrees|projects)/(?!\.)[\w.-]+(?=[/\s'\");&|]|$)")
UPWARD = re.compile(r"(?<![\w.])\.\.(?![\w.])")  # a `..` can lead from a worktree back to the settings around it: then nothing is skipped


def writes_self(text):
    """Whether a command writes to the guard or `.claude/`: a redirect into it, or a writing command in a segment that names it
    (or that follows a `cd` into it). Reading it (cat, sed -n, git diff, running the guard on an event) is fine."""
    inside = False
    text = text if UPWARD.search(text) else NESTED.sub("nested", text)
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
    return bool(re.search(r"(?<![\w.-])sed(?![\w.-])", text)
                and re.search(r"(?:^|[\s;'\"{])w\s*['\"]?\S*(?:\.claude|\.githooks|(?:guard|seal|scan|history|drift|launch)\.py"
                              r"|foundation\.mk|GNUmakefile|policy\.toml)", text))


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
    """Whether a segment runs `git commit` with -n (also `-sn`), read with shell quoting: `git -C 'my dir' commit -n`. A segment
    that does not parse is left to the text patterns."""
    try:
        words = shlex.split(segment)
    except ValueError:
        return False
    for at, word in enumerate(words):
        if word.rsplit("/", 1)[-1] != "git":
            continue
        i = at + 1
        while i < len(words) and words[i].startswith("-"):
            i += 2 if words[i] in GIT_OPTION_VALUE else 1
        if i < len(words) and words[i] == "commit":
            for arg in words[i + 1:]:
                if arg == "--":
                    break
                if re.fullmatch(r"-[A-Za-z]*n[A-Za-z]*", arg) or re.match(r"--no-v", arg):
                    return True
    return False
READ_HINT = "to look at a file use the Read tool, to search use Grep: both check the path"


MESSAGE_ARG = re.compile(r"""(?<!\S)(?:-[A-Za-z]*[mtb]|--message|--title|--body|--grep)(?:=|\s+)(?:'[^']*'|"[^"]*")""")


# Text a command only carries: a quoted message of git and gh, and a quoted heredoc written to a text file (.md, .txt, .rst; one written
# to a script may run in the same command). Double quotes count only when the shell expands nothing in them.
PLAIN = r"[^\s;&|<>()'\"`$\\#]+"
GAP = r"[ \t]+"  # never a newline: the next line is another command
PROSE = r"""(?:'[^']*'|"[^"$`\\]*"|"\$\(cat <<'(?P<tag>\w+)'\n(?:(?!(?P=tag)\n).*\n)*(?P=tag)\n\s*\)")"""
GH_TEXT = r"gh +(?:pr|issue|release) +(?:create|comment|edit|review|close|merge)"
CARRIER = re.compile(
    rf"\s*(?:git +(?:-C +{PLAIN} +)?(?:commit|tag|log)|{GH_TEXT})(?:{GAP}(?=\S)(?:{PLAIN})?(?:{PROSE})?)*(?=[\s;&|]|$)")
GIT_TEXT = re.compile(rf"(?<=\s)(-[aesqv]*m|--message|--grep)(?:=|{GAP}){PROSE}")
GH_VALUE = re.compile(rf"(?<=\s)(-[bt]|--body|--title|--notes)(?:=|{GAP}){PROSE}")
HEREDOC = re.compile(
    rf"(?P<head>\s*(?:cat *>{{1,2}} *{PLAIN}\.(?:md|txt|rst) *<< *'(?P<a>\w+)'|cat *<< *'(?P<b>\w+)' *>{{1,2}} *{PLAIN}\.(?:md|txt|rst)"
    rf"|(?:git +commit|{GH_TEXT})(?:{GAP}{PLAIN})*{GAP}(?:-F|--file|--body-file) +- *<< *'(?P<c>\w+)'))[ ]*\n"
    r"(?s:.*?)(?<=\n)(?:(?P=a)|(?P=b)|(?P=c))(?=\n|$)")
SHELL_CHUNK = re.compile(r"""'[^']*'|"(?:\\.|[^"\\$`])*"|\\.|&&|\|\||[;&|\n]|(?:(?!\$['"])[^'"\\;&|\n<#])+|<(?!<)|(?<=[^\s;&|()])#""")


def without_prose(command):
    """The command with those texts left out. It stops at the first thing it is not sure of (a comment, another heredoc, an open
    quote, a substitution) and keeps the rest as written, so the checks see it."""
    out, at, start = [], 0, True
    while at < len(command):
        found = (HEREDOC.match(command, at) or CARRIER.match(command, at)) if start else None
        if found:
            part = found.groupdict().get("head") or (GH_VALUE if found[0].split()[0] == "gh" else GIT_TEXT).sub(r"\1 TEXT", found[0])
        else:
            found = SHELL_CHUNK.match(command, at)
            if not found:
                break
            part = found[0]
        start = part in (";", "&", "|", "&&", "||", "\n")
        out.append(part)
        at = found.end()
    return "".join(out) + command[at:]


def check_command(command):
    """Refusal text for a shell command, or None."""
    text = without_pattern(command)
    bare = MESSAGE_ARG.sub(" ", text)  # what a commit message or PR title says is not a command (copier update, alias.x)
    if AGE_DECRYPT.search(text):
        return "decrypting is done by the unlock commands, run by a person (an agent never runs `age -d`)"
    if SKIP_HOOKS.search(text) or GIT_ALIAS.search(bare) or any(git_skips_hooks(seg) for seg in SEGMENT_END.split(text)):
        return "the git hooks are not skipped or moved (--no-verify, git commit -n, core.hooksPath, a git alias): ask the owner"
    if COMMANDS.search(text) or COPIER.search(bare):
        return "sealing, unlocking and approving run in a person's terminal, not under an agent"
    if CONFIG_WORD.search(text):
        return f"the approval store and identity files are for a person ({READ_HINT})"
    if KEY_WORD.search(re.sub(r"(?<![\w./-])jq\s+(?:-[a-eg-zA-Z]+\s+)*'[^'/]*'", "jq", text)):  # `jq '.a.key'` names a field
        return f"identity and key files are for a person ({READ_HINT})"
    if CD_WORD.search(text) or names_denied_folder(text):
        return ("the command names unlocked, private or original data, which is for a person "
                f"(a commit message or PR body that names it counts: put it in a file, `git commit -F file`; {READ_HINT})")
    if SEALED_WORD.search(text) and WRITING.search(ELSEWHERE.sub("", text)):
        return "sealed bundles change only through the seal commands, run by a person"
    if writes_self(text):
        return SELF_COMMAND_WHY
    return None


SEARCH = re.compile(  # grep, rg or git grep up to its pattern; -f, -g, -ex, --regexp=x and long options without `=` end it
    r"""(\s*(?:git\s+grep|[ef]?grep|rg)(?:\s+(?:-[ABCm]\s*\d+|-t\s*\w+|-(?=\w)[AB-EHILPRSUVabchilnoqrsuvwxz]*e?|--(?!reg|fil)[\w-]+=[\w.*'"-]+|--))*\s+)"""
    r"""(?:'[^']*'|"[^"$`\\]*"|[^\s'"$`\\;&|<>()-][^\s'"$`\\;&|<>()]*)(?=\s|$)""")


def without_pattern(command):
    """The command without the pattern of each search in it: `grep -rn 'make seal' docs` runs nothing (the searched paths stay)."""
    for segment in quoted_segments(command):
        found = SEARCH.match(segment)
        if found:
            command = command.replace(segment, found[1] + "PATTERN" + segment[found.end():], 1)
    return command


def load_policy(root):
    try:
        with open(Path(root) / "policy.toml", "rb") as f:
            return tomllib.load(f)
    except (OSError, ValueError):
        return {}


WORD_LEFT = r"(?:(?<![A-Za-z0-9])|(?-i:(?<=[a-z0-9])(?=[A-Z])))"  # a start, or a lower-to-upper camelCase step
WORD_RIGHT = r"(?:s?(?![A-Za-z0-9])|(?-i:(?<=[a-z0-9])(?=[A-Z])))"  # an end (a plural s allowed), or a camelCase step


def word_pattern(word):
    """Regex for one protected word as a whole part. Copied in scan.py (this file runs alone): keep the two the same."""
    parts = r"[-_\s.]+".join(re.escape(part) for part in re.split(r"[-_\s.]+", word.strip()))
    return WORD_LEFT + parts + WORD_RIGHT


def word_hit(text, words):
    """Whether text holds one of the words as a whole part: `_`, `-`, `.`, `/`, spaces and a camelCase step separate parts, and a
    plural `s` counts, so `alarm_panel`, `the-alarm`, `alarmPanel` and `alarms` hit and `alarmist` does not. Case-insensitive."""
    return any(re.search(word_pattern(w), text, re.I) for w in words if isinstance(w, str) and w.strip())


def protected_words(policy):
    """policy.toml [identifiers] words (an owner-filled list of names that must not leave) and [scan] words (sealed words)."""
    return list(policy.get("identifiers", {}).get("words", [])) + list(policy.get("scan", {}).get("words", []))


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


OUTBOUND = re.compile(r"(?<![\w.-])(?:curl|wget)(?![\w-])", re.I)
MENTION = re.compile(  # a segment that searches for, looks up or installs curl; no substitution, comment or option that runs a program
    r"\s*(?:git\s+(?:commit|log|grep)|[ef]?grep|rg|which|type|command\s+-v|(?:sudo\s+)?(?:apt|apt-get|dnf|brew)\s+(?:-y\s+)?install)\s"
    r"(?!(?:.*\s)?(?:#|--pre|-O|--open))(?:[^$`<>]|>(?!\())*\Z", re.S)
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
    words = protected_words(policy)
    if tool == "WebFetch":
        url = text_field(tool_input, "url")
        if not host_allowed(url_host(url), policy):
            return "fetching a page sends text out: list its host under [net] allow in policy.toml (a person edits it)"
        if word_hit(" ".join(str(v) for v in tool_input.values()), words):
            return "the request holds a protected word (policy.toml [scan] words or [identifiers] words)"
        return None
    if tool == "WebSearch":
        if "websearch" not in [str(a).casefold() for a in policy.get("net", {}).get("allow", [])]:
            return "a web search sends text out: list \"websearch\" under [net] allow in policy.toml (a person edits it)"
        if word_hit(" ".join(str(v) for v in tool_input.values()), words):
            return "the search holds a protected word (policy.toml [scan] words or [identifiers] words)"
        return None
    if command is None:
        return None
    if GH_GIST.search(command):
        return "a gist publishes text: a person does that"
    segments = [seg for seg in quoted_segments(command) if OUTBOUND.search(seg) and not MENTION.match(seg)]
    if segments:
        if "\n" in command or WEB_ENV.search(command) or not all(web_command_ok(seg, policy) for seg in segments):
            return ("curl and wget send text out: give them only flags and URLs on a host listed under [net] allow in policy.toml "
                    "(a person edits it), only listed flags, no bare hosts, no config, proxy or connect-to settings")
    if (OUTBOUND.search(command) or PUBLISHING.search(command)) and word_hit(tool_input["command"], words):  # messages too
        return ("the command holds a protected word (policy.toml [scan] words or [identifiers] words) in a commit message, branch name, "
                "web request or PR text: leave it out")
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


PATH_KEY = re.compile(r"path", re.I)
PATH_LIKE_LAST_WORD = {"file", "files", "source", "sources", "destination", "destinations", "uri", "uris", "target", "targets"}


def path_like(key):
    """Whether a field name says it holds a path: `path` anywhere in it, or `file`, `source`, `destination`, `uri` or
    `target` as its last word (`file`, `sourceFile`, `dest_uri`, not `file_text` or `profile`)."""
    if PATH_KEY.search(key):
        return "path"
    words = re.findall(r"[a-z]+", re.sub(r"(?<=[a-z])(?=[A-Z])", "_", key).casefold())
    return "like" if words and words[-1] in PATH_LIKE_LAST_WORD else None


def check_unrecognised(tool, tool_input, cwd, root):
    """A tool this guard does not know (MCP, a later addition): every field that looks like a path is checked as one. A
    field with `path` in its name that is not text (or a list of text) is refused; for the other names, other types are skipped."""
    paths = []
    for key, value in tool_input.items():
        kind = path_like(key)
        if not kind:
            continue
        values = value if isinstance(value, list) else [value]
        for item in values:
            if item is None or item == "" or (kind == "like" and re.match(r"https?://", str(item), re.I)):
                continue  # an optional field left out, the top folder, a web address
            if isinstance(item, str):
                paths.append(item)
            elif kind == "path":
                raise ValueError(f"the tool call's {key} is not text")
    if not paths:
        return None  # nothing path-like to check
    if not isinstance(cwd, str) or not os.path.isabs(cwd):
        raise ValueError("the event has no absolute cwd")
    write = bool(WRITING_TOOL_NAME.search(tool))
    for path in paths:
        found = check_path(path, cwd, write, root)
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
    said = without_prose(command)
    return check_command(said) or check_outbound(tool, tool_input, said, root)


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
