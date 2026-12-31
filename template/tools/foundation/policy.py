"""Tracked-file policy: what may be committed, for the hooks, CI and `make check`. Every project has the lists below; [files] in its
policy.toml adds its own patterns to them, and `without` names those of ALLOW that it does not take."""

import fnmatch
import os
import re
import subprocess
import tomllib
from pathlib import Path

# Globs, whatever the case: a pattern without "/" matches the basename, one with "/" the full path; "*" never crosses "/", "**/" matches
# zero or more directories. A path passes when a pattern of an allow list matches it and none of a deny list does.
ALLOW = ("*.md", "*.toml", "*.py", "*.sh", "*.yml", "*.yaml", "*.age", "*.recipients", "*.sealed-to", "Makefile", ".gitignore",
         ".gitattributes", ".githooks/*", ".claude/settings.json", "tools/foundation/settings.json", "foundation.manifest", "foundation.mk",
         ".foundation-managed", "requirements*.txt", "requirements*.in")
DENY = ("**/private/**", "**/originals/**", "**/unlocked/**", "*.pem", "*.key", "**/identity*")
MAX_MIB = 5
# A project that holds no sealed data has no check that watches these, so no wildcard of its own allows one: `allow` names each such file.
SEALED = ("*.age", "*.recipients", "*.sealed-to")


def answers():
    """`sealed` and `private_files`, as the project answered the template's questions. In a shared file, where no edit passes CI."""
    with open(Path(__file__).with_name("project.toml"), "rb") as f:
        return tomllib.load(f)


def managed():
    """The release's own files, which every project tracks, whatever it says in `without`."""
    listed = Path(__file__).parents[2] / ".foundation-managed"  # none in the template itself
    lines = listed.read_text().splitlines() if listed.exists() else []
    return [line for line in lines if line and not line.startswith("#")]


def load(path):
    """policy.toml, with the lists of every project in front of its own."""
    try:
        with open(path, "rb") as f:
            found = tomllib.load(f)
    except tomllib.TOMLDecodeError as e:
        from .seal import SealError
        raise SealError(f"{path} is not valid TOML: {e}") from e
    files = found.setdefault("files", {})
    files["named"] = [a for a in files.get("allow", []) if not set("*?[") & set(a)]
    files["allow"] = [*(a for a in ALLOW if a not in files.get("without", [])), *files.get("allow", []), *managed()]
    files["deny"] = [*DENY, *files.get("deny", [])]
    files["unsealed"] = () if answers()["sealed"] else SEALED
    files.setdefault("max_mib", MAX_MIB)
    return found


GITHUB = re.compile(r"(?:https://(?:[^/@]*@)?|(?:ssh://)?[\w-]+@(?:ssh\.)?)github\.com(?::\d+/|[:/])([\w.-]+/[\w.-]+?)(?:\.git)?/?", re.I)


def why_not_private(url):
    """Why files that must stay private may not be pushed to `url`, or None. GitHub is asked without signing in, as a stranger would: it
    answers 401 or 404 for a private repository and for one that is not there. The address is not repeated: it may hold a token."""
    found = GITHUB.fullmatch(url or "")
    if not found:
        return "this address is not on github.com, and only there can the hook ask who may read a repository"
    from urllib import error, request
    try:
        with request.urlopen(f"https://github.com/{found[1]}.git/info/refs?service=git-upload-pack", timeout=30) as answer:
            status = answer.status
    except error.HTTPError as e:
        status = e.code
    except OSError as e:
        return f"GitHub could not be asked whether {found[1]} is private ({e})"
    if status in (401, 404):
        return None
    return f"everybody can read {found[1]}" if status == 200 else f"GitHub answered {status} when asked whether {found[1]} is private"


WILD = {"**/": "(?:.*/)?", "**": ".*", "*": "[^/]*", "?": "[^/]"}


def _match(pattern, path):
    """Whether a glob, as the comment above ALLOW explains it, matches the path."""
    if "/" not in pattern:
        return fnmatch.fnmatchcase(path.rsplit("/", 1)[-1], pattern)
    regex = re.sub(r"\*\*/|\*\*|[*?]|[^*?]+", lambda part: WILD.get(part[0]) or re.escape(part[0]), pattern)
    return re.fullmatch(regex, path, re.S) is not None  # re.S: a file name may hold a newline


def tracked(root):
    out = subprocess.run(["git", "-C", str(root), "ls-files", "-z"], check=True, capture_output=True, text=True,
                         errors="surrogateescape").stdout  # a name need not be UTF-8
    return [p for p in out.split("\0") if p]


def _size(path):
    try:
        st = os.lstat(path)
    except OSError:
        return 0
    return st.st_size


def shadows_makefile(path):
    """Whether this path is a file GNU make reads before the project's Makefile: `GNUmakefile` in any case, or a lowercase
    `makefile` (the check is case-exact here: policy globs fold case, so they cannot tell it from `Makefile`)."""
    name = path.rsplit("/", 1)[-1]
    return name.lower() == "gnumakefile" or name == "makefile"


def max_bytes(files_policy):
    return int(files_policy["max_mib"]) * 1024 * 1024


def violations(paths, files_policy, root=None):
    """Problems for these repo-relative paths: not allowed, denied, or over the size cap. Case-insensitive globs."""
    allow = [a.lower() for a in files_policy["allow"]]
    cap = max_bytes(files_policy)
    named = [a.lower() for a in files_policy.get("named", [])]

    def unsealed(low):
        return () if any(_match(a, low) for a in named) else files_policy.get("unsealed", ())

    out = []
    for p in paths:
        low = p.lower()
        if shadows_makefile(p):
            out.append(f"{p}: denied by policy (make reads it before Makefile)")
        elif low.startswith(".venv/"):
            out.append(f"{p}: denied by policy (each checkout makes its own .venv, and what is in it runs with every command)")
        elif hit := next((d for d in [*files_policy["deny"], *unsealed(low)] if _match(d.lower(), low)), None):
            out.append(f"{p}: denied by policy ({hit}): such a file stays out of git")
        elif not any(_match(a, low) for a in allow):
            kind = "*" + Path(p).suffix if Path(p).suffix else p
            out.append(f"{p}: not allowed by policy.toml: if files like it belong here, "
                       f"a person adds \"{kind}\" to allow under [files] in policy.toml")
        elif root is not None and _size(Path(root) / p) > cap:
            out.append(f"{p}: larger than {files_policy['max_mib']} MiB")
    return out
