"""Tracked-file policy: what may be committed (policy.toml [files]). One data file, used by the hook, CI and `make check`."""

import fnmatch
import os
import re
import subprocess
import tomllib
from pathlib import Path


def load(path):
    try:
        with open(path, "rb") as f:
            return tomllib.load(f)
    except tomllib.TOMLDecodeError as e:
        from .seal import SealError
        raise SealError(f"{path} is not valid TOML: {e}") from e


def _match(pattern, path):
    """A pattern without "/" matches the basename. With "/": "**/" is zero or more directories, "**" anything including
    "/", "*" anything but "/", "?" one character but "/"."""
    if "/" not in pattern:
        return fnmatch.fnmatchcase(path.rsplit("/", 1)[-1], pattern)
    out, i = "", 0
    while i < len(pattern):
        if pattern.startswith("**/", i):
            out += "(?:.*/)?"
            i += 3
        elif pattern.startswith("**", i):
            out += ".*"
            i += 2
        elif pattern[i] == "*":
            out += "[^/]*"
            i += 1
        elif pattern[i] == "?":
            out += "[^/]"
            i += 1
        else:
            out += re.escape(pattern[i])
            i += 1
    return re.fullmatch(out, path, re.S) is not None  # re.S: a file name may hold a newline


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


def violations(paths, files_policy, root=None):
    """Problems for these repo-relative paths: not allowed, denied, or over the size cap. Case-insensitive globs."""
    allow = [a.lower() for a in files_policy["allow"]]
    deny = [d.lower() for d in files_policy.get("deny", [])]
    cap = int(files_policy.get("max_mib", 10)) * 1024 * 1024
    out = []
    for p in paths:
        low = p.lower()
        if shadows_makefile(p):
            out.append(f"{p}: denied by policy (make reads it before Makefile)")
        elif low.startswith(".venv/"):
            out.append(f"{p}: denied by policy (each checkout makes its own .venv, and what is in it runs with every command)")
        elif "unlocked" in low.split("/")[:-1]:  # whatever the pull request's own policy.toml says
            out.append(f"{p}: denied by policy (unlocked data is never committed)")
        elif any(_match(d, low) for d in deny):
            out.append(f"{p}: denied by policy")
        elif not any(_match(a, low) for a in allow):
            hint = ' (add "*.sealed-to" to allow; policy.toml is not updated by copier update)' if low.endswith(".sealed-to") else ""
            out.append(f"{p}: not allowed by policy.toml [files] allow{hint}")
        elif root is not None and _size(Path(root) / p) > cap:
            out.append(f"{p}: larger than {files_policy.get('max_mib', 10)} MiB")
    return out
