"""Run a module of this repository without the repository on the module path first (shared engine file: change it in repo-foundation).

`python -m tools.foundation` puts the current directory at the front of sys.path, so a file `shlex.py` or `tomllib.py` planted
in the repository would be imported by the checker in place of the standard library. Run this file instead, as
`python -I -P tools/foundation/launch.py tools.foundation <args>` (-I: no PYTHON* variables and no user site; -P: no script folder
or current directory on the path): only the folder `tools` of the repository is made known, so `tools.*` is found and nothing
in the repository shadows another module."""

import os
import runpy
import sys
import types
from importlib.machinery import FileFinder, SourceFileLoader

TOOLS = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class Source(SourceFileLoader):
    """A git-ignored `__pycache__` could hold a .pyc that matches its source's size and mtime and runs in place of the reviewed source."""

    def path_stats(self, path):
        raise OSError  # then Python neither reads nor writes bytecode for it


def in_tools(folder):
    """Python takes a compiled `scan.cpython-312-darwin.so` before scan.py: here only a .py file is a module."""
    if not (folder + os.sep).startswith(TOOLS + os.sep):
        raise ImportError
    return FileFinder(folder, (Source, [".py"]))


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit("usage: launch.py MODULE [ARGS]")
    sys.path_hooks.insert(0, in_tools)
    # Only the folder `tools` is found, not the top of the repository: the standard library tries modules that this system lacks (`msvcrt`),
    # so a file of that name there would run, and a `tools.py` or a `tools` in the venv would be taken for the folder.
    tools = types.ModuleType("tools")
    tools.__path__ = [TOOLS]
    sys.modules["tools"] = tools
    module = sys.argv.pop(1)
    sys.argv[0] = module
    runpy.run_module(module, run_name="__main__", alter_sys=True)
