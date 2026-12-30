"""Run a module of this repository without the repository on the module path first (shared engine file: change it in repo-foundation).

`python -m tools.foundation` puts the current directory at the front of sys.path, so a file `shlex.py` or `tomllib.py` planted
in the repository would be imported by the checker in place of the standard library. Run this file instead, as
`python -I -P tools/foundation/launch.py tools.foundation <args>` (-I: no PYTHON* variables and no user site; -P: no script folder
or current directory on the path): only the folder `tools` of the repository is made known, so `tools.*` is found and nothing
in the repository shadows another module. Bytecode is read from and written to a private temporary folder, never from the repository."""

import atexit
import os
import runpy
import shutil
import sys
import tempfile
import types

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit("usage: launch.py MODULE [ARGS]")
    # Bytecode: a git-ignored `__pycache__` in the repository could hold a .pyc that matches its source's size and mtime and runs
    # in place of the reviewed source. A private, empty cache folder is the only place Python reads or writes bytecode from.
    cache = tempfile.mkdtemp(prefix="foundation-pyc-")
    atexit.register(shutil.rmtree, cache, True)
    sys.pycache_prefix = cache
    # Only the folder `tools` is found, not the top of the repository: the standard library tries modules that this system lacks (`msvcrt`),
    # so a file of that name there would run, and a `tools.py` or a `tools` in the venv would be taken for the folder.
    tools = types.ModuleType("tools")
    tools.__path__ = [os.path.join(ROOT, "tools")]
    sys.modules["tools"] = tools
    module = sys.argv.pop(1)
    sys.argv[0] = module
    runpy.run_module(module, run_name="__main__", alter_sys=True)
