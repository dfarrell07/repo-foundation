"""Run a module of this repository without the repository on the module path first (shared engine file: change it in repo-foundation).

`python -m tools.foundation` puts the current directory at the front of sys.path, so a file `shlex.py` or `tomllib.py` planted
in the repository would be imported by the checker in place of the standard library. Run this file instead, as
`python -I -P tools/foundation/launch.py tools.foundation <args>` (-I: no PYTHON* variables and no user site; -P: no script folder
or current directory on the path): the repository root is appended after the standard library, so `tools.*` is found and nothing
in it shadows a standard module. Bytecode is read from and written to a private temporary folder, never from the repository."""

import atexit
import os
import runpy
import shutil
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit("usage: launch.py MODULE [ARGS]")
    # Bytecode: a git-ignored `__pycache__` in the repository could hold a .pyc that matches its source's size and mtime and runs
    # in place of the reviewed source. A private, empty cache folder is the only place Python reads or writes bytecode from.
    cache = tempfile.mkdtemp(prefix="foundation-pyc-")
    atexit.register(shutil.rmtree, cache, True)
    sys.pycache_prefix = cache
    sys.path.append(ROOT)
    module = sys.argv.pop(1)
    sys.argv[0] = module
    runpy.run_module(module, run_name="__main__", alter_sys=True)
