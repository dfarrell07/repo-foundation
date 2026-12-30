"""Run the tests side by side, each in a process of its own: a few of them run a project's whole gate, one after another too long for CI.

    make test    or for some: .venv/bin/python scripts/run_tests.py <part of a test's name>
"""

import os
import subprocess
import sys
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LIMIT = 900  # seconds for one test


def names(suite):
    for test in suite:
        if isinstance(test, unittest.TestSuite):
            yield from names(test)
        else:
            yield test.id()


def run(name):
    try:
        done = subprocess.run([sys.executable, "-m", "unittest", name], cwd=ROOT, env={**os.environ, "PYTHONPATH": f"{ROOT}:{ROOT / 'tests'}"},
                              capture_output=True, text=True, check=False, timeout=LIMIT)
    except subprocess.TimeoutExpired:
        return name, f"took more than {LIMIT} s"
    return name, (done.stderr or f"exit status {done.returncode}") if done.returncode else ""


if __name__ == "__main__":
    sys.path.insert(0, str(ROOT))
    found = [name for name in names(unittest.defaultTestLoader.discover(str(ROOT / "tests"))) if not sys.argv[1:] or sys.argv[1] in name]
    with ThreadPoolExecutor(os.cpu_count()) as pool:
        failed = [(name, output) for name, output in pool.map(run, found) if output]
    for name, output in failed:
        print(f"{name}\n{output}", file=sys.stderr)
    print(f"{len(found)} tests, {len(failed)} failed")
    sys.exit(bool(failed) or not found)
