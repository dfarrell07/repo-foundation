"""Run the tests side by side, each in a process of its own: a few of them run a project's whole gate, one after another too long for CI.

    make test    or for some: .venv/bin/python scripts/run_tests.py <part of a test's name> ...  (engine/ for all of the engine's)

tests/ holds the template's own tests. tests/engine/ holds those of the engine, which judge the project that they lie in: they run in a
project rendered from this working tree, here and not in each project, where CI proves the engine's files to be a release's.
"""

import os
import shutil
import subprocess
import sys
import tempfile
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


def rendered(folder):
    """A project in `folder` with the engine's tests in its tests/. Its units folder is not the one that the engine takes by default."""
    from test_render import COPIER, git_init, sh, snapshot_template
    snapshot_template(folder / "template")
    project = folder / "project"
    project.mkdir()
    git_init(project)
    answers = ("project_name=demo", "sealed=true", "private_files=false", "units_dir=plots")
    sh([*COPIER, "copy", "--trust", "--defaults", "--quiet", *(f"-d{a}" for a in answers), str(folder / "template"), str(project)], project)
    sh(["git", "add", "-A"], project)
    sh(["git", "commit", "-qm", "Add the foundation"], project)
    shutil.copytree(ROOT / "tests" / "engine", project / "tests", ignore=shutil.ignore_patterns("__pycache__"))
    return project


def run(job):
    home, name = job
    # a make in a test is not one below this repository's own, which would announce the folders it enters
    env = {name: value for name, value in os.environ.items() if name not in ("MAKELEVEL", "MAKEFLAGS", "MFLAGS")}
    env |= {"PYTHONPATH": f"{home}:{home / 'tests'}", "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1",
            # not the developer's hooks, ignore file, or settings that a launcher hands down
            "GIT_CONFIG_PARAMETERS": "", "GIT_CONFIG_COUNT": "0", "XDG_CONFIG_HOME": os.devnull}
    try:
        done = subprocess.run([sys.executable, "-m", "unittest", name], cwd=home, env=env, capture_output=True, text=True, check=False,
                              timeout=LIMIT)
    except subprocess.TimeoutExpired:
        return name, f"took more than {LIMIT} s"
    return name, (done.stderr or f"exit status {done.returncode}") if done.returncode else ""


def main(wanted):
    with tempfile.TemporaryDirectory() as tmp, ThreadPoolExecutor(os.cpu_count()) as pool:
        sys.path[:0] = [str(ROOT), str(ROOT / "tests")]
        homes = (ROOT, rendered(Path(tmp).resolve()))
        found = [(home, name) for home in homes for name in names(unittest.TestLoader().discover(str(home / "tests")))
                 if not wanted or any(part in ("" if home == ROOT else "engine/") + name for part in wanted)]
        failed = [(name, output) for name, output in pool.map(run, found) if output]
    for name, output in failed:
        print(f"{name}\n{output}", file=sys.stderr)
    print(f"{len(found)} tests, {len(failed)} failed")
    return bool(failed) or not found


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
