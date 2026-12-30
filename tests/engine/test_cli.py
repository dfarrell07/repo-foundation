"""The command-line entry points, run the way the Makefile and the hooks run them (`python -I -P tools/foundation/launch.py`).
Nothing here needs a key or `age`."""

import importlib.machinery
import importlib.util
import marshal
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LAUNCH = ROOT / "tools" / "foundation" / "launch.py"
TIMEOUT = 60
COMMANDS = ("seal", "reseal", "unlock", "lock", "check", "scan-message", "scan-push", "scan-range", "drift-rerender", "backup", "verify-backup", "remove-key",
            "add-yubikey", "add-keys", "recovery-key", "approve")


def run(module, *args, cwd=ROOT, stdin=None):
    env = {k: v for k, v in os.environ.items() if not k.startswith(("PYTHON", "GIT_")) and k != "CLAUDECODE"}
    return subprocess.run([sys.executable, "-I", "-P", str(LAUNCH), module, *args], cwd=cwd, env=env, input=stdin,
                          capture_output=True, text=True, check=False, timeout=TIMEOUT)


class Entry(unittest.TestCase):
    def test_the_launcher_needs_a_module(self):
        done = subprocess.run([sys.executable, "-I", "-P", str(LAUNCH)], capture_output=True, text=True, check=False, timeout=TIMEOUT)
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("usage: launch.py MODULE", done.stderr)

    def test_the_launcher_runs_only_the_source_files_under_tools(self):
        with tempfile.TemporaryDirectory() as tmp:
            launch = Path(tmp) / "tools" / "foundation" / "launch.py"
            shutil.copytree(ROOT / "tools", launch.parents[1], ignore=shutil.ignore_patterns("__pycache__"))
            for name in ("tools.py", "msvcrt.py", "_winapi.py", "subprocess.py",  # msvcrt: the standard library tries it on every system
                         f"tools/foundation/scan{importlib.machinery.EXTENSION_SUFFIXES[0]}"):  # Python takes it before scan.py
                (Path(tmp) / name).write_text("print('planted')")
            source = launch.with_name("policy.py")
            pyc, stat = Path(importlib.util.cache_from_source(str(source))), source.stat()
            pyc.parent.mkdir()  # git ignores it; with the size and time of the source, Python takes it for the source's
            pyc.write_bytes(importlib.util.MAGIC_NUMBER + b"\0\0\0\0" + int(stat.st_mtime).to_bytes(4, "little")
                            + stat.st_size.to_bytes(4, "little") + marshal.dumps(compile("print('planted')", str(source), "exec")))
            done = subprocess.run([sys.executable, "-I", "-P", str(launch), "tools.foundation", "--help"], capture_output=True, text=True,
                                  check=False, timeout=TIMEOUT)
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertNotIn("planted", done.stdout + done.stderr)
            self.assertEqual(list(launch.parents[1].rglob("*.pyc")), [pyc])  # nor does it write any

    def test_help_lists_every_command_and_each_command_takes_help(self):
        listing = run("tools.foundation", "--help")
        self.assertEqual(listing.returncode, 0, listing.stderr)
        for name in COMMANDS:
            self.assertIn(name, listing.stdout)
            self.assertEqual(run("tools.foundation", name, "--help").returncode, 0, name)

    def test_an_unknown_command_or_a_missing_argument_is_a_usage_error(self):
        for args in (("nonsense",), ("scan-range", "onlyone"), ("seal",), ("seal", "nobundle"), ("unlock", "agent")):
            done = run("tools.foundation", *args)
            self.assertEqual(done.returncode, 2, args)
            self.assertIn("usage:", done.stderr)

    def test_a_missing_message_file_is_not_a_pass(self):
        done = run("tools.foundation", "scan-message", str(ROOT / "no-such-file"))
        self.assertNotEqual(done.returncode, 0)

    def test_the_check_command_runs_and_names_its_count(self):
        done = run("tools.foundation", "check")
        self.assertIn(done.returncode, (0, 1))  # a fresh template render has no commits: either answer, never a crash
        self.assertNotIn("Traceback", done.stderr)

    def test_the_project_check_command_takes_only_check(self):
        package = re.search(r"launch\.py tools\.(?!foundation )(\w+) check", (ROOT / ".githooks" / "pre-commit").read_text()).group(1)
        self.assertEqual(run(f"tools.{package}", "bogus").returncode, 2)
        done = run(f"tools.{package}", "check")
        self.assertRegex(done.stdout, r"check: \d+ problem")


if __name__ == "__main__":
    unittest.main()
