"""The commit hook end to end: a scratch copy of this project as a real git repository (a bare origin and a clone) with
the installed hooks, so a refusal is what git does and not what a unit test of policy.py says. All fixtures are invented
and nothing here needs a key or `age`."""

import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SKIP = shutil.ignore_patterns(".git", ".venv", "__pycache__", "unlocked", "private", "originals")
PACKAGE = next(p.name for p in sorted((ROOT / "tools").iterdir()) if p.is_dir() and p.name not in ("foundation", "__pycache__"))
UNIT = "e2e-unit"


class Repo:
    """One checkout with its own HOME and no global git config, so the developer's hooks and identity never leak in."""

    def __init__(self, path, home):
        self.path = Path(path)
        self.env = {
            **{k: v for k, v in os.environ.items() if not k.startswith("GIT_") and k not in ("CLAUDECODE", "PYTHONPATH")},
            "HOME": str(home), "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid",
            "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid",
        }

    def git(self, *args):
        return subprocess.run(["git", *args], cwd=self.path, env=self.env, capture_output=True, text=True, check=False)

    def ok(self, *args):
        done = self.git(*args)
        assert done.returncode == 0, f"git {args}: {done.stderr}"
        return done.stdout.strip()

    def write(self, rel, text="x\n"):
        target = self.path / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text) if isinstance(text, str) else target.write_bytes(text)

    def commit(self, message="e2e", *flags):
        return self.git("commit", "-q", *flags, "-m", message)

    def check(self):
        """What CI runs: the project's own check over the working tree."""
        return subprocess.run([sys.executable, "-m", f"tools.{PACKAGE}", "check"], cwd=self.path, env=self.env,
                              capture_output=True, text=True, check=False)


class HookCase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name).resolve()
        (self.tmp / "home").mkdir()
        self.origin = self.tmp / "origin.git"
        subprocess.run(["git", "init", "-q", "--bare", "-b", "main", str(self.origin)], check=True)
        seed = self.tmp / "seed"
        shutil.copytree(ROOT, seed, ignore=SKIP)
        (seed / "tests" / "__pycache__").mkdir(exist_ok=True)
        self.seed = Repo(seed, self.tmp / "home")
        self.seed.ok("init", "-q", "-b", "main")
        self.seed.ok("add", "-A")
        self.seed.ok("commit", "-q", "--no-verify", "-m", "base")
        self.seed.ok("remote", "add", "origin", str(self.origin))
        self.seed.ok("push", "-q", "origin", "main")
        self.a = self.clone("a")

    def clone(self, name, venv=True):
        """A clone with the real hooks wired the way `make install-git` does, and a .venv/bin/python for the hook."""
        repo = Repo(self.tmp / name, self.tmp / "home")
        subprocess.run(["git", "clone", "-q", str(self.origin), str(repo.path)], env=repo.env, check=True)
        repo.ok("config", "core.hooksPath", ".githooks")
        if venv:
            (repo.path / ".venv" / "bin").mkdir(parents=True)
            (repo.path / ".venv" / "bin" / "python").symlink_to(sys.executable)
        return repo

    def refused(self, repo, *needles):
        done = repo.commit()
        self.assertNotEqual(done.returncode, 0, "the hook let it through")
        for needle in needles:
            self.assertIn(needle, done.stderr)
        return done


class CommitHook(HookCase):
    def test_an_allowed_file_commits(self):
        self.a.write("notes/a.md", "# a\n")
        self.a.ok("add", "notes/a.md")
        done = self.a.commit()
        self.assertEqual(done.returncode, 0, done.stderr)

    def test_a_force_added_unlocked_file_is_refused_and_leaves_nothing_committed(self):
        before = self.a.ok("rev-parse", "HEAD")
        self.a.write(f"houses/{UNIT}/unlocked/human/a.txt")
        self.a.ok("add", "-f", f"houses/{UNIT}/unlocked/human/a.txt")
        self.refused(self.a, "unlocked")
        self.assertEqual(self.a.ok("rev-parse", "HEAD"), before)

    def test_every_denied_path_is_refused(self):
        denied = ("a/private/x.md", "a/originals/x.md", "k/server.pem", "k/server.key", "k/identity", "k/identity.age.txt",
                  "A/UNLOCKED/x.md", "a/Private/x.md")
        for rel in denied:
            with self.subTest(rel=rel):
                self.a.write(rel)
                self.a.ok("add", "-f", rel)
                done = self.refused(self.a)
                self.assertIn(rel.lower().split("/")[-1], done.stderr.lower())
                self.a.ok("reset", "-q", "--", rel)
                (self.a.path / rel).unlink()

    def test_a_path_not_on_the_allow_list_is_refused(self):
        self.a.write("data/readings.csv", "a,b\n")
        self.a.ok("add", "data/readings.csv")
        self.refused(self.a, "data/readings.csv")

    def test_a_file_over_the_size_limit_is_refused(self):
        self.a.write("notes/big.md", b"x" * (5 * 1024 * 1024 + 1))
        self.a.ok("add", "notes/big.md")
        self.refused(self.a, "notes/big.md")

    def test_a_rename_into_a_denied_path_is_refused(self):
        self.a.write("notes/a.md", "# a\n")
        self.a.ok("add", "notes/a.md")
        self.assertEqual(self.a.commit().returncode, 0)
        (self.a.path / "notes" / "private").mkdir()
        self.a.ok("mv", "notes/a.md", "notes/private/a.md")
        self.refused(self.a, "notes/private/a.md")

    def test_the_hook_checks_the_staged_content_not_the_working_tree(self):
        self.a.write(f"houses/{UNIT}/unlocked/human/a.txt")
        self.a.write("notes/a.md", "# a\n")
        self.a.ok("add", "notes/a.md")  # the unlocked file is untracked and ignored: it must not block
        self.assertEqual(self.a.commit().returncode, 0)

    def test_a_clone_without_the_dev_environment_fails_closed(self):
        bare = self.clone("novenv", venv=False)
        bare.write("notes/a.md", "# a\n")
        bare.ok("add", "notes/a.md")
        done = bare.commit()
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("make install", done.stderr)

    def test_a_hand_edited_shared_file_is_refused(self):
        guard = self.a.path / "tools" / "foundation" / "guard.py"
        guard.write_text(guard.read_text() + "\n# local tweak\n")
        self.a.ok("add", "tools/foundation/guard.py")
        self.refused(self.a, "guard.py")


class BackstopWhenTheHookIsSkipped(HookCase):
    """`--no-verify` is the person's choice, but the next gate (CI, `make check`) must still fail on the pushed tree."""

    def test_check_fails_on_a_tree_committed_past_the_hook(self):
        self.a.write(f"houses/{UNIT}/unlocked/human/a.txt")
        self.a.ok("add", "-f", f"houses/{UNIT}/unlocked/human/a.txt")
        self.assertEqual(self.a.commit("past", "--no-verify").returncode, 0)
        self.a.ok("push", "-q", "origin", "main")
        fresh = self.clone("ci", venv=False)  # a clean clone, as CI has it
        done = fresh.check()
        self.assertNotEqual(done.returncode, 0, done.stdout)
        self.assertIn("unlocked", done.stderr)

    def test_a_clean_clone_passes_check(self):
        done = self.clone("ci", venv=False).check()
        self.assertEqual(done.returncode, 0, done.stderr)


if __name__ == "__main__":
    unittest.main()
