"""The commit hook end to end: a scratch copy of this project as a real git repository (a bare origin and a clone) with
the installed hooks, so a refusal is what git does and not what a unit test of policy.py says. Shared file: change it in
repo-foundation. All fixtures are invented and nothing here needs a key or `age`. The size limit, units folder and allowed
extensions come from this project's policy.toml, so a project that tunes its policy keeps a passing test (or a skip with
the reason)."""

import os
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SKIP = shutil.ignore_patterns(".git", ".venv", "__pycache__", "unlocked", "private", "originals")
POLICY = tomllib.loads((ROOT / "policy.toml").read_text())
UNITS = POLICY["repo"]["units_dir"]
MAX_BYTES = int(POLICY["files"].get("max_mib", 10) * 1024 * 1024)
ALLOWED = POLICY["files"]["allow"]
PACKAGE = re.search(r"launch\.py tools\.(\w+) check", (ROOT / ".githooks" / "pre-commit").read_text()).group(1)
TIMEOUT = 120
UNIT = "e2e-unit"


def tracked_files():
    """The files this project tracks (a developer's scratch files never join the seed); None when it is not committed,
    as in a rendered project the template's own tests have not committed."""
    done = subprocess.run(["git", "ls-files", "-z"], cwd=ROOT, capture_output=True, check=False, timeout=TIMEOUT)
    names = [n for n in done.stdout.decode().split("\0") if n] if done.returncode == 0 else []
    return names or None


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

    def run(self, cmd):
        return subprocess.run(cmd, cwd=self.path, env=self.env, capture_output=True, text=True, check=False, timeout=TIMEOUT)

    def git(self, *args):
        return self.run(["git", *args])

    def ok(self, *args):
        done = self.git(*args)
        assert done.returncode == 0, f"git {args}: {done.stderr}"
        return done.stdout.strip()

    def write(self, rel, content="x\n"):
        target = self.path / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content if isinstance(content, bytes) else content.encode())

    def commit(self, message="e2e", *flags):
        return self.git("commit", "-q", *flags, "-m", message)

    def check(self):
        """What CI runs: the project's own check over the working tree."""
        return self.run([sys.executable, "-m", f"tools.{PACKAGE}", "check"])


class HookCase(unittest.TestCase):
    def setUp(self):
        if "*.md" not in ALLOWED:
            self.skipTest("policy.toml does not allow *.md, which these tests use as their allowed file")
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name).resolve()
        (self.tmp / "home").mkdir()
        seed = self.tmp / "seed"
        names = tracked_files()
        if names:
            for name in names:
                if (ROOT / name).is_file():
                    (seed / name).parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(ROOT / name, seed / name, follow_symlinks=False)
        else:
            shutil.copytree(ROOT, seed, ignore=SKIP)
        self.seed = Repo(seed, self.tmp / "home")
        self.origin = self.tmp / "origin.git"
        self.seed.ok("init", "-q", "--bare", "-b", "main", str(self.origin))  # with the hermetic env, not the caller's
        self.seed.ok("init", "-q", "-b", "main")
        self.seed.ok("add", "-A")
        self.seed.ok("commit", "-q", "--no-verify", "-m", "base")
        self.seed.ok("remote", "add", "origin", str(self.origin))
        self.seed.ok("push", "-q", "origin", "main")
        self.a = self.clone("a")

    def clone(self, name, venv=True):
        """A clone with the real hooks wired the way `make install-git` does, and a .venv/bin/python for the hook."""
        repo = Repo(self.tmp / name, self.tmp / "home")
        subprocess.run(["git", "clone", "-q", str(self.origin), str(repo.path)], env=repo.env, check=True, timeout=TIMEOUT)
        repo.ok("config", "core.hooksPath", ".githooks")
        if venv:  # a wrapper, not a symlink: a symlink to a venv's python loses the venv's site-packages
            python = repo.path / ".venv" / "bin" / "python"
            python.parent.mkdir(parents=True)
            python.write_text(f'#!/bin/sh\nexec "{sys.executable}" "$@"\n')
            python.chmod(0o755)
        return repo

    def refused(self, repo, *needles):
        done = repo.commit()
        self.assertNotEqual(done.returncode, 0, "the hook let it through")
        for needle in needles:
            self.assertIn(needle, done.stderr)
        return done


class CommitHook(HookCase):
    def test_the_hook_is_executable_or_git_ignores_it_silently(self):
        self.assertTrue(os.access(ROOT / ".githooks" / "pre-commit", os.X_OK), "run: chmod +x .githooks/pre-commit and git add it")
        self.assertTrue(os.access(self.a.path / ".githooks" / "pre-commit", os.X_OK))

    def test_an_allowed_file_commits(self):
        self.a.write("notes/a.md", "# a\n")
        self.a.ok("add", "notes/a.md")
        done = self.a.commit()
        self.assertEqual(done.returncode, 0, done.stderr)

    def test_a_force_added_unlocked_file_is_denied_by_policy_and_leaves_nothing_committed(self):
        before = self.a.ok("rev-parse", "HEAD")
        rel = f"{UNITS}/{UNIT}/unlocked/human/a.md"  # an allowed name: only the deny rule can refuse it
        self.a.write(rel)
        self.a.ok("add", "-f", rel)
        self.refused(self.a, f"{rel}: denied by policy")
        self.assertEqual(self.a.ok("rev-parse", "HEAD"), before)

    def test_every_denied_path_is_denied_by_policy(self):
        for rel in ("a/private/x.md", "a/originals/x.md", "k/identity.md", "k/identity-backup.md", "A/UNLOCKED/x.md",
                    "a/Private/x.md", f"{UNITS}/{UNIT}/UnLocked/human/x.md"):
            with self.subTest(rel=rel):
                self.a.write(rel)
                self.a.ok("add", "-f", rel)
                self.refused(self.a, f"{rel}: denied by policy")
                self.a.ok("rm", "-q", "--cached", "-f", "--", rel)
                (self.a.path / rel).unlink()

    def test_key_files_stay_denied_even_when_allow_is_loosened(self):
        policy = self.a.path / "policy.toml"
        policy.write_text(policy.read_text().replace("allow = [", 'allow = ["*.pem", "*.key", "identity*", ', 1))
        self.a.ok("add", "policy.toml")
        for rel in ("k/server.pem", "k/server.key", "k/identity"):
            self.a.write(rel)
            self.a.ok("add", "-f", rel)
        self.refused(self.a, "k/server.pem: denied by policy", "k/server.key: denied by policy", "k/identity: denied by policy")

    def test_a_path_not_on_the_allow_list_is_refused(self):
        self.a.write("data/readings.dat", "a,b\n")
        self.a.ok("add", "-f", "data/readings.dat")
        self.refused(self.a, "data/readings.dat: not allowed")

    def test_the_hook_checks_the_index_not_the_working_tree(self):
        rel = "notes/big.md"
        self.a.write(rel, b"x" * (MAX_BYTES + 1))
        self.a.ok("add", rel)
        self.a.write(rel, b"x")  # the working copy is small again; what is staged is not
        self.refused(self.a, f"{rel}: larger than")

    def test_a_small_staged_file_commits_even_when_the_working_copy_grew(self):
        rel = "notes/big.md"
        self.a.write(rel, b"x")
        self.a.ok("add", rel)
        self.a.write(rel, b"x" * (MAX_BYTES + 1))
        done = self.a.commit()
        self.assertEqual(done.returncode, 0, done.stderr)

    def test_a_rename_into_a_denied_path_is_refused(self):
        self.a.write("notes/a.md", "# a\n")
        self.a.ok("add", "notes/a.md")
        self.assertEqual(self.a.commit().returncode, 0)
        (self.a.path / "notes" / "private").mkdir()
        self.a.ok("mv", "notes/a.md", "notes/private/a.md")
        self.refused(self.a, "notes/private/a.md: denied by policy")

    def test_an_untracked_ignored_file_does_not_block_a_commit(self):
        self.a.write(f"{UNITS}/{UNIT}/unlocked/human/a.md")  # ignored by the template's .gitignore
        self.a.write("notes/a.md", "# a\n")
        self.a.ok("add", "notes/a.md")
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
        rel = f"{UNITS}/{UNIT}/unlocked/human/a.md"
        self.a.write(rel)
        self.a.ok("add", "-f", rel)
        self.assertEqual(self.a.commit("past", "--no-verify").returncode, 0)
        self.a.ok("push", "-q", "--no-verify", "origin", "main")
        done = self.clone("ci", venv=False).check()  # a clean clone, as CI has it
        self.assertNotEqual(done.returncode, 0, done.stdout)
        self.assertIn(f"{rel}: denied by policy", done.stderr)

    def test_a_clean_clone_passes_check(self):
        done = self.clone("ci", venv=False).check()
        self.assertEqual(done.returncode, 0, done.stderr)


if __name__ == "__main__":
    unittest.main()
