"""The commit hook end to end: a scratch copy of this project as a real git repository (a bare origin and a clone) with
the installed hooks, so a refusal is what git does and not what a unit test of policy.py says. All fixtures are
invented and nothing here needs a key or `age`. The size limit and the units folder come from the project's policy.toml."""

import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from tools.foundation import policy

ROOT = Path(__file__).resolve().parents[1]
SKIP = shutil.ignore_patterns(".git", ".venv", "__pycache__", "unlocked", "private", "originals")
POLICY = policy.load(ROOT / "policy.toml")
UNITS = POLICY["repo"]["units_dir"]
MAX_BYTES = int(POLICY["files"]["max_mib"] * 1024 * 1024)
ALLOWED = POLICY["files"]["allow"]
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
            **{k: v for k, v in os.environ.items() if not k.startswith("GIT_") and not k.endswith("_REPO") and k not in ("CLAUDECODE", "PYTHONPATH")},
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
        """What `make check` runs on the working tree."""
        return self.run(["make", "check", f"PY={sys.executable}"])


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
        push = self.a.path / ".githooks" / "pre-push"
        self.assertTrue(os.access(push, os.X_OK))
        check = ["sh", ".githooks/manifest", "check"]
        self.assertEqual(self.a.run(check).returncode, 0)
        push.chmod(0o644)
        self.assertIn(".githooks/pre-push is not executable", self.a.run(check).stderr)

    def test_every_denied_path_is_denied_by_policy(self):
        for rel in ("a/private/x.md", "a/originals/x.md", "k/identity.md", "k/identity-backup.md", "A/UNLOCKED/x.md",
                    "a/Private/x.md", "a/private/x\ny.md", f"{UNITS}/{UNIT}/UnLocked/human/x.md"):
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
        self.refused(self.a, "data/readings.dat: not allowed", 'a person adds "*.dat" to allow under [files] in policy.toml')
        self.assertIn('adds "Notes.d/LICENSE" to', policy.violations(["Notes.d/LICENSE"], POLICY["files"])[0])  # a name without an ending

    def test_a_worktree_with_its_own_venv_is_checked_by_that_one_and_else_by_that_of_the_main_checkout(self):
        self.a.ok("worktree", "add", "-q", "-b", "side", str(self.tmp / "side"))
        side = Repo(self.tmp / "side", self.tmp / "home")
        side.ok("commit", "-q", "--allow-empty", "-m", "Docs: with the main one")
        own, main = (repo.path / ".venv" / "bin" / "python" for repo in (side, self.a))
        own.parent.mkdir(parents=True)
        shutil.copy2(main, own)
        main.write_text(main.read_text().replace("exec", 'case "$*" in *launch.py*) echo "a package is missing" >&2; exit 1;; esac\nexec'))
        side.ok("commit", "-q", "--allow-empty", "-m", "Docs: with its own")
        self.assertIn("a package is missing", self.a.commit("e2e", "--allow-empty").stderr)

    def test_the_hook_checks_the_index_not_the_working_tree(self):
        rel = "notes/big.md"
        self.a.write(rel, b"x" * (MAX_BYTES + 1))
        self.a.ok("add", rel)
        self.a.write(rel, b"x")  # the working copy is small again; what is staged is not
        self.a.ok("update-index", "--skip-worktree", rel)  # how a local edit is hidden, and what a sparse checkout leaves out
        self.refused(self.a, f"{rel}: larger than")

    def test_a_secret_is_refused_also_when_the_temporary_folder_lies_in_another_repository(self):
        outer = Repo(self.tmp / "outer", self.tmp / "home")
        outer.path.mkdir()
        outer.ok("init", "-q")
        self.a.env["TMPDIR"] = str(outer.path)  # the hook's export of the index goes there
        for kind, secret in SECRETS.items():
            with self.subTest(kind=kind):
                self.a.write("notes/a.md", f"{secret}\n")
                self.a.ok("add", "notes/a.md")
                done = self.refused(self.a, f"notes/a.md: holds {kind}")
                self.assertFalse(secret in done.stdout + done.stderr, "the secret was printed")

    def test_a_hand_edited_shared_file_is_refused(self):
        guard = self.a.path / "tools" / "foundation" / "guard.py"
        guard.write_text(guard.read_text() + "\n# local tweak\n")
        self.a.ok("add", "tools/foundation/guard.py")
        self.refused(self.a, "guard.py")


class PrivateWords(HookCase):
    """The words that a person keeps on this computer, in the files that a commit publishes."""

    def words(self, text, file="home/.config/foundation/scan-words"):
        (self.tmp / file).parent.mkdir(parents=True, exist_ok=True)
        (self.tmp / file).write_text(text)

    def test_a_private_word_in_a_file_or_its_name_is_refused_and_never_shown(self):
        self.words("# not this\nElm Street\nzebrafoo\n")
        self.words("Żółw\n", "a/.git/info/scan-words")  # that of the clone counts too
        for rel, text in (("a.md", "one\ntwo elm_street\n# on Elm\n#  Street\n"), ("zebrafoo-notes.md", "x\n"), ("c.md", "2 Elm, Street\n?q=2+Elm+Street\n"),
                          ("b.md", "zebrafoos, Z\u0307o\u0301\u0142w\n"),
                          ("photo.md", b"\0\x01zebrafoo\x02" + b"\0by the Zebrafoo\0")):
            self.a.write(rel, text)
        self.a.write("fine.md", "zebrafoot, an elm in the street\n- Elm\n- Street\nnot this\n")
        self.a.ok("add", "-A")
        done = self.refused(self.a, "a.md:2: a private word", "a.md:3: a private word", "***-notes.md: the file name holds a private word",
                            "b.md:1: a private word", "photo.md:1: a private word", "c.md:1: a private word", "c.md:2: a private word")
        self.assertNotRegex(done.stderr.lower(), "zebrafoo|elm|fine.md")

    def test_without_a_list_as_in_ci_and_where_the_files_are_private_the_words_may_stand_in_files(self):
        self.a.write("a.md", "zebrafoo\n")
        self.a.ok("add", "-A")
        self.assertEqual(self.a.check().returncode, 0)
        self.words("zebrafoo\n")
        self.assertIn("a.md:1: a private word", self.a.check().stderr)
        self.a.write("tools/foundation/project.toml", "sealed = true\nprivate_files = true\n")
        self.assertNotIn("a private word", self.a.check().stderr)


class BackstopWhenTheHookIsSkipped(HookCase):
    """`--no-verify` is the person's choice, but the next gate (CI, `make check`) must still fail on the pushed tree."""

    def test_a_clean_clone_passes_check(self):
        done = self.clone("ci", venv=False).check()
        self.assertEqual(done.returncode, 0, done.stderr)


KEY = "AGE-SECRET-KEY-1" + "QQQQQQQQQQQQQQQQQQQQQQQQ"  # shaped like an age secret key; invented and not a real key
SECRETS = {  # invented, and built from parts: this file must not hold one
    "an age secret key": KEY, "a private key block": "-----BEGIN OPENSSH " + "PRIVATE KEY-----", "an AWS access key id": "AKIA" + "Q7" * 8,
    "a GitHub token": "ghp_" + "a1B2c3D4" * 5, "a Slack token": "xoxb-" + "1234567890-abc",
    "an API key (sk-...)": "sk-" + "ant-api03-" + "a1B2c3D4" * 5,
}
SEALED = f"{UNITS}/{UNIT}/sealed"


class PrePush(HookCase):
    """The hook that scans every commit a push adds, not only the tip, so a commit made past the other hooks is stopped."""

    def past_the_hooks(self, rel, content="x\n", message="past"):
        self.a.write(rel, content)
        self.a.ok("add", "-f", rel)
        self.assertEqual(self.a.commit(message, "--no-verify").returncode, 0)

    def push(self, repo=None, *args):
        return (repo or self.a).git("push", "-q", *args, "origin", "HEAD:main")

    def origin_head(self):
        return self.a.ok("--git-dir", str(self.origin), "rev-parse", "main")

    def test_a_denied_path_removed_again_by_a_later_commit_is_still_refused(self):
        rel = f"{UNITS}/{UNIT}/unlocked/human/a.md"
        self.past_the_hooks(rel)
        self.a.ok("rm", "-q", "--", rel)
        self.assertEqual(self.a.commit("tidy", "--no-verify").returncode, 0)
        done = self.push()  # the tip is clean; the history is not
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("denied by policy", done.stderr)

    def test_a_key_in_a_commit_message_is_refused_without_printing_it(self):
        self.a.write("notes/a.md", "# a\n")
        self.a.ok("add", "notes/a.md")
        self.assertEqual(self.a.commit(f"add {KEY}", "--no-verify").returncode, 0)
        done = self.push()
        self.assertNotEqual(done.returncode, 0)
        self.assertRegex(done.stderr, r"[0-9a-f]{10} message: ")
        self.assertFalse(KEY in done.stdout + done.stderr, "the key was printed")

    def test_a_secret_in_an_allowed_file_is_refused(self):
        self.past_the_hooks("notes/a.md", "".join(f"old\r{secret}\n" for secret in SECRETS.values()))  # a lone CR ends no line of a diff
        done = self.push()
        self.assertNotEqual(done.returncode, 0)
        for kind, secret in SECRETS.items():
            self.assertIn(f"adds {kind}", done.stderr)
            self.assertFalse(secret in done.stdout + done.stderr, "the secret was printed")

    def test_a_secret_key_in_the_name_of_an_empty_file_is_refused(self):
        self.past_the_hooks(f"notes/{KEY}.md", "")
        self.assertIn("adds an age secret key", self.push().stderr)

    def test_the_commit_that_removes_a_published_key_can_be_pushed(self):
        self.past_the_hooks("notes/a.md", f"{KEY}\n")
        self.assertEqual(self.push(None, "--no-verify").returncode, 0)  # the leak
        self.a.write("notes/a.md", "# a\n")
        self.a.ok("add", "notes/a.md")
        self.a.env["GIT_EDITOR"] = """w() { { echo "Docs: take it out"; cat "$1"; } > "$1.new" && mv "$1.new" "$1"; }; w"""
        self.a.ok("commit", "-q", "-v")  # the editor shows the removed line too
        done = self.push()
        self.assertEqual(done.returncode, 0, done.stderr)

    def test_a_commit_is_read_as_it_is_pushed_not_as_git_replace_shows_it(self):
        self.a.write("notes/a.md", "# a\n")
        self.a.ok("add", "notes/a.md")
        self.a.ok("commit", "-q", "-m", "Docs: a note")
        clean = self.a.ok("rev-parse", "HEAD")
        self.past_the_hooks("notes/a.md", f"{KEY}\n")
        self.a.ok("replace", "HEAD", clean)
        self.assertIn("adds an age secret key", self.push().stderr)

    def test_a_secret_key_in_a_file_with_nul_bytes_is_refused(self):
        self.past_the_hooks("notes/a.md", b"\0\0" + KEY.encode() + b"\0\n")  # git would print only "Binary files differ"
        done = self.push()
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("age secret key", done.stderr)
        self.assertFalse(KEY in done.stdout + done.stderr, "the key was printed")

    def bundle(self, repo, keys, text=None, sealed_to=None):
        """Commit a bundle past the commit hook: the list of keys and, when `text` is given, a ciphertext sealed to `sealed_to`."""
        repo.write(f"{SEALED}/human.recipients", keys)
        if text is not None:
            age = f"age-encryption.org/v1\n{text}\n".encode()
            repo.write(f"{SEALED}/human.age", age)
            repo.write(f"{SEALED}/human.sealed-to", " ".join(hashlib.sha256(b).hexdigest() for b in ((sealed_to or keys).encode(), age)) + "\n")
        repo.ok("add", "-f", SEALED)
        self.assertEqual(repo.commit("bundle", "--no-verify").returncode, 0)

    def scan(self, repo, base, head="HEAD"):
        """The scan that CI runs."""
        return repo.run([sys.executable, "-m", "tools.foundation", "scan-range", base, head])

    def test_a_bundle_goes_only_with_a_unit_that_an_owner_has_retired(self):
        self.bundle(self.a, "old keys\n", "text")
        self.a.ok("push", "-q", "origin", "main")
        main = self.origin_head()
        late = self.clone("late")
        late.write("README.md", "an edit\n")
        late.ok("commit", "-q", "--no-verify", "-am", "edit")
        gone = (f"{SEALED}/human.age: deleted, and main still has it", f"{SEALED}/human.recipients: deleted")
        for names, remove in ((UNIT, ("rm", "-q", "-r", str(Path(SEALED).parent))), (f"{UNIT}/human", ("mv", f"{SEALED}/human.age", f"{SEALED}/old.age")),
                              (UNIT, ("mv", str(Path(SEALED).parent), f"{Path(SEALED).parent}2"))):
            self.a.ok("checkout", "-q", "-B", "topic", main)
            self.a.ok(*remove)
            self.assertEqual(self.a.commit("Docs: tidy", "--no-verify").returncode, 0)
            done = self.scan(self.a, main)
            self.assertNotEqual(done.returncode, 0, remove)
            self.assertIn(gone[0], done.stderr)
            self.assertIn(f'adds "{names}" to [keys] retired', done.stderr)
            self.assertNotIn("not with a new commit on top", done.stderr)  # one that retires it is enough
            self.assertEqual(gone[1] in done.stderr, "old.age" not in remove[-1])
        self.assertIn(gone[0], self.push(self.a).stderr)
        policy = self.a.path / "policy.toml"
        text = re.sub(r"(?m)^retired = .*\n", "", policy.read_text())
        self.a.ok("checkout", "-q", "-B", "topic", main)
        self.a.ok("rm", "-q", "-r", str(Path(SEALED).parent))
        for retired, passes in ((f'"{UNIT}"', False), (f'["{UNIT}/inventory", "other"]', False), (f'["{UNIT}/human"]', True), (f'["{UNIT}"]', True)):
            policy.write_text(text.replace("[keys]\n", f"[keys]\nretired = {retired}\n"))
            self.assertEqual(self.a.commit("Retire a unit", "--no-verify", "-a", "--allow-empty").returncode, 0)
            done = self.scan(self.a, main)
            self.assertEqual(done.returncode == 0, passes, (retired, done.stderr))
        self.a.ok("push", "-q", "--no-verify", "origin", "topic:main")  # it is gone from main now, which a branch from before does not undo
        late.ok("fetch", "-q", "origin")
        for merge in (False, True):
            if merge:
                late.ok("merge", "-q", "--no-edit", "origin/main")
            self.assertEqual(self.scan(late, "origin/main").stderr, "")

    def test_a_file_that_is_no_bundle_goes_without_an_owner(self):
        """`agent` is a bundle of older releases, which `make check` asks to delete."""
        self.bundle(self.a, "old keys\n", "text")
        for name in ("agent.age", "agent.recipients", "stray.age"):
            self.a.write(f"{SEALED}/{name}", "x\n")
        self.a.ok("add", "-f", SEALED)
        self.a.ok("commit", "-q", "--amend", "--no-edit", "--no-verify")
        self.a.ok("push", "-q", "--no-verify", "origin", "main")
        self.a.ok("rm", "-q", *(f"{SEALED}/{name}" for name in ("agent.age", "agent.recipients", "stray.age")))
        self.a.ok("commit", "-q", "--no-verify", "-m", "tidy")
        self.assertEqual(self.scan(self.a, "origin/main").stderr, "")

    def test_a_branch_that_lacks_a_new_bundle_of_main_has_deleted_nothing(self):
        self.a.write("README.md", "an edit\n")
        self.a.ok("commit", "-q", "--no-verify", "-am", "edit")
        b = self.clone("b")
        self.bundle(b, "old keys\n", "text")
        b.ok("push", "-q", "--no-verify", "origin", "main")
        self.a.ok("fetch", "-q", "origin")
        self.assertEqual(self.scan(self.a, "origin/main").returncode, 0)

    def test_new_text_sealed_to_the_old_keys_and_merged_over_a_key_change_is_refused(self):
        self.bundle(self.a, "old keys\n", "text")
        self.a.ok("push", "-q", "origin", "main")
        b = self.clone("b")
        self.bundle(self.a, "new keys\n")  # allowed: the text is the one main had, and the new seal needs this on main first
        self.a.ok("push", "-q", "origin", "main")
        change = self.origin_head()
        self.bundle(b, "old keys\n", "new text")
        (b.path / "README.md").write_text("an edit of other files too\n")
        b.ok("add", "README.md")
        b.ok("commit", "-q", "--amend", "--no-edit", "--no-verify")
        edit = b.ok("rev-parse", "HEAD")
        b.ok("fetch", "-q", "origin")
        self.assertIn(f"{edit[:10]} {UNIT}/human: human.age", self.scan(b, change).stderr)  # a pull request before the merge
        b.ok("pull", "-q", "--no-rebase", "--no-edit")  # git runs no commit hook on a merge without a conflict
        done = self.push(b)
        self.assertNotEqual(done.returncode, 0)
        self.assertIn(f"{UNIT}/human: human.age", done.stderr)
        merge = b.ok("rev-parse", "HEAD")[:10]
        self.bundle(b, "new keys\n", "new text")  # a new seal on top leaves the text in the history
        for merged in (None, merge, edit):  # so does a merge that takes nothing of it, or that resolves a conflict with a new seal
            if merged:
                b.ok("checkout", "-q", "-B", "main", "origin/main")
                b.ok("merge", "-q", "--no-edit", "--no-ff", "-s", "ours", merged)
            for done in (self.push(b), self.scan(b, change)):
                self.assertNotEqual(done.returncode, 0)
                self.assertIn(f"{edit[:10]} {UNIT}/human: human.age", done.stderr)
        self.assertEqual(self.origin_head(), change)
        b.ok("reset", "-q", "--hard", "origin/main")  # what the refusal says: start again from main, seal the edit to its keys
        self.bundle(b, "new keys\n", "new text")
        done = self.push(b)
        self.assertEqual(done.returncode, 0, done.stderr)

    def test_a_text_is_refused_only_when_a_key_that_opens_it_was_removed(self):
        self.bundle(self.a, "old key\n", "text")
        self.a.ok("push", "-q", "origin", "main")
        for name, steps, refused in (
            ("a key added after an edit", [("old key\n", "edit"), ("old key\nnew key\n",), ("old key\nnew key\n", "sealed")], False),
            ("a key removed after an edit", [("old key\n", "edit"), ("new key\n",), ("new key\n", "sealed")], True),
            ("a key removed and sealed in one commit after an edit", [("old key\n", "edit"), ("new key\n", "sealed")], True),
        ):
            with self.subTest(name):
                self.a.ok("checkout", "-q", "-B", "work", "origin/main")
                for step in steps:
                    self.bundle(self.a, *step)
                for done in (self.a.git("push", "-q", "-f", "--dry-run", "origin", "work"), self.scan(self.a, "origin/main")):
                    self.assertEqual(done.returncode != 0, refused, done.stderr)
        self.a.ok("checkout", "-q", "-B", "work", "origin/main")
        self.bundle(self.a, "old key\n", "edit")
        side = self.a.path / SEALED / "human.sealed-to"
        side.write_text(f"{side.read_text().split()[0]} {'0' * 64}\n")  # it does not say what the ciphertext beside it opens with
        self.a.ok("add", "-f", SEALED)
        self.a.ok("commit", "-q", "--amend", "--no-edit", "--no-verify")
        self.bundle(self.a, "old key\n", "sealed")
        self.assertIn("may open with a removed key", self.scan(self.a, "origin/main").stderr)
        self.a.ok("checkout", "-q", "-B", "main", "origin/main")
        self.bundle(self.a, "new key\n", "sealed")
        self.a.ok("push", "-q", "origin", "main")
        self.bundle(self.a, "new key\n", "text", "old key\n")  # the seal, then its key change, taken back: main had this text
        self.bundle(self.a, "old key\n")
        done = self.push()
        self.assertEqual(done.returncode, 0, done.stderr)

    def owners(self, repo, names):
        policy = repo.path / "policy.toml"
        policy.write_text(re.sub(r"(?m)^owners = .*$", f"owners = {names}", policy.read_text()))
        repo.ok("commit", "-q", "--no-verify", "--allow-empty", "-am", "owners")

    def test_a_changed_list_reaches_main_with_its_seal_or_with_the_owner_whose_keys_it_changes(self):
        old, spare, joins, paper = (f"# {name}\nage1{name[0] * 20}{name[-1] * 20}\n"
                                    for name in ("alpha primary", "alpha spare", "gamma primary", "offline recovery"))
        self.owners(self.a, ["alpha"])
        self.bundle(self.a, old, "text")
        self.a.ok("push", "-q", "--no-verify", "origin", "main")
        refused = f"{UNIT}/human: this change alters its list of keys"

        def branch(*steps):
            self.a.ok("checkout", "-q", "-B", "work", "origin/main")
            for step in steps:
                self.owners(self.a, step) if isinstance(step, list) else self.bundle(self.a, *step)
            return self.scan(self.a, "origin/main")

        for name, steps, passes in (
            ("a spare", [(old + spare,)], False),
            ("another owner's label", [(old.replace("primary", "spare"),)], False),
            ("a spare, then its seal", [(old + spare,), (old + spare, "sealed")], True),
            ("a spare that was taken out again", [(old + spare,), (old,)], True),
            ("a new owner", [["alpha", "gamma"], (old + joins,)], True),
            ("a new owner and somebody else's spare", [["alpha", "gamma"], (old + spare + joins,)], False),
            ("an owner who leaves, and the paper", [["gamma"], (joins + paper,)], False),
            ("an owner in name only", [["alpha", "gamma"], (old + spare,)], False),
            ("a list that cannot be read", [["alpha", "gamma"], ("a note\n" + old + joins,)], None),
        ):
            with self.subTest(name):
                done = branch(*steps)
                if passes is None:
                    self.assertIn("error: recipients line 1", done.stderr)
                    continue
                self.assertEqual((done.returncode == 0, refused in done.stderr), (passes, not passes), done.stderr)
                if not passes:
                    self.assertIn("make reseal", done.stderr)
                    self.assertNotIn("Fix it in the history", done.stderr)
                    self.assertEqual(self.a.git("push", "-q", "-f", "--dry-run", "origin", "work").returncode, 0)  # the hook lets it wait
        branch(["alpha", "gamma"], (old + joins,))
        self.a.ok("push", "-q", "--no-verify", "origin", "work:main")
        self.a.ok("fetch", "-q", "origin")
        self.a.ok("commit", "-q", "--no-verify", "--allow-empty", "-m", "other work, while main waits for the seal")
        self.assertEqual(self.scan(self.a, "origin/main").stderr, "")
        self.assertEqual(branch((old + joins, "sealed")).stderr, "")
        self.assertIn(refused, branch((old + joins + spare,)).stderr)

    def test_a_comment_that_an_older_release_took_is_taken_out_without_a_new_seal(self):
        listed = "# alpha primary\nage1aaaaaaaaaaaaaaaaaaaaaaaa\n"
        self.owners(self.a, ["alpha"])
        for old in (f"# paper: bank box\n{listed}", f"  # paper: bank box\n\n#  Alpha   primary\n{listed.splitlines()[1]}\n# last\n"):
            with self.subTest(old=old):
                self.bundle(self.a, old, f"text {old}")
                self.a.ok("push", "-q", "-f", "--no-verify", "origin", "HEAD:main")
                self.a.ok("fetch", "-q", "origin")
                self.assertIn("human: recipients line", self.a.check().stderr)
                self.bundle(self.a, listed)
                self.assertEqual(self.scan(self.a, "origin/main").stderr, "")
                self.assertNotIn("make reseal", self.a.check().stderr)
                self.bundle(self.a, listed.replace("primary", "spare"))
                self.assertIn("alters its list of keys", self.scan(self.a, "origin/main").stderr)

    def test_a_mark_of_a_removed_key_that_vanishes_needs_a_new_seal(self):
        """Without it another list may bring the lost key back, so it goes only by an owner's hand."""
        listed, mark = "# alpha primary\nage1aaaaaaaaaaaaaaaaaaaaaaaa\n", "# removed alpha spare 0123 4567 89ab cdef 0123\n"
        joins = "# gamma primary\nage1gggggggggggggggggggggggg\n"
        self.owners(self.a, ["alpha"])
        self.bundle(self.a, f"# a note\n{listed}{mark}", "text")
        self.a.ok("push", "-q", "--no-verify", "origin", "main")
        self.bundle(self.a, listed + mark)
        self.assertEqual(self.scan(self.a, "origin/main").stderr, "")
        self.assertNotIn("make reseal", self.a.check().stderr)
        self.bundle(self.a, listed)
        said = "a `# removed` line in its list changed after the seal"
        self.assertIn(said, self.scan(self.a, "origin/main").stderr)
        self.assertIn(said, self.a.check().stderr)
        self.owners(self.a, ["alpha", "gamma"])
        self.bundle(self.a, listed + joins)
        self.assertIn("alters its list of keys", self.scan(self.a, "origin/main").stderr)
        self.bundle(self.a, listed + mark + joins)
        self.assertEqual(self.scan(self.a, "origin/main").stderr, "")
        self.bundle(self.a, listed, "sealed again")
        self.assertEqual(self.scan(self.a, "origin/main").stderr, "")

    def test_an_edit_that_main_had_first_may_be_merged_into_a_waiting_key_change(self):
        self.bundle(self.a, "old keys\n", "text")
        self.a.ok("push", "-q", "origin", "main")
        b = self.clone("b")
        b.ok("checkout", "-q", "-b", "change")
        self.bundle(b, "new keys\n")
        b.ok("push", "-q", "origin", "change")
        self.bundle(self.a, "old keys\n", "new text")
        self.a.ok("push", "-q", "origin", "main")
        b.ok("pull", "-q", "--no-rebase", "--no-edit", "origin", "main")
        done = b.git("push", "-q", "origin", "change", "change:main")
        self.assertEqual(done.returncode, 0, done.stderr)

    def test_a_pushed_edit_may_be_sealed_again_after_main_added_a_key_but_not_after_it_removed_one(self):
        for name, listed, refused in (("added", "old key\nnew key\n", False), ("removed", "new key\n", True)):
            with self.subTest(name):
                self.bundle(self.a, "old key\n", f"text {name}")
                self.a.ok("push", "-q", "--no-verify", "-f", "origin", "main")
                b = self.clone(f"b-{name}")
                b.ok("checkout", "-q", "-b", name)
                self.bundle(b, "old key\n", f"edit {name}")
                b.ok("push", "-q", "origin", name)
                self.bundle(self.a, listed)
                self.a.ok("push", "-q", "--no-verify", "origin", "main")
                b.ok("pull", "-q", "--no-rebase", "--no-edit", "origin", "main")
                self.bundle(b, listed, f"edit {name}, sealed again")
                done = b.git("push", "-q", "origin", name)
                self.assertEqual(done.returncode != 0, refused, done.stderr)

    def test_a_key_change_merged_both_ways_with_main_is_judged_by_either_merge_base(self):
        self.bundle(self.a, "old keys\n", "text")
        self.a.ok("push", "-q", "origin", "main")
        b = self.clone("b")
        b.env["GIT_COMMITTER_DATE"] = "2037-01-01T00:00:00Z"  # git names the newest base first: the one with the older text
        b.ok("checkout", "-q", "-b", "change")
        self.bundle(b, "new keys\n")
        b.ok("push", "-q", "origin", "change")
        self.bundle(self.a, "old keys\n", "new text")
        self.a.ok("push", "-q", "origin", "main")
        b.ok("pull", "-q", "--no-rebase", "--no-edit", "origin", "main")
        self.a.ok("pull", "-q", "--no-rebase", "--no-edit", "origin", "change")
        self.a.ok("push", "-q", "origin", "main")
        b.ok("fetch", "-q", "origin")
        self.assertEqual(len(b.ok("merge-base", "--all", "origin/main", "HEAD").split()), 2)
        done = b.git("push", "-q", "origin", "change")
        self.assertEqual(done.returncode, 0, done.stderr)
        gate = b.check()
        self.assertNotIn("not sealed to the current", gate.stdout + gate.stderr)

    def test_a_warning_is_shown_once_by_make_check_and_by_the_commit_hook(self):
        self.bundle(self.a, "old keys\n", "text")
        self.bundle(self.a, "new keys\n")
        self.a.write("notes/a.md", "# a\n")
        self.a.ok("add", "notes/a.md")
        for done in (self.a.check(), self.a.commit("Docs: add a note")):
            self.assertEqual(done.stderr.count("its list changed after the seal"), 1, done.stderr)

    def test_a_first_push_with_a_key_change_that_waits_names_the_missing_history(self):
        empty = self.tmp / "empty.git"
        self.a.ok("init", "-q", "--bare", str(empty))
        self.a.ok("remote", "set-url", "origin", str(empty))
        self.a.ok("update-ref", "-d", "refs/remotes/origin/main")
        self.bundle(self.a, "old keys\n", "text")
        self.bundle(self.a, "new keys\n")
        done = self.push()
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("lacks origin/main or part of its history", done.stderr)
        self.assertNotIn("start again from origin/main", done.stderr)
        self.bundle(self.a, "new keys\n", "text")
        done = self.push()
        self.assertEqual(done.returncode, 0, done.stderr)

    def test_a_ref_that_is_no_branch_is_read_from_its_first_word(self):
        (self.a.path / ".git" / "info" / "scan-words").write_text("marigold\n")
        for ref in ("refs/heads/marigold", "refs/marigold/x"):
            done = self.a.git("push", "-q", "origin", f"HEAD:{ref}")
            self.assertNotEqual(done.returncode, 0, ref)
            self.assertIn("the branch or tag name holds", done.stderr)

    def test_a_clone_without_the_dev_environment_fails_closed(self):
        bare = self.clone("novenv", venv=False)
        done = bare.git("push", "-q", "origin", "HEAD:refs/heads/topic")
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("make install", done.stderr)


class PrePushHistoryShapes(HookCase):
    """Pushes whose range is not a plain fast-forward: a force push over a tip this clone never fetched (the scan must
    cover more, never less) and merge commits (a second parent, or the merge itself)."""

    BAD = f"{UNITS}/{UNIT}/unlocked/human/a.md"
    past_the_hooks = PrePush.past_the_hooks
    push = PrePush.push

    def merged(self, evil=False, evil_path="notes/evil.md", evil_text=None):
        """main holds a clean commit, topic a bad one (or a clean one, with an evil merge); the merge is on main."""
        self.a.ok("checkout", "-q", "-b", "topic")
        if evil:
            self.a.write("notes/t.md", "# t\n")
            self.a.ok("add", "notes/t.md")
        else:
            self.a.write(self.BAD)
            self.a.ok("add", "-f", self.BAD)
        self.assertEqual(self.a.commit("topic", "--no-verify").returncode, 0)
        self.a.ok("checkout", "-q", "main")
        self.a.write("notes/m.md", "# m\n")
        self.a.ok("add", "notes/m.md")
        self.assertEqual(self.a.commit("main").returncode, 0)
        if evil:
            self.a.ok("merge", "-q", "--no-ff", "--no-commit", "topic")
            self.a.write(evil_path, f"{KEY}\n" if evil_text is None else evil_text)
            self.a.ok("add", "-f", evil_path)
            self.assertEqual(self.a.commit("merge", "--no-verify").returncode, 0)
        else:
            self.a.ok("merge", "-q", "--no-ff", "-m", "merge", "topic")

    def test_a_key_added_by_a_commit_without_a_parent_is_refused(self):
        self.a.ok("config", "log.showRoot", "false")
        self.a.ok("checkout", "-q", "--orphan", "other")
        self.past_the_hooks("notes/a.md", f"{KEY}\n")
        self.assertIn("adds an age secret key", self.a.git("push", "-q", "origin", "other").stderr)

    def test_a_key_added_by_the_merge_commit_itself_is_refused(self):
        self.merged(evil=True)
        self.a.ok("config", "log.diffMerges", "off")  # how a person's git shows a merge must not hide it from the scan
        self.a.ok("config", "color.ui", "always")
        done = self.push()
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("age secret key", done.stderr)
        self.assertFalse(KEY in done.stdout + done.stderr, "the key was printed")

    def test_a_denied_path_added_by_the_merge_commit_itself_is_refused(self):
        self.merged(evil=True, evil_path=self.BAD, evil_text="x\n")
        done = self.push()
        self.assertNotEqual(done.returncode, 0)
        self.assertIn(f"{self.BAD}: denied by policy", done.stderr)


class CommitMessageHook(HookCase):
    def test_a_clone_without_the_dev_environment_fails_closed(self):
        bare = self.clone("novenv", venv=False)
        bare.write("notes/a.md", "# a\n")
        bare.ok("add", "notes/a.md")
        (bare.path / ".githooks" / "pre-commit").chmod(0o644)  # git ignores it now; --no-verify would skip commit-msg too
        done = bare.commit("Docs: add a note")
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("make install", done.stderr)


class SealedFolderAndKeys(HookCase):
    """What the gate (`check`, run by CI) says about a pushed tree: plaintext or a key where only ciphertext may be."""

    def test_a_file_name_that_is_not_utf8_is_judged_like_any_other(self):
        blob = self.a.ok("rev-parse", "HEAD:policy.toml")
        for name, said in ((b"notes/\xff.md", "check: 0 problem"), (b"notes/\xff.exe", "not allowed by policy")):
            entry = f"100644,{blob},{os.fsdecode(name)}"
            self.a.ok("update-index", "--add", "--cacheinfo", entry)  # only in the index: not every disk takes such a name
            done = self.a.check()
            self.assertIn(said, done.stdout + done.stderr)

    def checked(self, rel, content="x\n"):
        self.a.write(rel, content)
        self.a.ok("add", "-f", rel)
        self.assertEqual(self.a.commit("past", "--no-verify").returncode, 0)
        self.a.ok("push", "-q", "--no-verify", "origin", "main")
        return self.clone("ci", venv=False).check()

    def test_plaintext_under_sealed_fails_the_gate(self):
        done = self.checked(f"{SEALED}/notes.md", "# plain\n")  # an allowed name, so only the sealed/ rule can stop it
        self.assertNotEqual(done.returncode, 0, done.stdout)
        self.assertIn("plaintext?", done.stderr)

    def test_a_symlink_in_sealed_fails_the_gate(self):
        link = self.a.path / SEALED / "human.age"
        link.parent.mkdir(parents=True, exist_ok=True)
        link.symlink_to("../../../../README.md")
        self.a.ok("add", "-f", f"{SEALED}/human.age")
        self.assertEqual(self.a.commit("past", "--no-verify").returncode, 0)
        self.a.ok("push", "-q", "--no-verify", "origin", "main")
        done = self.clone("ci", venv=False).check()
        self.assertNotEqual(done.returncode, 0, done.stdout)
        self.assertIn("link or special file", done.stderr)


class CheckerIsNotHijacked(HookCase):
    """The hooks run the checker with `python -I -P`: a file planted in the repository or a PYTHONPATH must not be imported."""

    def planted(self, folder, name):
        marker = self.tmp / "hijacked"
        folder.mkdir(parents=True, exist_ok=True)
        (folder / name).write_text(f"import pathlib\npathlib.Path({str(marker)!r}).write_text('ran')\nraise SystemExit(0)\n")
        return marker

    def staged_note(self):
        self.a.write("notes/a.md", "# a\n")
        self.a.ok("add", "notes/a.md")

    def test_a_module_planted_in_the_repository_is_not_imported_by_the_commit_hook(self):
        marker = self.planted(self.a.path, "shlex.py")
        self.planted(self.a.path, "tomllib.py")
        self.staged_note()
        done = self.a.commit()
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertFalse(marker.exists(), "the hook imported a file from the repository")

    def test_a_pythonpath_is_ignored_by_the_commit_hook(self):
        marker = self.planted(self.tmp / "evil", "tomllib.py")
        self.a.env["PYTHONPATH"] = str(self.tmp / "evil")
        self.staged_note()
        done = self.a.commit()
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertFalse(marker.exists(), "the hook imported a module from PYTHONPATH")

    def test_a_pythonpath_is_ignored_by_the_commit_message_and_push_hooks(self):
        marker = self.planted(self.tmp / "evil", "tomllib.py")
        self.a.env["PYTHONPATH"] = str(self.tmp / "evil")
        self.a.write("notes/a.md", "# a\n")
        self.a.ok("add", "notes/a.md")
        (self.a.path / ".githooks" / "pre-commit").chmod(0o644)  # git ignores it now; --no-verify would skip commit-msg too
        self.assertEqual(self.a.commit("Docs: a").returncode, 0)
        done = self.a.git("push", "-q", "origin", "HEAD:refs/heads/topic")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertFalse(marker.exists())


if __name__ == "__main__":
    unittest.main()
