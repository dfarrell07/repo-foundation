"""The hooks end to end: a clone of this project (scripts/run_tests.py has made and committed it) and a bare origin, with
the installed hooks, so a refusal is what git does and not what a unit test of policy.py says. All fixtures are
invented and nothing here needs a key or `age`. The size limit and the units folder are the project's own."""

import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
import venv
from pathlib import Path

from tools.foundation import policy, seal

ROOT = Path(__file__).resolve().parents[1]
POLICY = policy.load(ROOT / "policy.toml")
UNITS = seal.units_dir(ROOT)
MAX_BYTES = int(POLICY["files"]["max_mib"] * 1024 * 1024)
TIMEOUT = 120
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
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name).resolve()
        (self.tmp / "home").mkdir()
        self.origin = self.tmp / "origin.git"
        Repo(ROOT, self.tmp / "home").ok("clone", "-q", "--bare", str(ROOT), str(self.origin))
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
        for n, secret in enumerate(SECRETS.values()):
            self.a.write(f"notes/{n}.md", f"{secret}\n")
        self.a.ok("add", "notes")
        done = self.refused(self.a, *(f"notes/{n}.md: holds {kind}" for n, kind in enumerate(SECRETS)))
        for secret in SECRETS.values():
            self.assertFalse(secret in done.stdout + done.stderr, "the secret was printed")

    def test_the_policy_and_the_engines_check_hold_whatever_the_projects_own_check_does(self):
        self.a.write("tools/demo/__main__.py", "")
        denied = ("a/private/x.md", "a/originals/x.md", "k/identity.md", "D/UNLOCKED/x.md", "b/Private/x\ny.md", f"{UNITS}/{UNIT}/UnLocked/human/x.md")
        others = ("data.bin", f"{SEALED}/human.age")
        for rel in (*denied, *others):
            self.a.write(rel)
        settings = (self.a.path / ".claude" / "settings.json").read_text()
        self.a.write(".claude/settings.json", "{}\n")
        self.a.ok("add", "-f", ".claude", "tools", *denied, *others)
        self.a.write(".claude/settings.json", settings)  # what is staged counts
        (self.a.path / SEALED / "human.age").unlink()
        self.refused(self.a, "not an age file", '"Edit(/policy.toml)" is missing', "data.bin: not allowed by policy.toml",
                     *(f"{rel}: denied by policy" for rel in denied))
        self.a.write("policy.toml", re.sub(r"(?m)^allow = \[.*", 'allow = ["*.*"]', (self.a.path / "policy.toml").read_text(), count=1))
        self.assertIn("lets every file in", self.a.check().stderr)

    def test_a_file_name_that_is_not_utf8_is_judged_like_any_other(self):
        blob = self.a.ok("rev-parse", "HEAD:policy.toml")
        for name, said in ((b"notes/\xff.md", "check: 0 problem"), (b"notes/\xff.exe", "not allowed by policy")):
            entry = f"100644,{blob},{os.fsdecode(name)}"
            self.a.ok("update-index", "--add", "--cacheinfo", entry)  # only in the index: not every disk takes such a name
            done = self.a.check()
            self.assertIn(said, done.stdout + done.stderr)

    def test_an_edit_of_a_shared_file_is_refused_in_the_index_and_on_the_disk(self):
        page = "docs/guard.md"
        text = (self.a.path / page).read_text()
        self.a.write(page, f"{text}edited\n")
        self.a.ok("add", page)
        self.a.write(page, text)
        self.refused(self.a, "shared files differ", "checked what is staged")
        self.a.ok("reset", "-q", "--hard")
        engine = self.a.path / "tools" / "foundation" / "policy.py"
        engine.write_text(engine.read_text() + "\n\ndef violations(*a, **k):\n    return []\n")  # not staged, but it is what checks
        self.a.write("private/a.md")
        self.a.ok("add", "-f", "private/a.md")
        self.refused(self.a, "shared files differ")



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

    def test_a_shared_file_is_no_place_for_a_private_word(self):
        """Everybody may read it in repo-foundation, and nobody here can take the word out."""
        self.words("Elm Street\npyfind\n")
        self.assertEqual(self.a.check().returncode, 0)
        self.a.write("docs/mine.md", "on Elm Street\n")
        self.a.ok("add", "docs/mine.md")
        self.refused(self.a, "docs/mine.md:1: a private word")

    def test_a_push_adds_no_commit_with_a_private_word_in_a_file_but_may_have_what_is_published(self):
        def commit(text, *args, rel="notes/a.md"):
            self.a.write(rel, text)
            self.a.ok("add", rel)
            self.a.ok("commit", "-q", "-m", "Docs: a note", *args)

        lines = "zebrafoo\n" + "a line\n" * 9
        commit(lines)
        self.a.ok("push", "-q", "origin", "HEAD:main")  # from before the list had the word
        self.a.ok("checkout", "-q", "-b", "topic", "HEAD~1")
        commit("x\n", rel="notes/other.md")
        self.words("zebrafoo\n")
        self.a.ok("merge", "-q", "--no-edit", "main")  # what is out already comes along, also in a file that both sides changed
        self.a.ok("push", "-q", "origin", "HEAD:topic")
        self.a.ok("checkout", "-q", "-b", "side", "main")
        commit(f"{lines}more\n", "--no-verify")
        self.a.ok("push", "-q", "origin", "HEAD:side")  # the word was there before
        self.a.ok("checkout", "-q", "main")
        commit(lines.replace("zebrafoo", "one"))
        self.a.ok("push", "-q", "origin", "HEAD:main")
        self.a.ok("checkout", "-q", "-b", "new")
        commit("one\nthe zebrafoo\n", "--no-verify", rel="notes/b.md")
        commit("x\n", "--no-verify", rel="notes/zebrafoo.md")
        commit("x\n", "--no-verify", rel="notes/b.md")  # a later commit takes nothing out of the history
        done = self.a.git("push", "-q", "origin", "HEAD:new")
        self.assertRegex(done.stderr, r"[0-9a-f]{10} notes/b\.md:2: a private word\n +[0-9a-f]{10} notes/\*\*\*\.md: the file name holds a private word\n")
        self.assertNotIn("zebrafoo", done.stderr)
        self.a.write("tools/foundation/project.toml", (self.a.path / "tools" / "foundation" / "project.toml").read_text().replace(
            "private_files = false", "private_files = true"))
        self.assertNotIn("a private word", self.a.git("push", "-q", "origin", "HEAD:new").stderr)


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
        self.a.ok("push", "-q", "--no-verify", "origin", "HEAD:refs/heads/work")
        for base in ("0" * 40, ""):  # CI, for a first push: that the remote has the commit already is no reason to skip it
            self.assertIn("message: ", self.scan(self.a, base).stderr)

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
            age = b"age-encryption.org/v1\n\xff\xfe\x80\0" + f"{text}\n".encode()  # as a real one, it is no UTF-8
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
                    self.assertIn("make seal", done.stderr)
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
                self.assertNotIn("make seal", self.a.check().stderr)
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
        self.assertNotIn("make seal", self.a.check().stderr)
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


    def test_a_key_added_by_a_commit_without_a_parent_is_refused(self):
        self.a.ok("config", "log.showRoot", "false")
        self.a.ok("checkout", "-q", "--orphan", "other")
        self.past_the_hooks("notes/a.md", f"{KEY}\n")
        self.assertIn("adds an age secret key", self.a.git("push", "-q", "origin", "other").stderr)

    def test_what_a_merge_commit_itself_adds_is_scanned_however_the_persons_git_shows_it(self):
        self.a.ok("checkout", "-q", "-b", "topic")
        self.past_the_hooks("notes/t.md")
        self.a.ok("checkout", "-q", "main")
        self.past_the_hooks("notes/m.md")
        self.a.ok("merge", "-q", "--no-ff", "--no-commit", "topic")
        denied = f"{UNITS}/{UNIT}/unlocked/human/a.md"
        self.a.write(denied)
        self.a.ok("add", "-f", denied)
        self.a.write(".gitattributes", "notes/evil.md diff=hide\n")
        self.past_the_hooks("notes/evil.md", f"{KEY}\n", "merge")
        for name, value in (("log.diffMerges", "off"), ("color.ui", "always"), ("diff.hide.textconv", "echo nothing-to-see")):
            self.a.ok("config", name, value)
        done = self.push()
        self.assertIn("adds an age secret key", done.stderr)
        self.assertIn(f"{denied}: denied by policy", done.stderr)
        self.assertFalse(KEY in done.stdout + done.stderr, "the key was printed")

    def test_a_line_that_git_kept_in_a_message_is_read_though_the_commit_hook_let_it_pass(self):
        self.a.ok("commit", "-q", "--allow-empty", "-m", "Docs: x\n\n# private/x")  # the hook cannot tell whether git drops the line
        self.assertIn("message: line 3: a path into a folder of unsealed data", self.push().stderr)

    def test_the_name_of_a_branch_or_tag_and_the_message_of_each_annotated_tag_are_read(self):
        self.a.ok("push", "-q", "origin", "HEAD:refs/heads/find-box-ab12")  # an id only where there is an inventory
        self.a.write(f"{SEALED}/inventory.recipients", "")
        self.a.write(".git/info/scan-words", "zebrafoo\ntag\n")
        token = SECRETS["a GitHub token"]
        for name, message, target in (("v1", "a clean message", "HEAD"), ("v2", f"rotate\n\n# {token}", "HEAD"), ("v3", "outer", "v2"),
                                      ("zebrafoo", "a clean message", "HEAD"), ("file", "a clean message", "HEAD:policy.toml")):
            self.a.ok("tag", "-a", "-m", message, "--cleanup=verbatim", name, target)
        self.a.ok("tag", "folder", "HEAD^{tree}")
        for ref, said in (("HEAD:refs/heads/find-box-ab13", "an inventory id"), (":refs/heads/find-box-ab12", ""),
                          ("HEAD:refs/heads/fix-zebrafoo", "name holds a private word"), ("HEAD:refs/tags/zebrafoo", "name holds a private word"),
                          ("HEAD:refs/zebrafoo/x", "name holds a private word"), ("v1:refs/tags/v9", ""),
                          ("v2:refs/tags/v8", "message: line 3: a GitHub token"), ("v3:refs/tags/v8", "message: line 3: a GitHub token"),
                          ("zebrafoo:refs/tags/v8", "name: a private word"), ("file:refs/tags/v8", "put it on a commit"),
                          ("folder:refs/tags/v8", "put it on a commit")):  # a tag may name what no commit brings
            with self.subTest(ref=ref):
                done = self.a.git("push", "-q", "origin", ref)
                self.assertEqual(done.returncode == 0, not said, done.stderr)
                self.assertIn(said, done.stderr)
                self.assertNotRegex(done.stderr.replace(str(ref), ""), f"zebrafoo|{token}|ab13")

    def test_what_the_remote_is_not_known_to_have_is_scanned(self):
        other = self.clone("other")
        other.ok("commit", "-q", "--allow-empty", "-m", "Docs: not fetched here")
        other.ok("push", "-q", "origin", "main")
        clean = self.a.ok("rev-parse", "HEAD")
        self.a.ok("commit", "-q", "--allow-empty", "--no-verify", "-m", f"Docs: {KEY}")
        # a push over it, a new branch, and a source with a space, which git hands on as it was typed
        for args in (("-f", "origin", "HEAD:main"), ("origin", "HEAD:refs/heads/new"), ("origin", "HEAD@{0 seconds ago}:refs/heads/new")):
            with self.subTest(args=args):
                done = self.a.git("push", "-q", *args)
                self.assertNotEqual(done.returncode, 0)
                self.assertIn("message: line 1: an age secret key", done.stderr)
        self.assertNotEqual(self.a.run(["sh", "-c", "echo refs/heads/new | .githooks/pre-push origin url"]).returncode, 0)  # no line of git's
        self.a.ok("push", "-q", "-f", "origin", f"{clean}:main")


class CommitMessageHook(HookCase):
    def test_a_message_is_refused_without_a_word_of_it_and_an_ordinary_one_passes(self):
        self.a.write("policy.toml", (self.a.path / "policy.toml").read_text().replace("words = []", 'words = ["router_admin"]', 1))
        self.a.write(".git/info/scan-words", "# local words\ncodename-y\n")
        self.a.ok("worktree", "add", "-q", "-b", "side", str(self.tmp / "side"))
        side, token = Repo(self.tmp / "side", self.tmp / "home"), SECRETS["a GitHub token"]
        for repo, message, said in ((self.a, f"Docs: x\n\n# {token}", "line 3: a GitHub token"),  # with -F git keeps such lines
                                    (self.a, f"Docs: x\n# {'-' * 24} >8 {'-' * 24}\n{token}", "line 3: a GitHub token"),
                                    (self.a, "Docs: the Router-Admin page", "line 1: a private word"), (self.a, "Docs: Codename-Y", "line 1: a private word"),
                                    (side, "Docs: Codename-Y", "line 1: a private word")):
            with self.subTest(message=message, repo=repo.path.name):
                (self.tmp / "message").write_text(message)
                done = repo.git("commit", "-q", "--allow-empty", "-F", str(self.tmp / "message"))
                self.assertNotEqual(done.returncode, 0)
                self.assertIn(f"commit-msg: refused, the message would publish data that is not sealed:\n  {said}", done.stderr)
                self.assertNotRegex(done.stderr, f"(?i){token}|router|codename")
        side.ok("commit", "-q", "--allow-empty", "-m", "Docs: a note")
        self.a.ok("checkout", "-q", "-b", "private/topic")
        self.a.ok("commit", "-q", "--allow-empty", "-m", "Docs: on a branch")
        self.a.ok("checkout", "-q", "main")
        self.a.ok("merge", "-q", "--no-ff", "--no-edit", "private/topic")


class HookSetup(HookCase):
    """What the hooks run, and with which Python."""

    def test_a_clone_without_the_dev_environment_fails_closed(self):
        bare = self.clone("novenv", venv=False)
        commit, push = ("commit", "-q", "--allow-empty", "-m", "Docs: a note"), ("push", "-q", "origin", "HEAD:refs/heads/topic")
        for hook, args in (("pre-commit", commit), ("commit-msg", commit), ("pre-push", push)):
            done = bare.git(*args)
            self.assertNotEqual(done.returncode, 0, hook)
            self.assertIn(f"{hook}: no .venv with Python 3.12 or later (here or in the main checkout); run make install", done.stderr)
            (bare.path / ".githooks" / hook).chmod(0o644)  # git passes it over now, so the next one is tried

    def test_a_pth_planted_in_the_venv_does_not_run_from_a_hook_that_needs_no_package(self):
        venv.create(self.a.path / ".venv", clear=True, symlinks=True)
        site = next((self.a.path / ".venv" / "lib").glob("python*")) / "site-packages"
        (site / "x.pth").write_text(f"import pathlib; pathlib.Path({str(self.tmp / 'ran')!r}).touch()\n")
        self.a.write("msg.txt", "Docs: a note\n")
        for command in ([".githooks/commit-msg", "msg.txt"], ["git", "push", "-q", "origin", "HEAD:refs/heads/topic"]):
            done = self.a.run(command)  # not pre-commit: it runs the project's code, which may need its packages
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertFalse((self.tmp / "ran").exists(), command)

    def test_install_git_switches_every_hook_on_and_each_runs_the_global_one_of_its_name(self):
        folder, log, no = (self.tmp / name for name in ("global", "log", "no"))
        folder.mkdir()
        names = ("commit-msg", "pre-commit", "pre-push", "prepare-commit-msg")
        for name in names:
            (folder / name).write_text(f"#!/bin/sh\necho {name} $({'cat' if name == 'pre-push' else ':'}) >> '{log}'\n! grep -qx {name} '{no}'\n")
            (folder / name).chmod(0o755)
        (self.tmp / "gitconfig").write_text("[include]\n\tpath = included\n")
        (self.tmp / "included").write_text(f"[core]\n\thooksPath = {folder}\n")
        self.a.env["GIT_CONFIG_GLOBAL"] = str(self.tmp / "gitconfig")
        for hook in (self.a.path / ".githooks").iterdir():
            hook.chmod(0o644)
        self.assertEqual(self.a.run(["make", "install-git"]).returncode, 0)

        def works():
            return [self.a.git(*args).returncode == 0 for args in (("commit", "-q", "--allow-empty", "-m", "Docs: a note"),
                                                                    ("push", "-q", "origin", "HEAD:refs/heads/work"))]
        no.write_text("")
        self.assertEqual(works(), [True, True])
        ran = log.read_text().splitlines()
        self.assertEqual(sorted(line.split()[0] for line in ran), sorted(names))
        self.assertRegex(ran[-1], r"^pre-push HEAD [0-9a-f]{40} refs/heads/work 0{40}$")  # it gets the lines of git too
        for name in names:
            no.write_text(f"{name}\n")
            self.assertEqual(works(), [name == "pre-push", name != "pre-push"], name)
            (folder / name).chmod(0o644)
        self.assertEqual(works(), [True, True])  # one that is not executable is none
        (self.tmp / "included").write_text(f"[core]\n\thooksPath = {self.a.path / '.githooks'}\n")
        self.assertEqual(works(), [True, True])  # no hook runs itself again


class Policy(unittest.TestCase):
    """What the lists of policy.py and those of a policy.toml let in."""

    def problems(self, files, *paths):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "policy.toml").write_text(f"[files]\n{files}\n")
            return policy.violations(paths, policy.load(Path(tmp) / "policy.toml")["files"])

    def test_a_project_adds_patterns_to_the_shared_lists_and_takes_none_away(self):
        paths = ("a.md", ".gitattributes", "requirements-dev.in", "Makefile", "a.csv", "data/x/y.csv", "k/server.key", "k/server.pem", "k/identity", "notes/draft.md")
        for files, refused in (("", paths[4:9]), ("allow = []\ndeny = []", paths[4:9]),
                               ('allow = ["data/**", "*.key", "*.pem", "identity*"]\ndeny = ["notes/**"]', (paths[4], *paths[6:]))):
            self.assertEqual([line.split(":")[0] for line in self.problems(files, *paths)], list(refused), files)

    def test_a_refusal_says_what_a_person_adds(self):
        for path, said in (("data/readings.dat", '"*.dat"'), ("Notes.d/LICENSE", '"Notes.d/LICENSE"')):  # a name without an ending
            self.assertIn(f"a person adds {said} to allow under [files] in policy.toml", self.problems("", path)[0])

    def test_a_file_that_make_reads_before_the_makefile_is_refused_even_where_all_is_allowed(self):
        for path in ("GNUmakefile", "sub/makefile", "sub/gnumakefile", ".venv/bin/x.py"):
            self.assertIn(f"{path}: denied", self.problems('allow = ["**"]', path)[0])


if __name__ == "__main__":
    unittest.main()
