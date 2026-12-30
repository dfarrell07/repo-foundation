"""Sealed bundles against the real `age` CLI with plain (software) keys; YubiKey steps are interactive and not run here."""

import contextlib
import fcntl
import hashlib
import io
import os
import re
import select
import shutil
import subprocess
import sys
import tarfile
import tempfile
import types
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools.foundation import __main__ as cli  # noqa: E402
from tools.foundation import drift, history, seal  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
UNITS = seal.units_dir(ROOT)  # the project's unit folder name (policy.toml [repo] units_dir)
OWNERS = ["alpha", "beta"]
REAL_EXCLUDE = seal.exclude_from_backup
for _name in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_COMMON_DIR", "GIT_OBJECT_DIRECTORY", "GIT_PREFIX"):
    os.environ.pop(_name, None)  # set by a hook or `git rebase --exec` in a worktree: the tests' git would write to the real repository
# the developer's git config never leaks in: not their files, the default ignore file, or settings handed down in the environment
GIT_ISOLATED = {"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_PARAMETERS": "", "GIT_CONFIG_COUNT": "0", "XDG_CONFIG_HOME": os.devnull}
GIT_ENV = {**os.environ, **GIT_ISOLATED}


def keygen(path):
    out = subprocess.run(["age-keygen", "-o", str(path)], capture_output=True, text=True, check=True)
    return re.search(r"(age1[a-z0-9]+)", out.stderr + out.stdout).group(1)


def age_with_passphrase(argv, passphrase, stdout_path):
    """Run `age -p` or `age -d` on a block with the passphrase typed at its terminal prompt (a pseudo-terminal: age reads the passphrase
    from /dev/tty, not from a pipe). Returns the exit status; the output goes to stdout_path."""
    import pty
    pid, fd = pty.fork()
    if pid == 0:
        os.dup2(os.open(stdout_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), 1)
        os.execvp(argv[0], argv)
    typed, deadline = 0, time.time() + 30
    while time.time() < deadline:
        ready, _, _ = select.select([fd], [], [], 0.5)
        if not ready:
            continue
        try:
            chunk = os.read(fd, 4096)
        except OSError:
            break
        if not chunk:
            break
        if b"assphrase" in chunk and typed < 2:  # `-p` asks twice (passphrase, confirm), `-d` once
            os.write(fd, passphrase.encode() + b"\n")
            typed += 1
    return os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])


class Bundles(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # A missing age fails the gate: the sealed-bundle tests are the ones that protect the data, so they never skip quietly.
        if not (shutil.which("age") and shutil.which("age-keygen")):
            raise AssertionError("age is required to run the sealed-bundle tests: install age (brew install age, apt install age)")

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp()).resolve()  # macOS keeps its temporary folders behind a symlink; the engine's ROOT has none
        self.addCleanup(shutil.rmtree, self.tmp)
        (self.tmp / "policy.toml").write_text(f'[repo]\nunits_dir = "{UNITS}"\n')
        self.house = self.tmp / UNITS / "x"
        (self.house / "sealed").mkdir(parents=True)
        self.env = mock.patch.dict(os.environ, {seal.CONFIG_ENV: str(self.tmp / "cfg")})
        self.env.start()
        self.addCleanup(self.env.stop)
        os.environ.pop("CLAUDECODE", None)  # restored by env.stop; these tests may run under an agent
        self.keys = {}
        for who, kind in (("alpha", "primary"), ("beta", "primary"), ("offline", "recovery")):
            self.keys[who] = (self.tmp / f"{who}.txt", keygen(self.tmp / f"{who}.txt"))
            seal.add_recipient(self.house, ["human"], who, kind, self.keys[who][1])
        # the agents-running guard is accident prevention; these tests are not run under it
        p = mock.patch.object(seal, "agents_running", return_value=[])
        p.start()
        self.addCleanup(p.stop)
        p = mock.patch.object(seal, "exclude_from_backup")  # never run the real tmutil from tests
        p.start()
        self.addCleanup(p.stop)

    def human(self):
        return self.house / "unlocked" / "human"

    def make(self, text="secret one"):
        self.human().mkdir(parents=True)
        (self.human() / "codes.yml").write_text(text)
        seal.approve(self.house, "human", OWNERS)

    def test_round_trip_with_each_owner_and_recovery(self):
        self.make()
        self.assertTrue(seal.seal(self.house, "human", OWNERS))
        self.assertEqual(seal.check_bundle(self.house, "human", OWNERS), [])
        for who in ("alpha", "beta", "offline"):
            shutil.rmtree(self.house / "unlocked")
            seal.unlock(self.house, "human", self.keys[who][0], OWNERS)
            self.assertEqual((self.human() / "codes.yml").read_text(), "secret one")

    def test_a_recipient_added_after_the_approval_check_is_not_sealed_to(self):
        """seal reads the recipients bytes once: the keys it seals to are the ones it checked and found approved."""
        self.make()
        evil = self.tmp / "evil.txt"
        evil_key = keygen(evil)
        real = seal.approved
        rec = self.house / "sealed" / "human.recipients"

        def approved_then_swapped(*args, **kwargs):
            result = real(*args, **kwargs)
            rec.write_text(rec.read_text() + f"# alpha spare\n{evil_key}\n")  # another process, right after the check
            return result

        with mock.patch.object(seal, "approved", approved_then_swapped):
            self.assertTrue(seal.seal(self.house, "human", OWNERS))
        with self.assertRaises(seal.SealError):
            seal.age(["-d", "-i", str(evil)], (self.house / "sealed" / "human.age").read_bytes())
        seal.age(["-d", "-i", str(self.keys["alpha"][0])], (self.house / "sealed" / "human.age").read_bytes())

    def test_unchanged_content_is_not_resealed(self):
        self.make()
        self.assertTrue(seal.seal(self.house, "human", OWNERS))
        before = (self.house / "sealed" / "human.age").read_bytes()
        self.assertFalse(seal.seal(self.house, "human", OWNERS))
        self.assertEqual((self.house / "sealed" / "human.age").read_bytes(), before)

    def test_lock_refuses_unsealed_changes(self):
        self.make()
        seal.seal(self.house, "human", OWNERS)
        (self.human() / "codes.yml").write_text("changed")
        with self.assertRaises(seal.SealError):
            seal.lock(self.house, "human")
        self.assertTrue(self.human().exists())
        self.assertTrue(seal.lock(self.house, "human", discard=True))
        self.assertFalse(self.human().exists())

    def test_unlock_does_not_delete_a_folder_that_appeared_while_age_ran(self):
        self.make("v1")
        seal.seal(self.house, "human", OWNERS)
        seal.lock(self.house, "human")
        real = seal.age

        def racing(*a, **k):
            out = real(*a, **k)
            self.human().mkdir(parents=True)
            (self.human() / "mine.txt").write_text("only copy")
            return out
        with mock.patch.object(seal, "age", racing), self.assertRaises(seal.SealError):
            seal.unlock(self.house, "human", self.keys["alpha"][0], OWNERS)
        self.assertEqual((self.human() / "mine.txt").read_text(), "only copy")

    def test_write_tree_removes_only_what_it_created(self):
        folder = self.tmp / "made"
        with mock.patch.object(seal, "private_dir", side_effect=OSError(28, "No space left on device")), self.assertRaises(seal.SealError):
            seal.write_tree(folder, {"a/b": b"x"})
        self.assertFalse(folder.exists())

    def test_write_tree_names_a_folder_that_appeared_only_for_that_error(self):
        taken = self.tmp / "taken"
        taken.mkdir()
        with self.assertRaisesRegex(seal.SealError, "appeared meanwhile"):
            seal.write_tree(taken, {"a": b"x"})
        with self.assertRaises(seal.SealError) as cm:
            seal.write_tree(self.tmp / "no" / "parent", {"a": b"x"})
        self.assertNotIn("appeared meanwhile", str(cm.exception))

    def test_lock_after_seal_removes_plain_copy(self):
        self.make()
        seal.seal(self.house, "human", OWNERS)
        self.assertTrue(seal.lock(self.house, "human"))
        self.assertFalse((self.house / "unlocked").joinpath(".human.sha256").exists())

    def test_seal_refuses_the_rest_of_a_working_copy_whose_lock_was_cut_short(self):
        self.make()
        (self.human() / "second.yml").write_text("secret two")
        seal.seal(self.house, "human", OWNERS)
        before = (self.house / "sealed" / "human.age").read_bytes()

        def killed(folder):
            (Path(folder) / "second.yml").unlink()
            raise KeyboardInterrupt

        with mock.patch.object(seal.shutil, "rmtree", killed), self.assertRaises(KeyboardInterrupt):
            seal.lock(self.house, "human")
        with self.assertRaises(seal.SealError):
            seal.seal(self.house, "human", OWNERS)
        self.assertEqual((self.house / "sealed" / "human.age").read_bytes(), before)
        with self.assertRaises(seal.SealError) as caught:
            seal.lock(self.house, "human")
        self.assertIn("Do not seal it", str(caught.exception))
        self.assertTrue(seal.lock(self.house, "human", discard=True))

    def test_a_working_copy_deleted_by_hand_leaves_nothing_that_vouches_for_the_next_one(self):
        self.make()
        seal.seal(self.house, "human", OWNERS)
        shutil.rmtree(self.human())
        self.assertFalse(seal.lock(self.house, "human"))
        self.make("only this")  # a new folder, not the bundle's content
        with self.assertRaisesRegex(seal.SealError, "changed since you unlocked"):
            seal.seal(self.house, "human", OWNERS)

    def test_an_unlock_cut_short_after_a_copy_was_deleted_by_hand_is_not_sealed(self):
        self.make()
        seal.seal(self.house, "human", OWNERS)
        shutil.rmtree(self.human())

        def half(folder, files):
            folder.mkdir()
            raise KeyboardInterrupt

        with mock.patch.object(seal, "write_tree", side_effect=half), self.assertRaises(KeyboardInterrupt):
            seal.unlock(self.house, "human", self.keys["alpha"][0], OWNERS)
        with self.assertRaisesRegex(seal.SealError, "changed since you unlocked"):
            seal.seal(self.house, "human", OWNERS)

    def test_unapproved_recipient_change_blocks_unlock(self):
        self.make()
        seal.seal(self.house, "human", OWNERS)
        seal.lock(self.house, "human")
        extra = keygen(self.tmp / "evil.txt")
        seal.add_recipient(self.house, ["human"], "alpha", "spare", extra)
        with self.assertRaises(seal.SealError) as caught:
            seal.unlock(self.house, "human", self.keys["alpha"][0], OWNERS)
        self.assertIn("never approved", str(caught.exception))
        # the stale ciphertext no longer matches the recipients: the gate says so
        self.assertTrue(any("still sealed to the old keys" in p for p in seal.bundle_warnings(self.house, "human")))

    def test_unapproved_recipient_change_blocks_seal(self):
        self.make()
        seal.seal(self.house, "human", OWNERS)
        seal.add_recipient(self.house, ["human"], "alpha", "spare", keygen(self.tmp / "evil.txt"))
        with self.assertRaises(seal.SealError) as caught:
            seal.seal(self.house, "human", OWNERS)
        self.assertIn("was not approved", str(caught.exception))

    def test_adding_a_key_rewraps_in_runbook_order(self):
        self.make()
        seal.seal(self.house, "human", OWNERS)
        seal.lock(self.house, "human")
        spare = self.tmp / "spare.txt"
        seal.add_recipient(self.house, ["human"], "beta", "spare", keygen(spare))
        self.assertTrue(any("still sealed to the old keys" in p for p in seal.bundle_warnings(self.house, "human")))
        seal.approve(self.house, "human", OWNERS)
        seal.unlock(self.house, "human", self.keys["alpha"][0], OWNERS)  # unlock comes before seal in the runbook
        self.assertTrue(seal.seal(self.house, "human", OWNERS))  # no force: the recipients changed
        seal.lock(self.house, "human")
        seal.unlock(self.house, "human", spare, OWNERS)
        self.assertEqual(seal.check_bundle(self.house, "human", OWNERS), [])

    def test_swapping_a_key_with_the_same_count_is_caught_and_rewrapped(self):
        self.make()
        seal.seal(self.house, "human", OWNERS)
        seal.lock(self.house, "human")
        rec = self.house / "sealed" / "human.recipients"
        newer = self.tmp / "ew2.txt"
        rec.write_text(rec.read_text().replace(self.keys["beta"][1], keygen(newer)))
        self.assertTrue(any("still sealed to the old keys" in p for p in seal.bundle_warnings(self.house, "human")))
        seal.approve(self.house, "human", OWNERS)
        seal.unlock(self.house, "human", self.keys["alpha"][0], OWNERS)
        self.assertTrue(seal.seal(self.house, "human", OWNERS))
        seal.lock(self.house, "human")
        self.assertEqual(seal.check_bundle(self.house, "human", OWNERS), [])
        seal.unlock(self.house, "human", newer, OWNERS)
        seal.lock(self.house, "human")
        with self.assertRaises(seal.SealError):
            seal.unlock(self.house, "human", self.keys["beta"][0], OWNERS)  # the retired key no longer opens it

    def test_removing_a_key_means_it_cannot_open_new_seal(self):
        self.make()
        seal.seal(self.house, "human", OWNERS)
        seal.lock(self.house, "human")
        rec = self.house / "sealed" / "human.recipients"
        lost = self.keys["beta"][1]
        rec.write_text(rec.read_text().replace(f"# beta primary\n{lost}\n", ""))
        seal.approve(self.house, "human", ["alpha"])
        seal.unlock(self.house, "human", self.keys["alpha"][0], ["alpha"])
        self.assertTrue(seal.seal(self.house, "human", ["alpha"]))
        seal.lock(self.house, "human")
        with self.assertRaises(seal.SealError):
            seal.unlock(self.house, "human", self.keys["beta"][0], ["alpha"])

    def test_lock_refuses_when_ciphertext_was_replaced_under_the_working_copy(self):
        self.make("v1")
        seal.seal(self.house, "human", OWNERS)
        old = (self.house / "sealed" / "human.age").read_bytes()
        (self.human() / "codes.yml").write_text("v2")
        seal.seal(self.house, "human", OWNERS)
        (self.house / "sealed" / "human.age").write_bytes(old)  # a checkout put the older ciphertext back
        with self.assertRaises(seal.SealError):
            seal.lock(self.house, "human")
        self.assertTrue(self.human().exists())

    def test_an_older_ciphertext_put_back_after_a_key_change_fails_the_gate(self):
        self.make()
        seal.seal(self.house, "human", OWNERS)
        old = (self.house / "sealed" / "human.age").read_bytes()
        seal.lock(self.house, "human")
        rec = self.house / "sealed" / "human.recipients"
        rec.write_text(rec.read_text().replace(self.keys["beta"][1], keygen(self.tmp / "ew2.txt")))
        seal.approve(self.house, "human", OWNERS)
        seal.unlock(self.house, "human", self.keys["alpha"][0], OWNERS)
        seal.seal(self.house, "human", OWNERS)
        seal.lock(self.house, "human")
        self.assertEqual(seal.check_bundle(self.house, "human", OWNERS), [])
        (self.house / "sealed" / "human.age").write_bytes(old)  # a bad merge puts the retired-key ciphertext back
        self.assertTrue(seal.check_bundle(self.house, "human", OWNERS))

    def test_seal_after_the_ciphertext_changed_refuses_instead_of_dropping_it(self):
        self.make("mine")
        seal.seal(self.house, "human", OWNERS)
        age_file = self.house / "sealed" / "human.age"
        other = self.tmp / "other"
        shutil.copytree(self.human(), other)
        (other / "theirs.yml").write_text("their new file")
        mine = age_file.read_bytes()
        seal.seal(self.house, "human", OWNERS)  # no change: nothing written
        # the other owner's commit arrives: a different valid ciphertext
        theirs = seal.age(["-R", str(self.house / "sealed" / "human.recipients")], seal.pack(seal.read_tree(other)))
        age_file.write_bytes(theirs)
        (self.human() / "codes.yml").write_text("mine, edited")
        with self.assertRaises(seal.SealError) as caught:
            seal.seal(self.house, "human", OWNERS)
        self.assertIn("changed since you unlocked", str(caught.exception))
        self.assertEqual(age_file.read_bytes(), theirs)  # untouched
        self.assertNotEqual(mine, theirs)
        self.assertTrue(seal.seal(self.house, "human", OWNERS, force=True))

    def test_seal_refuses_what_unlock_would_refuse(self):
        self.make()
        (self.human() / "big.bin").write_bytes(b"x" * (seal.MAX_FILE_MIB * 2**20 + 1))
        with self.assertRaises(seal.SealError):
            seal.seal(self.house, "human", OWNERS)
        (self.human() / "big.bin").unlink()
        (self.human() / ".DS_Store").write_bytes(b"x")
        self.assertTrue(seal.seal(self.house, "human", OWNERS))  # .DS_Store is skipped, so lock works
        self.assertTrue(seal.lock(self.house, "human"))

    def test_symlinked_unlocked_folder_is_refused(self):
        self.make()
        seal.seal(self.house, "human", OWNERS)
        seal.lock(self.house, "human")
        elsewhere = self.tmp / "elsewhere"
        elsewhere.mkdir()
        (self.house / "unlocked").rmdir() if (self.house / "unlocked").exists() else None
        (self.house / "unlocked").symlink_to(elsewhere)
        with self.assertRaises(seal.SealError):
            seal.unlock(self.house, "human", self.keys["alpha"][0], OWNERS)

    def test_unlock_refusals_and_modes(self):
        self.make()
        seal.seal(self.house, "human", OWNERS)
        with self.assertRaisesRegex(seal.SealError, "already unlocked"):
            seal.unlock(self.house, "human", self.keys["alpha"][0], OWNERS)
        seal.lock(self.house, "human")
        self.assertFalse(seal.lock(self.house, "human"))  # already locked
        with self.assertRaisesRegex(seal.SealError, "no identity file"):
            seal.unlock(self.house, "human", self.tmp / "nope.txt", OWNERS)
        with self.assertRaisesRegex(seal.SealError, "agent.age does not exist"):
            seal.unlock(self.house, "agent", self.keys["alpha"][0], OWNERS)
        seal.unlock(self.house, "human", self.keys["alpha"][0], OWNERS)
        self.assertEqual((self.human() / "codes.yml").stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.human().stat().st_mode & 0o777, 0o700)
        self.assertEqual((self.house / "unlocked").stat().st_mode & 0o777, 0o700)

    def test_seal_says_what_is_missing_and_refuses_recipients_that_break_the_rules(self):
        with self.assertRaisesRegex(seal.SealError, "nothing to seal"):
            seal.seal(self.house, "human", OWNERS)
        (self.house / "unlocked" / "agent").mkdir(parents=True)
        with self.assertRaisesRegex(seal.SealError, "no agent.recipients"):
            seal.seal(self.house, "agent", OWNERS)
        self.make()  # approved, with a primary key for alpha and beta
        with self.assertRaisesRegex(seal.SealError, "no primary key for gamma"):
            seal.seal(self.house, "human", [*OWNERS, "gamma"])

    def test_the_gate_compares_the_ciphertext_with_the_list_of_keys(self):
        """The sidecar is a plain file, so a ciphertext sealed to other keys than the list says is found even when it vouches for it."""
        self.make()
        seal.seal(self.house, "human", OWNERS)
        seal.add_recipient(self.house, ["human"], "alpha", "spare", keygen(self.tmp / "s.txt"))
        seal.sidecar(self.house, "human").write_text(seal.sealed_pair(self.house, "human") + "\n")
        self.assertRegex("\n".join(seal.check_bundle(self.house, "human", OWNERS)), "sealed to 3 keys but recipients lists 4")
        seal.paths(self.house, "human")[0].unlink()
        self.assertRegex("\n".join(seal.check_bundle(self.house, "human", OWNERS)), "recipients without human.age")

    def test_a_ciphertext_without_its_recipients_file_is_a_problem(self):
        self.make()
        seal.seal(self.house, "human", OWNERS)
        self.rec_path("human").unlink()
        self.assertEqual(seal.check_bundle(self.house, "human", OWNERS), ["x/human: human.age without human.recipients"])
        seal.paths(self.house, "human")[1].write_text("not a key\n")
        self.assertRegex("\n".join(seal.check_bundle(self.house, "human", OWNERS)), "line 1 is not an age public key")

    def test_a_recipient_is_added_only_once_with_a_known_kind_and_a_plain_owner_name(self):
        before = self.recipients_text()
        for owner, kind, key, said in (("alpha", "primary", self.keys["alpha"][1], "already a recipient"), ("alpha", "boss", "age1" + "q" * 30, "kind is"),
                                       ("Al pha", "spare", "age1" + "q" * 30, "lowercase"), ("alpha", "spare", "ssh-ed25519 AAAA", "not an age")):
            with self.subTest(said=said), self.assertRaisesRegex(seal.SealError, said):
                seal.add_recipient(self.house, ["human"], owner, kind, key)
        self.assertEqual(self.recipients_text(), before)
        rec = self.house / "sealed" / "human.recipients"
        rec.write_text(before.rstrip("\n"))  # a file without a last newline
        seal.add_recipient(self.house, ["human"], "alpha", "spare", "age1" + "q" * 30)
        self.assertEqual(len(seal.parse_recipients(rec.read_text())), 4)

    def test_what_cannot_be_read_is_never_left_out_without_a_word(self):
        self.make()
        (self.human() / "scans").mkdir()
        (self.human() / "scans" / "passport.txt").write_text("page one")
        (self.house / "sealed" / "old").mkdir()
        folders = [self.human() / "scans", self.house / "sealed" / "old", self.house / "sealed"]
        real = {name: getattr(os, name) for name in ("scandir", "listdir")}  # patched, not chmod: root reads everything

        def unreadable(name, blocked):
            def look(path="."):
                if Path(path) == blocked:
                    raise PermissionError(13, "Permission denied", str(path))
                return real[name](path)
            return mock.patch.object(os, name, look)

        def when_blocked(folder, call):
            with unreadable("scandir", folder), unreadable("listdir", folder):
                return call()

        with self.assertRaises(PermissionError):
            when_blocked(folders[0], lambda: seal.seal(self.house, "human", OWNERS))
        self.assertFalse((self.house / "sealed" / "human.age").exists())
        seal.seal(self.house, "human", OWNERS)
        self.assertIn("cannot be read", when_blocked(folders[1], lambda: seal.check_sealed_folder(self.house))[0])
        dest = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, dest)
        seal.backup(self.tmp, dest)
        for call in (lambda: seal.backup(self.tmp, dest), lambda: seal.verify_backup(dest, self.tmp)):
            with self.assertRaises(PermissionError):
                when_blocked(folders[2], call)

    def test_a_lost_or_empty_ciphertext_is_not_backed_up_over_the_good_copy(self):
        self.make()
        seal.seal(self.house, "human", OWNERS)
        dest = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, dest)
        seal.backup(self.tmp, dest)
        age = self.house / "sealed" / "human.age"
        copy = dest / age.relative_to(self.tmp)
        kept = copy.read_bytes()
        for damage in (lambda: age.write_bytes(b""), age.unlink):
            damage()
            with self.assertRaisesRegex(seal.SealError, "is missing or is not the one that was sealed"):
                seal.backup(self.tmp, dest)
            self.assertEqual(copy.read_bytes(), kept)

    def test_a_full_disk_is_an_error_line_not_a_traceback(self):
        shown = io.StringIO()
        with mock.patch.object(cli, "cmd_check", side_effect=OSError(28, "No space left on device")), contextlib.redirect_stderr(shown):
            self.assertEqual(cli.main(["check"]), 1)
        self.assertIn("error: [Errno 28] No space left on device", shown.getvalue())

    def test_backup_refuses_the_repository_itself_and_an_empty_one(self):
        with self.assertRaisesRegex(seal.SealError, "outside the repository"):
            seal.backup(self.tmp, self.tmp)
        shutil.rmtree(self.house / "sealed")
        dest = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, dest)
        with self.assertRaisesRegex(seal.SealError, "nothing to back up"):
            seal.backup(self.tmp, dest / "new")
        with self.assertRaisesRegex(seal.SealError, "no SHA256SUMS"):
            seal.verify_backup(dest)

    def test_verify_backup_catches_tampering_and_bad_lines(self):
        self.make()
        seal.seal(self.house, "human", OWNERS)
        dest = self.tmp.parent / ("bk2-" + self.tmp.name)
        self.addCleanup(shutil.rmtree, dest, ignore_errors=True)
        seal.backup(self.tmp, dest)
        target = next(dest.glob(f"{UNITS}/x/sealed/human.age"))
        target.write_bytes(b"tampered")
        with self.assertRaises(seal.SealError):
            seal.verify_backup(dest)
        (dest / "SHA256SUMS").write_text("0" * 64 + "  ../../etc/passwd\n")
        with self.assertRaises(seal.SealError):
            seal.verify_backup(dest)
        (dest / "SHA256SUMS").write_text("")
        with self.assertRaises(seal.SealError):
            seal.verify_backup(dest)

    def test_unlock_human_refused_while_agents_run(self):
        self.make()
        seal.seal(self.house, "human", OWNERS)
        seal.lock(self.house, "human")
        with mock.patch.object(seal, "agents_running", return_value=["claude"]):
            with self.assertRaises(seal.SealError):
                seal.unlock(self.house, "human", self.keys["alpha"][0], OWNERS)

    def test_backup_verifies_and_stays_outside_repo(self):
        self.make()
        seal.seal(self.house, "human", OWNERS)
        n = seal.backup(self.tmp, self.tmp.parent / ("bk-" + self.tmp.name))
        self.addCleanup(shutil.rmtree, self.tmp.parent / ("bk-" + self.tmp.name))
        self.assertEqual(n, 3)
        with self.assertRaises(seal.SealError):
            seal.backup(self.tmp, self.tmp / "inside")

    def test_a_failed_backup_keeps_the_copy_already_there(self):
        self.make()
        seal.seal(self.house, "human", OWNERS)
        dest = self.tmp.parent / ("bk-" + self.tmp.name)
        self.addCleanup(shutil.rmtree, dest)
        seal.backup(self.tmp, dest)
        kept = {p: p.read_bytes() for p in dest.rglob("*") if p.is_file()}
        (self.human() / "codes.yml").write_text("changed")
        seal.seal(self.house, "human", OWNERS)
        with mock.patch.object(seal.os, "fsync", side_effect=OSError(28, "No space left on device")):
            with self.assertRaises(seal.SealError) as caught:
                seal.backup(self.tmp, dest)
        self.assertIn("backup is not complete", str(caught.exception))
        self.assertEqual({p: p.read_bytes() for p in dest.rglob("*") if p.is_file()}, kept)

    def test_a_backup_file_cut_short_by_its_copy_is_not_reported_as_verified(self):
        """The sums are those of the ciphertext that was read, not of whatever the copy left at the destination."""
        self.make()
        seal.seal(self.house, "human", OWNERS)
        dest = self.tmp.parent / ("bk-" + self.tmp.name)
        self.addCleanup(shutil.rmtree, dest, ignore_errors=True)
        real = seal._replace

        def short(target, data):
            real(target, data if target.name == "SHA256SUMS" else data[:1])  # a copy that succeeds but writes one byte

        with mock.patch.object(seal, "_replace", short):
            with self.assertRaises(seal.SealError) as caught:
                seal.backup(self.tmp, dest)
        self.assertIn("differs", str(caught.exception))

    def test_backup_and_verify_accept_a_unit_folder_with_an_underscore(self):
        (self.tmp / "policy.toml").write_text('[repo]\nunits_dir = "my_units"\n')
        house = self.tmp / "my_units" / "first_floor"
        (house / "sealed").mkdir(parents=True)
        for who, kind in (("alpha", "primary"), ("beta", "primary"), ("offline", "recovery")):
            seal.add_recipient(house, ["human"], who, kind, self.keys[who][1])
        (house / "unlocked" / "human").mkdir(parents=True)
        (house / "unlocked" / "human" / "n.yml").write_text("a: 1\n")
        seal.approve(house, "human", OWNERS)
        seal.seal(house, "human", OWNERS)
        dest = self.tmp.parent / ("bk-us-" + self.tmp.name)
        self.addCleanup(shutil.rmtree, dest, ignore_errors=True)
        self.assertEqual(seal.backup(self.tmp, dest), 3)
        self.assertEqual(seal.verify_backup(dest, self.tmp), 3)

    def test_verify_backup_with_the_checkout_finds_a_missing_bundle(self):
        self.make()
        seal.seal(self.house, "human", OWNERS)
        dest = self.tmp.parent / ("bk-miss-" + self.tmp.name)
        self.addCleanup(shutil.rmtree, dest, ignore_errors=True)
        seal.backup(self.tmp, dest)
        gone = f"{UNITS}/x/sealed/human.age"
        (dest / gone).unlink()
        sums = (dest / "SHA256SUMS").read_text().splitlines()
        (dest / "SHA256SUMS").write_text("\n".join(ln for ln in sums if not ln.endswith(gone)) + "\n")  # a consistent but incomplete list
        self.assertEqual(seal.verify_backup(dest), 2)  # without a checkout the list is all there is to check
        with self.assertRaises(seal.SealError) as caught:
            seal.verify_backup(dest, self.tmp)
        self.assertIn("missing from the backup", str(caught.exception))
        self.assertIn(gone, str(caught.exception))

    def test_a_backup_refuses_a_ciphertext_that_is_a_link_to_plaintext(self):
        self.make("only copy")
        seal.seal(self.house, "human", OWNERS)
        age_file = self.house / "sealed" / "human.age"
        age_file.unlink()
        age_file.symlink_to(self.human() / "codes.yml")
        dest = self.tmp.parent / ("bk-link-" + self.tmp.name)
        self.addCleanup(shutil.rmtree, dest, ignore_errors=True)
        with self.assertRaises(seal.SealError):
            seal.backup(self.tmp, dest)
        self.assertFalse(any(p.is_file() and b"only copy" in p.read_bytes() for p in dest.rglob("*")) if dest.exists() else False)

    def test_a_backup_refuses_a_ciphertext_without_the_age_header(self):
        self.make("only copy")
        seal.seal(self.house, "human", OWNERS)
        (self.house / "sealed" / "human.age").write_bytes(b"plain text")
        dest = self.tmp.parent / ("bk-plain-" + self.tmp.name)
        self.addCleanup(shutil.rmtree, dest, ignore_errors=True)
        with self.assertRaises(seal.SealError):
            seal.backup(self.tmp, dest)

    def test_a_backup_refuses_a_linked_sealed_folder(self):
        self.make("only copy")
        seal.seal(self.house, "human", OWNERS)
        real = self.tmp / "elsewhere"
        (self.house / "sealed").rename(real)
        (self.house / "sealed").symlink_to(real)
        dest = self.tmp.parent / ("bk-dir-" + self.tmp.name)
        self.addCleanup(shutil.rmtree, dest, ignore_errors=True)
        with self.assertRaises(seal.SealError):
            seal.backup(self.tmp, dest)

    def test_a_backup_refuses_a_linked_units_folder(self):
        self.make("only copy")
        seal.seal(self.house, "human", OWNERS)
        real = self.tmp.parent / ("units-out-" + self.tmp.name)
        self.addCleanup(shutil.rmtree, real, ignore_errors=True)
        (self.tmp / UNITS).rename(real)
        (self.tmp / UNITS).symlink_to(real)
        dest = self.tmp.parent / ("bk-units-" + self.tmp.name)
        self.addCleanup(shutil.rmtree, dest, ignore_errors=True)
        with self.assertRaises(seal.SealError):
            seal.backup(self.tmp, dest)
        self.assertFalse(dest.exists())

    def test_a_backup_does_not_follow_a_linked_folder_in_its_destination(self):
        self.make("only copy")
        seal.seal(self.house, "human", OWNERS)
        dest, outside = self.tmp.parent / ("bk-out-" + self.tmp.name), self.tmp.parent / ("outside-" + self.tmp.name)
        for d in (dest / UNITS, outside):
            d.mkdir(parents=True)
            self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        self.addCleanup(shutil.rmtree, dest, ignore_errors=True)
        (dest / UNITS / "x").symlink_to(outside)
        with self.assertRaises(seal.SealError):
            seal.backup(self.tmp, dest)
        self.assertEqual(list(outside.iterdir()), [])

    def test_a_backup_holds_the_ciphertext_recipients_and_sealed_to_files_and_nothing_else(self):
        self.make("the codes")
        seal.seal(self.house, "human", OWNERS)
        sealed = self.house / "sealed"
        for stray in ("notes.txt", "human.age.bak", ".human.sealing", "run.sh"):
            (sealed / stray).write_text("x")
        dest = self.tmp.parent / ("bk-suffix-" + self.tmp.name)
        self.addCleanup(shutil.rmtree, dest, ignore_errors=True)
        seal.backup(self.tmp, dest)
        names = {p.name for p in (dest / UNITS / "x" / "sealed").iterdir()}
        self.assertTrue({"human.age", "human.recipients", "human.sealed-to"} <= names, names)
        self.assertFalse(names & {"notes.txt", "human.age.bak", ".human.sealing", "run.sh"})
        sums = dest / "SHA256SUMS"
        (dest / UNITS / "x" / "sealed" / "run.sh").write_text("x")
        sums.write_text(sums.read_text() + f"{seal.file_sha(dest / UNITS / 'x' / 'sealed' / 'run.sh')}  {UNITS}/x/sealed/run.sh\n")
        with self.assertRaises(seal.SealError) as caught:
            seal.verify_backup(dest)
        self.assertIn("unexpected line", str(caught.exception))

    def test_a_backup_restores_into_an_empty_folder_with_only_age_and_the_paper_key(self):
        """No repository, no Python tooling of ours: `age -d -i recovery.key human.age | tar -x` (docs/keys-runbook.md)."""
        self.make("the codes")
        seal.seal(self.house, "human", OWNERS)
        dest = self.tmp.parent / ("bk-e2e-" + self.tmp.name)
        empty = self.tmp.parent / ("restore-" + self.tmp.name)
        self.addCleanup(shutil.rmtree, dest, ignore_errors=True)
        self.addCleanup(shutil.rmtree, empty, ignore_errors=True)
        seal.backup(self.tmp, dest)
        shutil.copytree(dest, empty)
        self.assertEqual(seal.verify_backup(empty, self.tmp), 3)
        cipher = empty / UNITS / "x" / "sealed" / "human.age"
        out = empty / "plain"
        out.mkdir()
        opened = subprocess.run(["age", "-d", "-i", str(self.keys["offline"][0]), str(cipher)], capture_output=True, check=True)
        subprocess.run(["tar", "-x", "-C", str(out)], input=opened.stdout, check=True)
        restored = {p.relative_to(out).as_posix(): p.read_bytes() for p in out.rglob("*") if p.is_file()}
        self.assertEqual(restored, {"codes.yml": b"the codes"})

    def test_a_backup_restores_from_the_passphrase_protected_paper_block(self):
        """The paper holds `age -p -a` of the recovery identity: decrypt it with the passphrase, then the bundle (docs/keys-runbook.md)."""
        self.make("the codes")
        seal.seal(self.house, "human", OWNERS)
        block, recovered = self.tmp / "paper-block.txt", self.tmp / "recovery.key"
        self.assertEqual(age_with_passphrase(["age", "-p", "-a", str(self.keys["offline"][0])], "paper passphrase", block), 0)
        self.assertIn("BEGIN AGE ENCRYPTED FILE", block.read_text())
        self.assertNotIn("AGE-SECRET-KEY", block.read_text())
        self.assertNotEqual(age_with_passphrase(["age", "-d", str(block)], "not the passphrase", self.tmp / "bad.key"), 0)
        self.assertEqual(age_with_passphrase(["age", "-d", str(block)], "paper passphrase", recovered), 0)
        opened = subprocess.run(["age", "-d", "-i", str(recovered), str(self.house / "sealed" / "human.age")], capture_output=True, check=True)
        out = self.tmp / "restored"
        out.mkdir()
        subprocess.run(["tar", "-x", "-C", str(out)], input=opened.stdout, check=True)
        self.assertEqual((out / "codes.yml").read_bytes(), b"the codes")

    def test_agent_identity_opens_agent_bundle_only(self):
        pub = keygen(self.tmp / "agent.txt")
        seal.add_recipient(self.house, ["agent"], "agent", "agent", pub)
        plain = self.house / "unlocked" / "agent"
        plain.mkdir(parents=True)
        (plain / "n.yml").write_text("ok")
        seal.approve(self.house, "agent", OWNERS)
        seal.seal(self.house, "agent", OWNERS)
        seal.lock(self.house, "agent")
        seal.unlock(self.house, "agent", self.tmp / "agent.txt", OWNERS)
        self.assertEqual((plain / "n.yml").read_text(), "ok")
        self.make()
        seal.seal(self.house, "human", OWNERS)
        seal.lock(self.house, "human")
        with self.assertRaises(seal.SealError):
            seal.unlock(self.house, "human", self.tmp / "agent.txt", OWNERS)

    # --- review fix round ---

    def git(self, *args, check=True):
        return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false",
                               "-C", str(self.tmp), *args], capture_output=True, text=True, check=check, env=GIT_ENV)

    def conflict(self):
        """A real merge conflict on human.age in a real git repository holding the house."""
        age_file = self.house / "sealed" / "human.age"
        self.git("init", "-q", "-b", "main")
        self.git("add", f"{UNITS}/x/sealed")
        self.git("commit", "-q", "-m", "base")
        self.git("checkout", "-q", "-b", "other")
        age_file.write_bytes(age_file.read_bytes() + b"theirs")
        self.git("commit", "-q", "-a", "-m", "theirs")
        self.git("checkout", "-q", "main")
        age_file.write_bytes(age_file.read_bytes() + b"mine")
        self.git("commit", "-q", "-a", "-m", "mine")
        self.assertNotEqual(self.git("merge", "other", check=False).returncode, 0)

    def test_unlock_refuses_while_the_ciphertext_is_unmerged_in_git(self):
        self.make()
        seal.seal(self.house, "human", OWNERS)
        seal.lock(self.house, "human")
        self.conflict()
        with self.assertRaises(seal.SealError) as caught:
            seal.unlock(self.house, "human", self.keys["alpha"][0], OWNERS)
        self.assertIn("unmerged", str(caught.exception))
        self.assertFalse(self.human().exists())

    def test_lock_refuses_under_a_conflict_but_discard_gets_out(self):
        self.make()
        seal.seal(self.house, "human", OWNERS)
        self.conflict()
        with self.assertRaises(seal.SealError) as caught:
            seal.lock(self.house, "human")
        self.assertIn("unmerged", str(caught.exception))
        self.assertTrue(self.human().exists())
        self.assertTrue(seal.lock(self.house, "human", discard=True))
        self.assertFalse(self.human().exists())

    def test_a_git_that_exits_non_zero_refuses_instead_of_failing_open(self):
        self.make()
        seal.seal(self.house, "human", OWNERS)
        seal.lock(self.house, "human")
        self.git("init", "-q", "-b", "main")
        failed = subprocess.CompletedProcess([], 128, "", "fatal")
        with mock.patch.object(seal.subprocess, "run", return_value=failed):
            with self.assertRaises(seal.SealError) as caught:
                seal.unlock(self.house, "human", self.keys["alpha"][0], OWNERS)
            self.assertIn("git ls-files failed", str(caught.exception))
            self.human().mkdir(parents=True)
            with self.assertRaises(seal.SealError):
                seal.seal(self.house, "human", OWNERS)

    def test_seal_refuses_while_the_ciphertext_is_unmerged_in_git(self):
        self.make()
        seal.seal(self.house, "human", OWNERS)
        self.conflict()
        (self.human() / "codes.yml").write_text("edited during the conflict")
        for force in (False, True):
            with self.assertRaises(seal.SealError) as caught:
                seal.seal(self.house, "human", OWNERS, force=force)
            self.assertIn("unmerged", str(caught.exception))
            self.assertIn("DISCARD=1", str(caught.exception))

    def test_seal_outside_git_is_not_blocked_by_the_unmerged_check(self):
        self.make()
        self.assertTrue(seal.seal(self.house, "human", OWNERS))

    def hold_lock(self):
        fd = os.open(seal.lock_file(self.house), os.O_RDWR | os.O_CREAT, 0o600)
        self.addCleanup(os.close, fd)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)

    def test_a_second_seal_unlock_or_lock_is_refused_while_one_runs(self):
        self.make()
        seal.seal(self.house, "human", OWNERS)
        self.hold_lock()
        calls = (lambda: seal.seal(self.house, "human", OWNERS),
                 lambda: seal.unlock(self.house, "human", self.keys["alpha"][0], OWNERS),
                 lambda: seal.lock(self.house, "human"))
        for call in calls:
            with self.assertRaises(seal.SealError) as caught:
                call()
            self.assertIn("another seal/unlock/lock is running", str(caught.exception))
        self.assertTrue(self.human().exists())

    def test_lock_file_is_released_after_each_operation(self):
        self.make()
        seal.seal(self.house, "human", OWNERS)
        self.assertTrue(seal.lock(self.house, "human"))
        seal.unlock(self.house, "human", self.keys["alpha"][0], OWNERS)

    def fail_on_write(self, nth):
        real, count = seal.atomic_write, [0]

        def flaky(*a, **k):
            count[0] += 1
            if count[0] == nth:
                raise RuntimeError("simulated crash")
            return real(*a, **k)
        return mock.patch.object(seal, "atomic_write", flaky)

    def test_crash_after_the_sidecar_leaves_a_state_a_plain_reseal_repairs(self):
        self.make("v1")
        seal.seal(self.house, "human", OWNERS)
        (self.human() / "codes.yml").write_text("v2")
        with self.fail_on_write(4), self.assertRaises(RuntimeError):  # marker, ciphertext, sidecar written; the stamp is not
            seal.seal(self.house, "human", OWNERS)
        self.assertEqual(seal.check_bundle(self.house, "human", OWNERS), [])  # the tracked files agree
        self.assertTrue(seal.seal(self.house, "human", OWNERS))  # no force
        self.assertTrue(seal.lock(self.house, "human"))

    def test_crash_on_the_marker_write_keeps_the_stamp_and_a_plain_reseal_works(self):
        self.make("v1")
        seal.seal(self.house, "human", OWNERS)
        stamp = seal.paths(self.house, "human")[3]
        (self.human() / "codes.yml").write_text("v2")
        with self.fail_on_write(1), self.assertRaises(RuntimeError):  # the marker write is first: the stamp must not be gone yet
            seal.seal(self.house, "human", OWNERS)
        self.assertTrue(stamp.exists())
        self.assertTrue(seal.seal(self.house, "human", OWNERS))  # no force
        self.assertEqual(seal.check_bundle(self.house, "human", OWNERS), [])

    def test_crash_after_the_ciphertext_is_repaired_by_a_plain_reseal(self):
        self.make("v1")
        seal.seal(self.house, "human", OWNERS)
        (self.human() / "codes.yml").write_text("v2")
        with self.fail_on_write(3), self.assertRaises(RuntimeError):  # marker and ciphertext were written, the sidecar not
            seal.seal(self.house, "human", OWNERS)
        self.assertTrue(seal.check_bundle(self.house, "human", OWNERS))  # the gate notices the stale sidecar
        self.assertTrue(seal.seal(self.house, "human", OWNERS))  # the marker proves it: no force
        self.assertEqual(seal.check_bundle(self.house, "human", OWNERS), [])
        seal.lock(self.house, "human")
        seal.unlock(self.house, "human", self.keys["alpha"][0], OWNERS)
        self.assertEqual((self.human() / "codes.yml").read_text(), "v2")

    def test_seal_leaves_no_temporary_files(self):
        self.make()
        seal.seal(self.house, "human", OWNERS)
        self.assertEqual(sorted(p.name for p in (self.house / "sealed").iterdir() if not p.name.startswith(".")),
                         ["human.age", "human.recipients", "human.sealed-to"])

    def test_unlock_of_human_is_refused_under_an_agent_session(self):
        self.make()
        seal.seal(self.house, "human", OWNERS)
        seal.lock(self.house, "human")
        with mock.patch.dict(os.environ, {"CLAUDECODE": "1"}):
            with self.assertRaises(seal.SealError) as caught:
                seal.unlock(self.house, "human", self.keys["alpha"][0], OWNERS)
        self.assertIn("agent", str(caught.exception))

    def test_swap_files_and_backup_files_are_not_sealed(self):
        self.make()
        for junk in (".codes.yml.swp", "codes.yml~", ".DS_Store"):
            (self.human() / junk).write_bytes(b"junk")
        self.assertEqual(sorted(seal.read_tree(self.human())), ["codes.yml"])

    def test_a_working_copy_over_the_limits_is_not_sealed(self):
        self.make()
        with mock.patch.object(seal, "MAX_FILE_MIB", 0), self.assertRaisesRegex(seal.SealError, "not allowed in a bundle"):
            seal.seal(self.house, "human", OWNERS)
        (self.human() / "more.yml").write_text("x")
        with mock.patch.object(seal, "MAX_FILES", 1), self.assertRaisesRegex(seal.SealError, "more than 1 files"):
            seal.seal(self.house, "human", OWNERS)

    def test_symlinked_unlocked_folder_is_refused_by_seal_and_lock(self):
        self.make()
        seal.seal(self.house, "human", OWNERS)
        elsewhere = self.tmp / "elsewhere"
        elsewhere.mkdir()
        shutil.rmtree(self.house / "unlocked")
        (self.house / "unlocked").symlink_to(elsewhere)
        for call in (lambda: seal.seal(self.house, "human", OWNERS), lambda: seal.lock(self.house, "human", discard=True)):
            with self.assertRaises(seal.SealError) as caught:
                call()
            self.assertIn("real folder", str(caught.exception))

    def test_a_symlink_inside_the_working_copy_is_refused(self):
        self.make()
        (self.human() / "l").symlink_to("/etc/hosts")
        with self.assertRaises(seal.SealError) as caught:
            seal.seal(self.house, "human", OWNERS)
        self.assertIn("symbolic link", str(caught.exception))

    def test_a_plain_human_working_copy_symlink_is_refused_by_lock(self):
        self.make()
        seal.seal(self.house, "human", OWNERS)
        real = self.tmp / "real"
        shutil.move(self.human(), real)
        self.human().symlink_to(real)
        with self.assertRaises(seal.SealError) as caught:
            seal.lock(self.house, "human")
        self.assertIn("real folder", str(caught.exception))

    def test_approve_shows_only_changes_since_the_last_approval(self):
        first = seal.recipient_changes(self.house, "human")
        self.assertEqual(len(first), 3)
        self.assertTrue(all(c.startswith("ADDED") for c in first))
        seal.approve(self.house, "human", OWNERS)
        self.assertEqual(seal.recipient_changes(self.house, "human"), [])
        spare = keygen(self.tmp / "spare.txt")
        seal.add_recipient(self.house, ["human"], "beta", "spare", spare)
        rec = self.house / "sealed" / "human.recipients"
        changes = seal.recipient_changes(self.house, "human")
        self.assertEqual(len(changes), 1)
        self.assertIn("ADDED", changes[0])
        self.assertIn(spare, changes[0])
        self.assertIn(seal.fingerprint(spare), changes[0])
        self.assertEqual(len(seal.fingerprint(spare)), 12)
        seal.approve(self.house, "human", OWNERS)
        lost = self.keys["beta"][1]
        rec.write_text(rec.read_text().replace(f"# beta primary\n{lost}\n", "").replace("# beta spare", "# gamma spare"))
        kinds = sorted(c.split()[0] for c in seal.recipient_changes(self.house, "human"))
        self.assertEqual(kinds, ["CHANGED", "REMOVED"])

    def test_seal_without_a_stamp_never_overwrites_an_existing_ciphertext(self):
        self.make("original")
        seal.seal(self.house, "human", OWNERS)
        age_file = self.house / "sealed" / "human.age"
        before = age_file.read_bytes()
        seal.lock(self.house, "human")
        self.human().mkdir(parents=True)  # a working copy that never came from unlock
        (self.human() / "other.yml").write_text("other")
        with self.assertRaises(seal.SealError) as caught:
            seal.seal(self.house, "human", OWNERS)
        self.assertIn("changed since you unlocked", str(caught.exception))
        self.assertEqual(age_file.read_bytes(), before)

    def _fail_once(self, name, target):
        real = getattr(seal, name)

        def wrapper(*a, **k):
            if target(*a, **k):
                raise OSError("simulated crash")
            return real(*a, **k)
        return mock.patch.object(seal, name, side_effect=wrapper)

    def test_interrupted_seal_recovers_by_plain_reseal(self):
        self.make("v1")
        seal.seal(self.house, "human", OWNERS)
        (self.human() / "codes.yml").write_text("v2")
        with self._fail_once("write_stamp", lambda *a, **k: True):
            with self.assertRaises(OSError):
                seal.seal(self.house, "human", OWNERS)
        self.assertTrue((self.house / "sealed" / ".human.sealing").exists())
        self.assertTrue(seal.seal(self.house, "human", OWNERS))  # no force
        self.assertFalse((self.house / "sealed" / ".human.sealing").exists())
        seal.lock(self.house, "human")
        seal.unlock(self.house, "human", self.keys["alpha"][0], OWNERS)
        self.assertEqual((self.human() / "codes.yml").read_text(), "v2")

    def test_crash_between_ciphertext_and_sidecar_says_interrupted(self):
        self.make("v1")
        seal.seal(self.house, "human", OWNERS)
        (self.human() / "codes.yml").write_text("v2")
        side = seal.sidecar(self.house, "human")
        with self._fail_once("atomic_write", lambda path, *a, **k: Path(path) == side):
            with self.assertRaises(OSError):
                seal.seal(self.house, "human", OWNERS)
        problems = seal.check_bundle(self.house, "human", OWNERS)
        self.assertTrue(any("previous seal was interrupted" in p for p in problems), problems)
        self.assertFalse(any("changed since you unlocked" in p for p in problems))
        self.assertTrue(seal.seal(self.house, "human", OWNERS))  # the marker proves it: no force
        self.assertEqual(seal.check_bundle(self.house, "human", OWNERS), [])

    def test_stale_marker_does_not_allow_overwriting_a_pulled_ciphertext(self):
        self.make("v1")
        seal.seal(self.house, "human", OWNERS)
        (self.human() / "codes.yml").write_text("v2")
        with self._fail_once("write_stamp", lambda *a, **k: True):
            with self.assertRaises(OSError):
                seal.seal(self.house, "human", OWNERS)
        other = self.tmp / "other"
        other.mkdir()
        (other / "theirs.yml").write_text("theirs")
        age_file = self.house / "sealed" / "human.age"
        theirs = seal.age(["-R", str(self.house / "sealed" / "human.recipients")], seal.pack(seal.read_tree(other)))
        age_file.write_bytes(theirs)  # a pull replaced it after the crash
        with self.assertRaises(seal.SealError):
            seal.seal(self.house, "human", OWNERS)
        self.assertEqual(age_file.read_bytes(), theirs)

    def marker(self):
        return self.house / "sealed" / ".human.sealing"

    def crash_after_marker(self, text="v2"):
        """Seal v1, edit to `text`, then crash right after the marker is written (before the ciphertext)."""
        self.make("v1")
        seal.seal(self.house, "human", OWNERS)
        (self.human() / "codes.yml").write_text(text)
        with self.fail_on_write(2), self.assertRaises(RuntimeError):
            seal.seal(self.house, "human", OWNERS)

    def test_crash_before_the_ciphertext_leaves_the_marker_and_a_plain_reseal_repairs_it(self):
        self.crash_after_marker()
        self.assertTrue(self.marker().exists())  # written before the ciphertext
        self.assertEqual(seal.check_bundle(self.house, "human", OWNERS), [])  # the old ciphertext still matches its sidecar
        self.assertTrue(seal.seal(self.house, "human", OWNERS))  # the ciphertext on disk is the old one: no force
        self.assertFalse(self.marker().exists())

    def test_a_stale_marker_and_a_hand_made_working_copy_do_not_overwrite_the_ciphertext(self):
        self.crash_after_marker()
        age_file = self.house / "sealed" / "human.age"
        before = age_file.read_bytes()
        shutil.rmtree(self.house / "unlocked")  # removed by hand, not by make lock
        self.human().mkdir(parents=True)
        (self.human() / "other.yml").write_text("hand made")
        with self.assertRaises(seal.SealError) as caught:
            seal.seal(self.house, "human", OWNERS)
        self.assertIn("working copy no longer matches", str(caught.exception))
        self.assertIn("FORCE=1", str(caught.exception))
        self.assertEqual(age_file.read_bytes(), before)
        self.assertTrue(seal.seal(self.house, "human", OWNERS, force=True))

    def test_crash_then_edit_then_reseal_is_refused_until_forced(self):
        self.crash_after_marker()
        age_file = self.house / "sealed" / "human.age"
        before = age_file.read_bytes()
        (self.human() / "codes.yml").write_text("v3")
        with self.assertRaises(seal.SealError) as caught:
            seal.seal(self.house, "human", OWNERS)
        self.assertIn("working copy no longer matches", str(caught.exception))
        self.assertIn("Nothing was overwritten", str(caught.exception))
        self.assertEqual(age_file.read_bytes(), before)
        self.assertTrue(seal.seal(self.house, "human", OWNERS, force=True))
        self.assertFalse(self.marker().exists())

    def test_an_old_three_field_marker_is_refused_and_forced_without_a_crash(self):
        self.crash_after_marker()  # the crash removed the stamp, so only a valid marker would license the re-seal
        self.marker().write_text("pending:old:new")
        self.assertFalse(seal.interrupted_seal(self.house, "human"))
        with self.assertRaises(seal.SealError) as caught:
            seal.seal(self.house, "human", OWNERS)
        self.assertIn("FORCE=1", str(caught.exception))
        self.assertTrue(seal.seal(self.house, "human", OWNERS, force=True))

    def test_the_gate_does_not_advise_make_seal_when_the_marker_would_not_be_accepted(self):
        self.make("v1")
        seal.seal(self.house, "human", OWNERS)
        (self.human() / "codes.yml").write_text("v2")
        with self.fail_on_write(3), self.assertRaises(RuntimeError):  # marker and ciphertext written, sidecar not
            seal.seal(self.house, "human", OWNERS)
        problems = seal.check_bundle(self.house, "human", OWNERS)
        self.assertTrue(any("re-seal: make seal" in p for p in problems), problems)
        shutil.rmtree(self.house / "unlocked")
        self.human().mkdir(parents=True)
        (self.human() / "other.yml").write_text("hand made")
        problems = seal.check_bundle(self.house, "human", OWNERS)
        self.assertTrue(problems)
        self.assertFalse(any("re-seal: make seal" in p for p in problems), problems)
        self.assertTrue(any("by hand" in p for p in problems), problems)

    def test_a_ciphertext_replaced_while_age_runs_is_not_overwritten(self):
        self.make("v1")
        seal.seal(self.house, "human", OWNERS)
        (self.human() / "codes.yml").write_text("v2")
        age_file = self.house / "sealed" / "human.age"
        real = seal.age

        def racing(*a, **k):
            out = real(*a, **k)
            age_file.write_bytes(b"age-encryption.org/v1\npulled in meanwhile")
            return out
        with mock.patch.object(seal, "age", racing), self.assertRaises(seal.SealError) as caught:
            seal.seal(self.house, "human", OWNERS)
        self.assertIn("changed while sealing", str(caught.exception))
        self.assertIn("Merge by hand", str(caught.exception))
        self.assertEqual(age_file.read_bytes(), b"age-encryption.org/v1\npulled in meanwhile")
        self.assertFalse(self.marker().exists())

    def test_a_ciphertext_replaced_right_after_the_write_leaves_the_edit_locked_in(self):
        self.make("v1")
        seal.seal(self.house, "human", OWNERS)
        age_file = self.house / "sealed" / "human.age"
        old = age_file.read_bytes()
        (self.human() / "codes.yml").write_text("v2")
        real = seal.atomic_write

        def racing(path, data, *a, **k):
            real(path, data, *a, **k)
            if path == age_file:
                age_file.write_bytes(old)  # a checkout puts the older ciphertext back at once
        with mock.patch.object(seal, "atomic_write", racing), self.assertRaises(seal.SealError):
            seal.seal(self.house, "human", OWNERS)
        with self.assertRaises(seal.SealError):
            seal.lock(self.house, "human")
        self.assertEqual((self.human() / "codes.yml").read_text(), "v2")

    def test_a_no_op_seal_removes_the_marker(self):
        self.make("v1")
        seal.seal(self.house, "human", OWNERS)
        self.marker().write_text("pending:a:b:c")
        self.assertFalse(seal.seal(self.house, "human", OWNERS))
        self.assertFalse(self.marker().exists())

    def test_lock_removes_the_marker(self):
        self.make("v1")
        seal.seal(self.house, "human", OWNERS)
        self.marker().write_text("pending:a:b:c")
        seal.lock(self.house, "human")
        self.assertFalse(self.marker().exists())

    def test_unlock_removes_the_marker(self):
        self.make("v1")
        seal.seal(self.house, "human", OWNERS)
        seal.lock(self.house, "human")
        self.marker().write_text("pending:a:b:c")
        seal.unlock(self.house, "human", self.keys["alpha"][0], OWNERS)
        self.assertFalse(self.marker().exists())

    def test_seal_and_unlock_exclude_the_folder_from_backup_before_writing_plaintext(self):
        seen = []

        def check(folder):
            seen.append((Path(folder).is_dir(), self.human().exists()))
        self.make()
        seal.exclude_from_backup.side_effect = check
        seal.seal(self.house, "human", OWNERS)
        self.assertEqual(seen, [(True, True)])
        seal.lock(self.house, "human")
        seen.clear()
        seal.unlock(self.house, "human", self.keys["alpha"][0], OWNERS)
        self.assertEqual(seen, [(True, False)])  # the folder exists, the plaintext does not yet

    def test_approve_reads_the_recipients_file_once(self):
        rec = self.house / "sealed" / "human.recipients"
        real, reads = Path.read_bytes, []

        def counting(path):
            if path == rec:
                reads.append(path)
            return real(path)
        with mock.patch.object(Path, "read_bytes", counting):
            seal.approve(self.house, "human", OWNERS)
        self.assertEqual(len(reads), 1)

    def test_config_and_lock_folders_are_private_when_created(self):
        cfg = self.tmp / "fresh" / "deeper" / "cfg"
        old_umask = os.umask(0o022)
        self.addCleanup(os.umask, old_umask)
        with mock.patch.dict(os.environ, {seal.CONFIG_ENV: str(cfg)}):
            seal.lock_file(self.house)
        for d in (cfg.parent, cfg, cfg / "locks"):
            self.assertEqual(d.stat().st_mode & 0o777, 0o700, d)

    def test_add_recipient_writes_neither_file_when_staging_fails(self):
        before = (self.house / "sealed" / "human.recipients").read_text()
        calls = []
        real = seal._stage

        def flaky(path, data):
            calls.append(path)
            if len(calls) == 2:
                raise OSError("disk full")
            return real(path, data)
        with mock.patch.object(seal, "_stage", side_effect=flaky):
            with self.assertRaises(OSError):
                seal.add_recipient(self.house, ["human", "agent"], "alpha", "agent", keygen(self.tmp / "ag.txt"))
        with mock.patch.object(seal.os, "replace", side_effect=OSError("disk full")):  # a rename that fails cleans up too
            with self.assertRaises(OSError):
                seal.add_recipient(self.house, ["human"], "alpha", "spare", keygen(self.tmp / "sp.txt"))
        self.assertEqual((self.house / "sealed" / "human.recipients").read_text(), before)
        self.assertFalse((self.house / "sealed" / "agent.recipients").exists())
        self.assertEqual(list((self.house / "sealed").glob("*.tmp")), [])

    def test_locked_refuses_an_unknown_house_without_creating_it(self):
        ghost = self.tmp / UNITS / "nope"
        with self.assertRaises(seal.SealError):
            seal.lock(ghost, "human")
        self.assertFalse(ghost.exists())

    def test_unlock_excludes_the_working_folder_from_time_machine(self):
        self.make()
        seal.seal(self.house, "human", OWNERS)
        seal.lock(self.house, "human")
        seal.exclude_from_backup.reset_mock()
        seal.unlock(self.house, "human", self.keys["alpha"][0], OWNERS)
        seal.exclude_from_backup.assert_called_once_with(self.house / "unlocked")

    def test_git_missing_inside_a_checkout_refuses_seal_and_lock(self):
        self.make()
        seal.seal(self.house, "human", OWNERS)
        self.git("init", "-q", "-b", "main")
        with mock.patch.object(seal.subprocess, "run", side_effect=FileNotFoundError("git")):
            with self.assertRaises(seal.SealError) as caught:
                seal.seal(self.house, "human", OWNERS)
            self.assertIn("cannot run git", str(caught.exception))
            with self.assertRaises(seal.SealError):
                seal.lock(self.house, "human")

    def test_approve_records_the_hash_of_the_bytes_it_parsed(self):
        rec = self.house / "sealed" / "human.recipients"
        raw = rec.read_bytes()
        seal.approve(self.house, "human", OWNERS)
        self.assertTrue(seal.approved(self.house, "human"))
        self.assertEqual(seal._entry(self.house, "human")["sha256"], hashlib.sha256(raw).hexdigest())

    def test_agent_detection_scans_every_argument_after_a_launcher_ignoring_case(self):
        for argv in (["node", "--max-old-space-size=4096", "--no-warnings", "/x/claude-code/cli.js"], ["npm", "exec", "-y", "codex"],
                     ["/usr/bin/Node", "/x/CLAUDE/cli.js"]):
            self.assertTrue(seal._agent_in(argv), argv)
        for argv in (["python3.12", "-m", "claude"], ["uvx", "codex"], ["pipx", "run", "agy"], ["uv", "run", "gemini"],
                     ["node", "--require=claude", "server.js"], ["python3", "--file=/x/codex/run.py"]):
            self.assertTrue(seal._agent_in(argv), argv)
        self.assertFalse(seal._agent_in(["node", "server.js"]))
        self.assertFalse(seal._agent_in(["vim", "claude.txt"]))

    def test_exclude_from_backup_runs_tmutil_on_macos_and_ignores_failure(self):
        with mock.patch.object(seal.sys, "platform", "darwin"), mock.patch.object(seal.shutil, "which", return_value="/usr/bin/tmutil"), \
                mock.patch.object(seal.subprocess, "run", side_effect=OSError("no")) as run:
            REAL_EXCLUDE(Path("/x/unlocked"))
        self.assertEqual(run.call_args[0][0], ["tmutil", "addexclusion", "/x/unlocked"])


    def test_approve_records_the_bytes_that_were_shown_not_a_later_read(self):
        raw = seal.read_recipients(self.house, "human")
        shown = seal.recipient_changes(self.house, "human", raw)
        self.assertEqual(len(shown), 3)
        seal.add_recipient(self.house, ["human"], "alpha", "spare", keygen(self.tmp / "late.txt"))  # changed after it was shown
        seal.approve(self.house, "human", OWNERS, raw)
        self.assertFalse(seal.approved(self.house, "human"), "the later file must not count as approved")
        self.assertEqual(len(seal.recipient_changes(self.house, "human")), 1)

    def test_only_ciphertext_and_sidecars_may_sit_in_a_sealed_folder(self):
        self.make()
        seal.seal(self.house, "human", OWNERS)
        self.assertEqual(seal.check_sealed_folder(self.house), [])
        sealed = self.house / "sealed"
        (sealed / "notes.txt").write_text("plain")
        (sealed / "other.age").write_text("not an age file")
        (sealed / "sub").mkdir()
        (sealed / "sub" / "codes.yml").write_text("plain")
        (sealed / "sub" / ".human.sealing").write_text("a marker belongs beside its bundle")
        (sealed / "link.age").symlink_to("human.age")
        (sealed / "linked").symlink_to("sub")
        (sealed / ".human.sealing").write_text("pending")  # the marker of an interrupted seal is not a stray file
        found = "\n".join(seal.check_sealed_folder(self.house))
        for name in ("notes.txt", "other.age", "sub/codes.yml", "sub/.human.sealing", "link.age: a link", "linked: a link"):
            self.assertIn(name, found)
        self.assertEqual(len(seal.check_sealed_folder(self.house)), 6)
        problems = cli.check_all(self.tmp)
        self.assertTrue(any("notes.txt" in p for p in problems))

    def test_an_ignored_ds_store_in_sealed_is_skipped_and_a_leftover_write_is_named(self):
        git = self.git_checkout()
        store, left = self.house / "sealed" / ".DS_Store", self.house / "sealed" / "human.age.a_1b2c3d.tmp"
        store.write_text("Finder")
        self.assertIn(".DS_Store: only", "\n".join(seal.check_sealed_folder(self.house)))
        (self.tmp / ".gitignore").write_text(".DS_Store\n*.tmp\n")
        self.assertEqual(seal.check_sealed_folder(self.house), [])
        git("add", "-f", str(store))  # tracked, it is no longer ignored
        self.assertIn(".DS_Store: only", "\n".join(seal.check_sealed_folder(self.house)))
        git("rm", "-q", "--cached", str(store))
        left.write_text("half")
        (left.parent / "notes.tmp").write_text("plain")
        found = seal.check_sealed_folder(self.house)
        self.assertEqual(len(found), 2, found)
        self.assertIn("left by a write that was cut short: delete it", found[0])
        self.assertIn("notes.tmp: only", found[1])

    def test_an_age_secret_key_in_any_tracked_file_is_a_hard_failure(self):
        fake = "AGE-SECRET-KEY-1" + "Q" * 20
        (self.tmp / "notes").mkdir()
        (self.tmp / "notes" / "todo.bin").write_bytes(b"\x00\x01 " + fake.encode() + b" \x02")
        problems = cli.check_all(self.tmp)
        self.assertTrue(any("notes/todo.bin" in p and "age secret key" in p for p in problems), problems)
        self.assertNotIn(fake, "\n".join(problems))

    def git_checkout(self):
        """A git work tree at self.tmp with an engine file, pushed to a bare origin as main."""
        env = mock.patch.dict(os.environ, GIT_ISOLATED)
        env.start()
        self.addCleanup(env.stop)

        def git(*args, cwd=self.tmp):
            subprocess.run(["git", "-C", str(cwd), *args], check=True, capture_output=True, text=True)

        git("init", "-q", "-b", "main")
        git("config", "user.email", "t@example.invalid")
        git("config", "user.name", "t")
        (self.tmp / "tools" / "foundation").mkdir(parents=True)
        (self.tmp / "tools" / "foundation" / "seal.py").write_text("# engine\n")
        git("add", "tools", "policy.toml")
        git("commit", "-q", "-m", "init")
        origin = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, origin)
        subprocess.run(["git", "init", "-q", "--bare", str(origin)], check=True, env=GIT_ENV)
        git("remote", "add", "origin", str(origin))
        git("push", "-q", "origin", "main")
        git("fetch", "-q", "origin")
        return git

    def test_a_key_change_waiting_for_its_seal_warns_and_a_stale_bundle_merged_over_it_fails(self):
        self.make()
        seal.seal(self.house, "human", OWNERS)
        git = self.git_checkout()
        git("add", "-A")
        git("commit", "-q", "-m", "sealed")
        git("push", "-q", "origin", "main")
        git("fetch", "-q", "origin")

        def gate():
            shown = io.StringIO()
            with contextlib.redirect_stderr(shown), mock.patch.object(cli, "ROOT", self.tmp), \
                    mock.patch.object(cli, "owners", return_value=OWNERS):
                return [p for p in cli.check_all(self.tmp) if "human" in p], shown.getvalue()

        rec = self.house / "sealed" / "human.recipients"
        old = rec.read_text()
        seal.add_recipient(self.house, ["human"], "beta", "spare", keygen(self.tmp / "spare.txt"))
        new = rec.read_text()
        problems, shown = gate()
        self.assertEqual(problems, [])
        self.assertIn("still sealed to the old keys", shown)
        # a branch that did not know the key change seals new content to the old keys, and its files are merged over the change
        rec.write_text(old)
        (self.human() / "codes.yml").write_text("newer content")
        seal.seal(self.house, "human", OWNERS)
        rec.write_text(new)
        self.assertTrue(any("not sealed to the current recipients" in p for p in gate()[0]))
        stale = {p.name: p.read_bytes() for p in rec.parent.iterdir()}

        def take_the_way_out():  # for an owner's leaving, when seal refuses until it is on main
            way_out = re.search(r"git checkout [0-9a-f]{12} -- .*", gate()[0][0]).group()
            subprocess.run(["sh", "-c", way_out], cwd=self.tmp, check=True, capture_output=True)
            self.assertEqual(gate()[0], [])

        take_the_way_out()

        # and it still fails once that is merged, on main itself, whether as a merge commit or as a commit on top
        def commit(message, *args):
            git("add", "-A")
            git("commit", "-q", "--allow-empty", "-m", message, *args)

        def merged():
            git("push", "-q", "-f", "origin", "HEAD:main")
            git("fetch", "-q", "origin")
            return any("not sealed to the current recipients" in p for p in gate()[0])

        git("stash", "-q")
        rec.write_text(new)
        commit("key change")
        self.assertFalse(merged())
        git("tag", "changed")
        for name, data in stale.items():
            (rec.parent / name).write_bytes(data)
        commit("stale bundle")
        self.assertTrue(merged())
        rec.write_text(new + "\n")  # another key change does not hide it
        commit("second key change")
        self.assertTrue(merged())
        git("checkout", "-q", "-B", "side", "changed~1")
        rec.write_text(old)
        for name in ("human.age", "human.sealed-to"):
            (rec.parent / name).write_bytes(stale[name])
        commit("sealed to the old keys")
        git("checkout", "-q", "-B", "main", "changed")
        git("merge", "-q", "--no-ff", "-m", "merge", "side")
        self.assertEqual(rec.read_text(), new)
        self.assertTrue(merged())
        # a merge that waits for its commit (a conflict elsewhere) is judged as the merge it becomes, whichever side is main
        for main, ours, theirs, refused in (("side", "changed", "side", False), ("changed", "side", "changed", True), ("changed", "changed", "side", True)):
            git("push", "-q", "-f", "origin", f"{main}:main")
            git("fetch", "-q", "origin")
            git("checkout", "-q", "-B", "work", ours)
            git("merge", "-q", "--no-ff", "--no-commit", theirs)
            with self.subTest(main=main, ours=ours):
                self.assertEqual(rec.read_text(), new)
                self.assertEqual(any("not sealed to the current recipients" in p for p in gate()[0]), refused)
            git("merge", "--abort")
        # main's text changed too, before its key change: the way out of the conflict puts main's newest text back, not the older common one
        git("checkout", "-q", "-B", "main", "changed~1")
        (self.human() / "codes.yml").write_text("main's content")
        self.assertTrue(seal.seal(self.house, "human", OWNERS, force=True))
        commit("main's edit")
        rec.write_text(new)
        commit("key change")
        git("push", "-q", "-f", "origin", "main")
        git("fetch", "-q", "origin")
        git("checkout", "-q", "-B", "work", "side")
        with self.assertRaises(subprocess.CalledProcessError):
            git("merge", "-q", "main")
        git("checkout", "--ours", UNITS)
        git("add", "-A")
        take_the_way_out()
        git("reset", "-q", "--hard")
        git("checkout", "-q", "-B", "main", "side")  # a bundle that main had before the key change is merged into it only waits
        git("merge", "-q", "--no-ff", "-m", "merge", "changed")
        self.assertEqual(rec.read_text(), new)
        self.assertFalse(merged())

    def test_a_shown_signature_does_not_change_what_is_read_from_the_log(self):
        self.make()
        seal.seal(self.house, "human", OWNERS)
        git = self.git_checkout()
        gpg = self.tmp / "bin" / "gpg"  # stands in for the real one, which would write to the developer's key folder
        gpg.parent.mkdir()
        gpg.write_text("#!/bin/sh\ncat >/dev/null\necho '[GNUPG:] SIG_CREATED ' >&2\necho '-----BEGIN PGP SIGNATURE-----'\n")
        gpg.chmod(0o755)
        os.environ["PATH"] = f"{gpg.parent}{os.pathsep}{os.environ['PATH']}"  # restored by env.stop
        git("config", "commit.gpgSign", "true")
        git("config", "log.showSignature", "true")
        git("add", UNITS)
        git("commit", "-q", "-m", "sealed")
        self.assertIn("GNUPG", seal._git(self.tmp, "log", "-1", "--format=%H").stdout)  # what git shows with that setting
        git("push", "-q", "origin", "main")
        self.assertEqual(history.message_of(self.tmp, "HEAD").strip(), "sealed")
        seal.add_recipient(self.house, ["human"], "beta", "spare", keygen(self.tmp / "spare.txt"))
        rel = f"{UNITS}/x/sealed/human.age"
        self.assertTrue(seal.ciphertext_from_main(self.tmp, rel, self.tmp / rel))

    def test_a_key_change_in_a_clone_without_the_history_of_main_names_what_is_missing(self):
        self.make()
        seal.seal(self.house, "human", OWNERS)
        git = self.git_checkout()
        git("add", "-A")
        git("commit", "-q", "-m", "sealed")
        seal.add_recipient(self.house, ["human"], "beta", "spare", keygen(self.tmp / "spare.txt"))
        git("commit", "-q", "-am", "key change")
        git("push", "-q", "origin", "main")
        shallow = self.tmp / "shallow"
        origin = seal._git(self.tmp, "remote", "get-url", "origin").stdout.strip()
        git("clone", "-q", "--depth", "1", "-b", "main", f"file://{origin}", str(shallow))
        git("update-ref", "-d", "refs/remotes/origin/main")
        for root in (shallow, self.tmp):
            with self.subTest(root=root), mock.patch.object(cli, "ROOT", root), mock.patch.object(cli, "owners", return_value=OWNERS), \
                    contextlib.redirect_stderr(io.StringIO()):
                found = [p for p in cli.check_all(root) if "human" in p]
                self.assertEqual(len(found), 1, found)
                self.assertIn("lacks origin/main or part of its history", found[0])

    def test_an_owner_who_leaves_follows_the_runbook_with_a_gate_that_stays_green(self):
        """The change (keys and policy.toml) is merged first: the gate only warns while the bundle waits for its seal."""
        self.make()
        seal.seal(self.house, "human", OWNERS)
        seal.lock(self.house, "human")
        self.policy_with_owners()
        git = self.git_checkout()
        git("add", "policy.toml", UNITS)
        git("commit", "-q", "-m", "sealed")
        git("push", "-q", "origin", "main")
        git("checkout", "-q", "-b", "leave")
        seal.remove_owner(self.tmp, "beta")
        git("add", "policy.toml", UNITS)
        git("commit", "-q", "-m", "beta leaves")

        def gate():  # the whole gate: its owners are read from policy.toml, and every problem it finds counts
            shown = io.StringIO()
            with contextlib.redirect_stderr(shown), mock.patch.object(cli, "ROOT", self.tmp):
                return cli.check_all(self.tmp), shown.getvalue()

        git("fetch", "-q", "origin")
        problems, shown = gate()
        self.assertEqual(problems, [])
        self.assertIn("still sealed to the old keys", shown)
        seal.approve(self.house, "human", ["alpha"])
        with self.assertRaises(seal.SealError) as caught:  # the engine file policy.toml is not on main yet
            seal.unlock(self.house, "human", self.keys["alpha"][0], ["alpha"])
        self.assertIn("merge the reviewed change into main", str(caught.exception))
        git("checkout", "-q", "main")
        git("merge", "-q", "--ff-only", "leave")
        git("push", "-q", "origin", "main")
        git("fetch", "-q", "origin")
        self.assertEqual(gate()[0], [])
        seal.approve(self.house, "human", ["alpha"])
        seal.unlock(self.house, "human", self.keys["alpha"][0], ["alpha"])
        self.assertTrue(seal.seal(self.house, "human", ["alpha"]))
        seal.lock(self.house, "human")
        git("add", "policy.toml", UNITS)
        git("commit", "-q", "-m", "resealed")
        git("push", "-q", "origin", "main")
        git("fetch", "-q", "origin")
        problems, shown = gate()
        self.assertEqual(problems, [])
        self.assertNotIn("still sealed to the old keys", shown)
        with self.assertRaises(seal.SealError):
            seal.unlock(self.house, "human", self.keys["beta"][0], ["alpha"])

    def test_seal_and_unlock_refuse_changed_or_unreviewed_engine_files(self):
        git = self.git_checkout()
        seal.refuse_unreviewed_engine(self.house)  # clean and equal to origin/main: fine
        engine = self.tmp / "tools" / "foundation" / "seal.py"
        engine.write_text("# engine changed\n")
        with self.assertRaises(seal.SealError) as caught:
            seal.refuse_unreviewed_engine(self.house)
        self.assertIn("differ from HEAD", str(caught.exception))
        # committed files of a unit that look like a repository of their own, one without any engine, do not answer for this one
        at = [f"--git-dir={self.house}"]
        git("init", "-q", "--bare", str(self.house))
        empty = seal._git(self.tmp, *at, "hash-object", "-w", "-t", "tree", os.devnull).stdout.strip()
        commit = seal._git(self.tmp, *at, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit-tree", "-m", "x", empty).stdout.strip()
        for ref in ("HEAD", "refs/remotes/origin/main"):
            git(*at, "update-ref", ref, commit)
        git(*at, "config", "core.bare", "false")
        git(*at, "config", "core.worktree", ".")
        with self.assertRaises(seal.SealError):
            seal.refuse_unreviewed_engine(self.house)
        for name in ("HEAD", "config"):
            (self.house / name).unlink()
        git("add", "tools")
        git("commit", "-q", "-m", "change the engine on a branch")
        with self.assertRaises(seal.SealError) as caught:
            seal.refuse_unreviewed_engine(self.house)
        self.assertIn("origin/main", str(caught.exception))
        self.make()
        for operation in (lambda: seal.seal(self.house, "human", OWNERS), lambda: seal.unlock(self.house, "human", self.keys["alpha"][0], OWNERS)):
            with self.assertRaisesRegex(seal.SealError, "HEAD's engine files differ"):
                operation()
        git("push", "-q", "origin", "main")
        git("fetch", "-q", "origin")
        seal.refuse_unreviewed_engine(self.house)  # reviewed and merged: fine again
        git("rm", "-q", "policy.toml")
        git("commit", "-q", "-m", "remove a file that main still has")
        with self.assertRaisesRegex(seal.SealError, "policy.toml"):
            seal.refuse_unreviewed_engine(self.house)
        git("update-ref", "-d", "refs/remotes/origin/main")
        with self.assertRaisesRegex(seal.SealError, "no origin/main"):
            seal.refuse_unreviewed_engine(self.house)

    def test_the_copier_answers_file_counts_as_an_engine_file(self):
        """`_src_path` and `_commit` there feed `make foundation-update` (copier update --trust), which runs the template's code."""
        git = self.git_checkout()
        (self.tmp / ".copier-answers.yml").write_text("_commit: v1\n_src_path: https://example.invalid/t\n")
        git("add", ".copier-answers.yml")
        git("commit", "-q", "-m", "answers")
        git("push", "-q", "origin", "main")
        git("fetch", "-q", "origin")
        seal.refuse_unreviewed_engine(self.house)
        (self.tmp / ".copier-answers.yml").write_text("_commit: v1\n_src_path: https://example.invalid/other\n")
        with self.assertRaises(seal.SealError) as caught:
            seal.refuse_unreviewed_engine(self.house)
        self.assertIn(".copier-answers.yml", str(caught.exception))

    def test_lost_key_restore_with_the_recovery_key_and_a_replacement(self):
        self.make()
        seal.seal(self.house, "human", OWNERS)
        seal.lock(self.house, "human")
        (self.tmp / "alpha.txt").unlink()  # alpha's key is gone
        seal.unlock(self.house, "human", self.keys["offline"][0], OWNERS)  # the paper recovery key opens it
        new = self.tmp / "alpha2.txt"
        seal.add_recipient(self.house, ["human"], "alpha", "spare", keygen(new))
        seal.remove_key(self.house, self.keys["alpha"][1], OWNERS)
        seal.approve(self.house, "human", OWNERS)
        self.assertTrue(seal.seal(self.house, "human", OWNERS))
        seal.lock(self.house, "human")
        self.assertEqual(seal.unlock(self.house, "human", new, OWNERS), ["codes.yml"])

    def test_owner_leaves_and_their_keys_stop_opening_new_ciphertext(self):
        self.make()
        seal.seal(self.house, "human", OWNERS)
        seal.lock(self.house, "human")
        self.policy_with_owners()
        self.assertEqual(seal.remove_owner(self.tmp, "beta"), [("x", "human", "beta", "primary", self.keys["beta"][1])])
        self.assertEqual(cli.owners(self.tmp), ["alpha"])
        self.assertEqual(seal.units_dir(self.tmp), UNITS)
        self.assertIn(self.keys["offline"][1], (self.house / "sealed" / "human.recipients").read_text())  # recovery stays
        seal.approve(self.house, "human", ["alpha"])
        seal.unlock(self.house, "human", self.keys["alpha"][0], ["alpha"])
        self.assertTrue(seal.seal(self.house, "human", ["alpha"]))
        seal.lock(self.house, "human")
        with self.assertRaises(seal.SealError):
            seal.unlock(self.house, "human", self.keys["beta"][0], ["alpha"])
        self.assertEqual(seal.check_bundle(self.house, "human", ["alpha"]), [])

    # --- review of the first engine commits: owners, comments, proofs, the CLI order of key steps ---

    def second_house(self):
        other = self.tmp / UNITS / "y"
        (other / "sealed").mkdir(parents=True)
        for who, kind in (("alpha", "primary"), ("beta", "primary"), ("offline", "recovery")):
            seal.add_recipient(other, ["human"], who, kind, self.keys[who][1])
        return other

    def policy_with_owners(self, line='owners = ["alpha", "beta"]'):
        (self.tmp / "policy.toml").write_text(f'[repo]\nunits_dir = "{UNITS}"\n\n[keys]\n{line}\n')

    def test_remove_owner_covers_every_unit_and_the_policy(self):
        other = self.second_house()
        agent_key = keygen(self.tmp / "agent.txt")
        seal.add_recipient(other, ["agent"], "agent", "agent", agent_key)
        seal.add_recipient(other, ["agent"], "beta", "spare", self.keys["beta"][1])  # an owner's key in an agent bundle
        self.policy_with_owners()
        removed = seal.remove_owner(self.tmp, "beta")
        self.assertEqual(sorted((u, b) for u, b, _, _, _ in removed), [("x", "human"), ("y", "agent"), ("y", "human")])
        for house in (self.house, other):
            for rec in (house / "sealed").glob("*.recipients"):
                self.assertNotIn(self.keys["beta"][1], rec.read_text())
                self.assertIn(self.keys["alpha"][1] if "human" in rec.name else agent_key, rec.read_text())
        self.assertEqual(cli.owners(self.tmp), ["alpha"])

    def test_remove_owner_changes_nothing_when_a_later_file_cannot_be_read_or_written(self):
        other = self.second_house()
        rec = other / "sealed" / "human.recipients"
        whole = rec.read_text()
        self.policy_with_owners()
        files = [self.tmp / "policy.toml", rec, self.house / "sealed" / "human.recipients"]
        for text in (whole.replace("# beta primary\n", ""),  # a key of nobody: whether it is the leaving owner's is unknown
                     whole + f"# beta spare\n{self.keys['beta'][1]}\n"):  # the same key twice
            rec.write_text(text)
            before = [p.read_bytes() for p in files]
            with self.subTest(text=text), self.assertRaisesRegex(seal.SealError, "^y/human: .*; nothing was removed"):
                seal.remove_owner(self.tmp, "beta")
            self.assertEqual([p.read_bytes() for p in files], before)
        rec.write_text(whole)
        before, real = [p.read_bytes() for p in files], seal._stage
        with mock.patch.object(seal, "_stage", side_effect=lambda path, data: real(path, data) if path.name != "policy.toml" else 1 / 0):
            with self.assertRaises(ZeroDivisionError):  # the last file cannot be written
                seal.remove_owner(self.tmp, "beta")
        self.assertEqual([p.read_bytes() for p in files], before)
        self.assertEqual([p for p in self.tmp.rglob("*.tmp")], [])

    def test_a_remove_owner_cut_short_can_be_run_again(self):
        self.second_house()
        self.policy_with_owners()
        real, renames = os.replace, []

        def second_fails(src, dst):
            renames.append(dst)
            if len(renames) == 2:
                raise OSError("disk full")
            real(src, dst)

        with mock.patch.object(seal.os, "replace", side_effect=second_fails), self.assertRaises(OSError):
            seal.remove_owner(self.tmp, "beta")
        self.assertEqual([unit for unit, *_ in seal.remove_owner(self.tmp, "beta")], ["y"])  # policy.toml still named the owner: it is last
        self.assertEqual(cli.owners(self.tmp), ["alpha"])

    def test_remove_owner_reads_either_kind_of_quotes_and_leaves_other_files_alone(self):
        other = self.second_house()
        agent = other / "sealed" / "agent.recipients"
        agent.write_bytes(f"# agent agent\r\n{keygen(self.tmp / 'agent.txt')}".encode())
        before = agent.read_bytes()
        self.policy_with_owners("owners = ['alpha', \"beta\"]")
        seal.remove_owner(self.tmp, "beta")
        self.assertEqual(cli.owners(self.tmp), ["alpha"])
        self.assertEqual(agent.read_bytes(), before)

    def test_remove_owner_changes_nothing_when_the_owners_line_cannot_be_edited(self):
        other = self.second_house()
        before = {p: p.read_bytes() for p in other.parent.glob("*/sealed/*.recipients")}
        for line in ('owners = [\n  "alpha",\n  "beta",\n]', 'owners = ["alpha", "beta"]  # both\n[billing]\nowners = ["beta"]',
                     'owners = ["alpha", "beta" #]\n]'):
            self.policy_with_owners(line)
            with self.subTest(line=line), self.assertRaisesRegex(seal.SealError, "single-line `owners"):
                seal.remove_owner(self.tmp, "beta")
            self.assertEqual(before, {p: p.read_bytes() for p in other.parent.glob("*/sealed/*.recipients")})

    def test_an_agent_bundle_naming_an_unknown_owner_is_a_problem(self):
        entries = [("gamma", "primary", keygen(self.tmp / "g.txt")), ("agent", "agent", keygen(self.tmp / "a.txt"))]
        self.assertIn("agent: unknown owner gamma", seal.check_recipients("agent", entries, OWNERS))
        self.assertEqual(seal.check_recipients("agent", entries[1:], OWNERS), [])
        self.assertEqual(seal.check_recipients("agent", entries[1:] + [("beta", "spare", keygen(self.tmp / "b.txt"))], OWNERS), [])

    def test_removing_a_key_keeps_the_free_comment_lines_around_the_others(self):
        rec = self.house / "sealed" / "human.recipients"
        rec.write_text(f"# a note for the owners\n# alpha primary\n{self.keys['alpha'][1]}\n# another note\n# beta primary\n"
                       f"{self.keys['beta'][1]}\n# offline recovery\n{self.keys['offline'][1]}\n")
        self.policy_with_owners()
        seal.remove_owner(self.tmp, "beta")
        text = rec.read_text()
        self.assertIn("# a note for the owners", text)
        self.assertIn("# another note", text)
        self.assertNotIn("# beta primary", text)

    def test_a_blank_line_between_a_label_and_its_key_does_not_hide_the_key(self):
        rec = self.house / "sealed" / "human.recipients"
        rec.write_text(f"# alpha primary\n{self.keys['alpha'][1]}\n# beta primary\n\n{self.keys['beta'][1]}\n\n"
                       f"# offline recovery\n{self.keys['offline'][1]}\n")
        self.policy_with_owners()
        self.assertEqual([r[4] for r in seal.remove_owner(self.tmp, "beta")], [self.keys["beta"][1]])
        text = rec.read_text()
        self.assertNotIn(self.keys["beta"][1], text)
        self.assertNotIn("# beta primary", text)
        self.assertIn(self.keys["alpha"][1], text)
        self.assertIn(self.keys["offline"][1], text)

    def test_removing_an_owner_keeps_a_recovery_key_that_carries_that_owners_name(self):
        recovery = keygen(self.tmp / "beta-paper.txt")
        seal.add_recipient(self.house, ["human"], "beta", "recovery", recovery)  # the paper is labelled with its keeper
        self.policy_with_owners()
        self.assertEqual([r[4] for r in seal.remove_owner(self.tmp, "beta")], [self.keys["beta"][1]])
        self.assertIn(recovery, self.recipients_text())

    def test_the_proof_of_a_new_key_fails_when_the_decrypted_challenge_differs(self):
        replies = iter([b"locked", b"not the challenge"])
        with mock.patch.object(seal, "age", side_effect=lambda *a, **k: next(replies)):
            with self.assertRaises(seal.SealError) as caught:
                seal.prove_key(self.keys["alpha"][1], ["-i", "x"])
        self.assertIn("something else", str(caught.exception))

    def test_a_new_yubikey_recipient_must_be_a_yubikey_one(self):
        plain = keygen(self.tmp / "plain.txt")
        done = mock.Mock(returncode=0, stdout=f"Recipient: {plain}\n")
        with mock.patch.object(seal, "run_tool", return_value=done):
            with self.assertRaises(seal.SealError) as caught:
                seal.new_yubikey("alpha-primary")
        self.assertIn("age1yubikey1", str(caught.exception))
        done = mock.Mock(returncode=0, stdout="Recipient: age1yubikey1q" + "q" * 40 + "\n")
        with mock.patch.object(seal, "run_tool", return_value=done) as ran:
            self.assertTrue(seal.new_yubikey("alpha-primary", "123").startswith("age1yubikey1"))
        self.assertEqual(ran.call_args.args[0][-2:], ["--serial", "123"])
        for failed, said in ((mock.Mock(returncode=1, stdout=done.stdout), "plugin-yubikey failed"), (mock.Mock(returncode=0, stdout=""), "could not find")):
            with mock.patch.object(seal, "run_tool", return_value=failed), self.assertRaisesRegex(seal.SealError, said):
                seal.new_yubikey("alpha-primary")

    def run_cli_step(self, func, args, answers):
        """Call a key command of the CLI as a person at a terminal: its input() gets `answers`; returns what was asked."""
        asked = []

        def fake_input(prompt=""):
            asked.append(prompt)
            return answers.pop(0)

        with mock.patch.object(cli, "ROOT", self.tmp), mock.patch.object(cli, "need_person"), \
                mock.patch.object(cli, "owners", return_value=OWNERS), \
                mock.patch("builtins.input", fake_input), contextlib.redirect_stdout(io.StringIO()):
            func(args)
        return asked

    def test_add_yubikey_proves_the_key_before_it_asks_and_writes_after_the_confirmation(self):
        self.policy_with_owners()
        key = "age1yubikey1q" + "q" * 40
        args = mock.Mock(unit="x", kind="spare", owner="alpha", serial=None)
        events = []
        rec = self.house / "sealed" / "human.recipients"
        with mock.patch.object(seal, "new_yubikey", return_value=key), \
                mock.patch.object(seal, "prove_key", side_effect=lambda *a: events.append("proof")):
            self.run_cli_step(cli.cmd_add_yubikey, args, [key[-8:]])
        self.assertEqual(events, ["proof"])
        self.assertIn(key, rec.read_text())
        before = rec.read_text()
        with mock.patch.object(seal, "new_yubikey", return_value="age1yubikey1q" + "r" * 40), \
                mock.patch.object(seal, "prove_key", side_effect=seal.SealError("no touch")):
            with self.assertRaises(seal.SealError):
                self.run_cli_step(cli.cmd_add_yubikey, args, [])  # input is never reached: the answers list is empty
        self.assertEqual(rec.read_text(), before)
        with mock.patch.object(seal, "new_yubikey", return_value="age1yubikey1q" + "s" * 40), mock.patch.object(seal, "prove_key"):
            with self.assertRaises(seal.SealError):
                self.run_cli_step(cli.cmd_add_yubikey, args, ["wrong"])
        self.assertEqual(rec.read_text(), before)

    def test_approve_records_nothing_until_yes_and_nothing_when_a_bundle_breaks_the_rules(self):
        self.policy_with_owners()
        agent_key = keygen(self.tmp / "agent.txt")
        seal.add_recipient(self.house, ["agent"], "agent", "agent", agent_key)
        args = mock.Mock(unit="x")
        with self.assertRaises(seal.SealError):
            self.run_cli_step(cli.cmd_approve, args, ["no"])
        self.assertFalse(seal.approved(self.house, "human"))
        seal.add_recipient(self.house, ["agent"], "offline", "recovery", keygen(self.tmp / "r.txt"))  # a rule break in the later bundle
        with self.assertRaises(seal.SealError):
            self.run_cli_step(cli.cmd_approve, args, ["yes"])
        self.assertFalse(seal.approved(self.house, "human"), "the human bundle was recorded although the agent bundle failed")
        rec = self.house / "sealed" / "agent.recipients"
        rec.write_text(f"# agent agent\n{agent_key}\n")
        self.run_cli_step(cli.cmd_approve, args, ["yes"])
        self.assertTrue(seal.approved(self.house, "human"))

    # --- losing one key must not lock the owner out (remove-key, recovery swap, a checked paper) ---

    # --- the optional inventory bundle (owner-only, like human) ------------------------------------------------------

    def bundle_problems(self):
        """check_all without the findings about the test's own identity files, which sit in the scanned folder."""
        return [p for p in cli.check_all(self.tmp) if "holds an age secret key" not in p]

    def with_inventory(self, content="box-ab12: cables\n"):
        """A unit with both owner-only bundles sealed and locked."""
        self.make()
        seal.seal(self.house, "human", OWNERS)
        seal.lock(self.house, "human")
        self.run_cli_step(cli.cmd_add_inventory, mock.Mock(unit="x"), [])
        seal.approve(self.house, "inventory", OWNERS)
        plain = self.house / "unlocked" / "inventory"
        plain.mkdir(parents=True)
        (plain / "boxes.yml").write_text(content)
        seal.seal(self.house, "inventory", OWNERS)
        seal.lock(self.house, "inventory")

    def rec_path(self, name="inventory"):
        return self.house / "sealed" / f"{name}.recipients"

    def test_add_inventory_copies_the_human_keys_and_still_needs_an_approval(self):
        self.policy_with_owners()
        self.make()
        out = self.run_cli_step(cli.cmd_add_inventory, mock.Mock(unit="x"), [])
        self.assertEqual(out, [])
        self.assertEqual(self.rec_path().read_bytes(), self.rec_path("human").read_bytes())
        self.assertFalse(seal.approved(self.house, "inventory"))
        (self.house / "unlocked" / "inventory").mkdir(parents=True)
        (self.house / "unlocked" / "inventory" / "boxes.yml").write_text("a: 1\n")
        with self.assertRaises(seal.SealError):
            seal.seal(self.house, "inventory", OWNERS)
        with self.assertRaises(seal.SealError):  # it exists already
            self.run_cli_step(cli.cmd_add_inventory, mock.Mock(unit="x"), [])
        self.run_cli_step(cli.cmd_approve, mock.Mock(unit="x"), ["yes"])
        self.assertTrue(seal.approved(self.house, "inventory"))

    def test_add_inventory_refuses_without_good_human_keys_and_writes_nothing(self):
        self.policy_with_owners('owners = ["alpha", "beta", "gamma"]')  # the human keys lack a primary for gamma
        with mock.patch.object(cli, "owners", return_value=["alpha", "beta", "gamma"]), mock.patch.object(cli, "need_person"), \
                mock.patch.object(cli, "unit_dir", return_value=self.house):
            with self.assertRaises(seal.SealError):
                cli.cmd_add_inventory(mock.Mock(unit="x"))
            self.assertFalse(self.rec_path().exists())
            self.rec_path("human").unlink()
            with self.assertRaises(seal.SealError):
                cli.cmd_add_inventory(mock.Mock(unit="x"))
        self.assertFalse(self.rec_path().exists())

    def test_add_inventory_is_for_a_person(self):
        self.make()
        with mock.patch.dict(os.environ, {"CLAUDECODE": "1"}), mock.patch.object(cli, "unit_dir", return_value=self.house):
            with self.assertRaises(seal.SealError):
                cli.cmd_add_inventory(mock.Mock(unit="x"))
        self.assertFalse(self.rec_path().exists())

    def test_inventory_round_trip_and_the_gate_passes(self):
        self.policy_with_owners()
        self.with_inventory()
        self.assertEqual(self.bundle_problems(), [])
        self.assertEqual(cli.warn_all(self.tmp), [])
        self.assertEqual(seal.unlock(self.house, "inventory", self.keys["beta"][0], OWNERS), ["boxes.yml"])
        self.assertFalse((self.house / "unlocked" / "human").exists())  # looking in a box does not open the alarm codes

    def test_unlock_of_inventory_is_refused_under_an_agent_session(self):
        self.policy_with_owners()
        self.with_inventory()
        with mock.patch.dict(os.environ, {"CLAUDECODE": "1"}):
            with self.assertRaises(seal.SealError) as caught:
                seal.unlock(self.house, "inventory", self.keys["alpha"][0], OWNERS)
        self.assertIn("inventory data stays locked", str(caught.exception))
        with mock.patch.object(seal, "agents_running", return_value=["codex"]):
            with self.assertRaises(seal.SealError) as caught:
                seal.unlock(self.house, "inventory", self.keys["alpha"][0], OWNERS)
        self.assertIn("inventory data stays locked", str(caught.exception))
        self.assertFalse((self.house / "unlocked" / "inventory").exists())

    def test_inventory_follows_the_owner_only_recipient_rules(self):
        owners = [("alpha", "primary", "age1" + "d" * 30), ("beta", "primary", "age1" + "e" * 30)]
        recovery = ("offline", "recovery", "age1" + "p" * 30)
        self.assertEqual(seal.check_recipients("inventory", [*owners, recovery], OWNERS), [])
        for bad in ([*owners],  # no recovery key
                    [owners[0], recovery],  # no primary for beta
                    [*owners, recovery, ("agent", "agent", "age1" + "q" * 30)],
                    [*owners, recovery, ("gamma", "spare", "age1" + "s" * 30)],
                    [*owners, recovery, ("offline", "recovery", "age1" + "t" * 30), ("offline", "recovery", "age1" + "u" * 30)]):
            self.assertTrue(seal.check_recipients("inventory", bad, OWNERS), bad)

    def test_the_gate_refuses_an_agent_key_on_inventory(self):
        self.policy_with_owners()
        self.with_inventory()
        seal.add_recipient(self.house, ["inventory"], "agent", "agent", keygen(self.tmp / "agent.txt"))
        self.assertTrue([p for p in cli.check_all(self.tmp) if "inventory: an agent key" in p])
        with self.assertRaises(seal.SealError):
            seal.approve(self.house, "inventory", OWNERS)

    def test_an_empty_owner_list_fails_a_sealed_inventory(self):
        self.policy_with_owners()
        self.with_inventory()
        self.policy_with_owners("owners = []")
        self.assertIn("x/inventory: policy.toml [keys] owners is empty", cli.check_all(self.tmp))

    def test_a_unit_without_inventory_is_as_before(self):
        self.policy_with_owners()
        self.make()
        seal.seal(self.house, "human", OWNERS)
        seal.lock(self.house, "human")
        self.assertEqual(self.bundle_problems(), [])
        self.assertEqual(cli.warn_all(self.tmp), [])
        key = "age1yubikey1q" + "q" * 40
        with mock.patch.object(seal, "new_yubikey", return_value=key), mock.patch.object(seal, "prove_key"):
            self.run_cli_step(cli.cmd_add_yubikey, mock.Mock(unit="x", kind="spare", owner="alpha", serial=None), [key[-8:]])
        self.assertIn(key, self.recipients_text())
        self.assertFalse(self.rec_path().exists())
        _, fake, _ = self.paper()
        self.read_back = "AGE-SECRET-KEY-1" + "Q" * 40
        self.run_cmd_recovery_key(fake)
        self.assertFalse(self.rec_path().exists())

    def test_add_yubikey_and_recovery_key_also_write_an_existing_inventory(self):
        self.policy_with_owners()
        self.with_inventory()
        key = "age1yubikey1q" + "q" * 40
        with mock.patch.object(seal, "new_yubikey", return_value=key), mock.patch.object(seal, "prove_key"):
            self.run_cli_step(cli.cmd_add_yubikey, mock.Mock(unit="x", kind="spare", owner="alpha", serial=None), [key[-8:]])
        self.assertIn(key, self.recipients_text("human"))
        self.assertIn(key, self.recipients_text("inventory"))
        self.assertFalse(seal.approved(self.house, "inventory"))  # a changed list needs a new approval before unlock
        with self.assertRaises(seal.SealError):
            seal.unlock(self.house, "inventory", self.keys["alpha"][0], OWNERS)
        pub, fake, _ = self.paper()
        self.read_back = "AGE-SECRET-KEY-1" + "Q" * 40
        self.run_cmd_recovery_key(fake)
        self.assertIn(pub, self.recipients_text("human"))
        self.assertIn(pub, self.recipients_text("inventory"))

    def test_remove_key_and_remove_owner_cover_inventory(self):
        self.policy_with_owners()
        _, spare = self.spare_for("alpha")
        self.with_inventory()
        primary = self.keys["alpha"][1]
        done = seal.remove_key(self.house, primary, OWNERS)
        self.assertEqual([d[0] for d in done], ["human", "inventory"])
        for name in seal.OWNER_ONLY:
            self.assertNotIn(primary, self.recipients_text(name))
            self.assertIn(f"# alpha primary\n{spare}", self.recipients_text(name))
        removed = seal.remove_owner(self.tmp, "alpha")
        self.assertIn(("x", "inventory", "alpha", "primary", spare), removed)
        self.assertNotIn(spare, self.recipients_text("inventory"))

    def test_the_gate_fails_when_inventory_and_human_keys_differ(self):
        self.policy_with_owners()
        self.with_inventory()
        self.spare_for("alpha")  # added to human only
        found = [p for p in cli.check_all(self.tmp) if "its keys differ" in p]
        self.assertEqual(len(found), 1)
        self.assertIn("x/inventory: its keys differ from the human bundle's", found[0])

    def test_inventory_uses_the_human_identity_file_unless_it_has_its_own(self):
        cfg = seal.config_dir()
        cfg.mkdir(parents=True, exist_ok=True)
        with mock.patch.dict(os.environ):
            os.environ.pop(seal.IDENTITY_ENV, None)
            self.assertEqual(cli.identity_path("inventory"), str(cfg / "identity-human.txt"))
            self.assertEqual(cli.identity_path("agent"), str(cfg / "identity-agent.txt"))
            (cfg / "identity-inventory.txt").write_text("x\n")
            self.assertEqual(cli.identity_path("inventory"), str(cfg / "identity-inventory.txt"))

    def test_backup_and_verify_cover_inventory(self):
        self.policy_with_owners()
        self.with_inventory()
        dest = self.tmp.parent / ("bk-inv-" + self.tmp.name)
        self.addCleanup(shutil.rmtree, dest, ignore_errors=True)
        self.assertEqual(seal.backup(self.tmp, dest), 6)
        (dest / UNITS / "x" / "sealed" / "inventory.age").unlink()
        with self.assertRaises(seal.SealError):
            seal.verify_backup(dest, self.tmp)

    def spare_for(self, owner, bundles=("human",)):
        path = self.tmp / f"{owner}-spare.txt"
        key = keygen(path)
        seal.add_recipient(self.house, list(bundles), owner, "spare", key)
        return path, key

    def recipients_text(self, name="human"):
        return (self.house / "sealed" / f"{name}.recipients").read_text()

    def test_losing_a_primary_promotes_that_owners_spare_and_the_lost_key_stops_opening_new_data(self):
        _, other = self.spare_for("beta")  # listed first, and never the one promoted for alpha
        spare, spare_key = self.spare_for("alpha")
        self.make()
        seal.seal(self.house, "human", OWNERS)
        seal.lock(self.house, "human")
        removed = seal.remove_key(self.house, self.keys["alpha"][1], OWNERS)
        self.assertEqual([(r[0], r[1], r[2]) for r in removed], [("human", "alpha", "primary")])
        self.assertIn("promoted", removed[0][4])
        self.assertEqual(seal.check_recipients("human", seal.parse_recipients(self.recipients_text()), OWNERS), [])
        self.assertIn(f"# alpha primary\n{spare_key}", self.recipients_text())
        self.assertIn(f"# beta spare\n{other}", self.recipients_text())
        self.assertNotIn(self.keys["alpha"][1], self.recipients_text())
        seal.approve(self.house, "human", OWNERS)
        seal.unlock(self.house, "human", spare, OWNERS)  # the spare now opens it as the primary
        self.assertTrue(seal.seal(self.house, "human", OWNERS, force=True))
        seal.lock(self.house, "human")
        with self.assertRaises(seal.SealError):
            seal.unlock(self.house, "human", self.keys["alpha"][0], OWNERS)  # the lost key no longer opens the new ciphertext

    def test_a_primary_without_a_spare_cannot_be_removed_before_a_replacement_exists(self):
        before = self.recipients_text()
        with self.assertRaises(seal.SealError) as caught:
            seal.remove_key(self.house, self.keys["alpha"][1], OWNERS)
        self.assertIn("add-yubikey", str(caught.exception))
        self.assertEqual(self.recipients_text(), before)

    def test_remove_key_covers_every_bundle_and_refuses_an_unknown_key(self):
        _, key = self.spare_for("alpha", ("human", "agent"))
        agent_key = keygen(self.tmp / "agent.txt")
        seal.add_recipient(self.house, ["agent"], "agent", "agent", agent_key)
        removed = seal.remove_key(self.house, key, OWNERS)
        self.assertEqual(sorted(r[0] for r in removed), ["agent", "human"])
        self.assertNotIn(key, self.recipients_text("human") + self.recipients_text("agent"))
        with self.assertRaises(seal.SealError) as caught:
            seal.remove_key(self.house, "age1" + "z" * 30, OWNERS)
        self.assertIn("not a recipient", str(caught.exception))
        with self.assertRaises(seal.SealError) as only:  # the only agent key goes only with a replacement
            seal.remove_key(self.house, agent_key, OWNERS)
        self.assertIn("only agent key", str(only.exception))  # the plain refusal, not a later check's wording
        seal.add_recipient(self.house, ["agent"], "agent", "agent", keygen(self.tmp / "agent2.txt"))
        self.assertEqual([r[0] for r in seal.remove_key(self.house, agent_key, OWNERS)], ["agent"])
        with self.assertRaisesRegex(seal.SealError, "not an age public key"):
            seal.remove_key(self.house, "alpha", OWNERS)
        rec = self.house / "sealed" / "human.recipients"
        rec.write_text(rec.read_text() + f"# beta spare\n{self.keys['beta'][1]}\n")
        with self.assertRaisesRegex(seal.SealError, "more than once"):
            seal.remove_key(self.house, self.keys["beta"][1], OWNERS)

    def test_the_recovery_key_is_replaced_with_one_old_and_one_new_during_the_swap(self):
        new = keygen(self.tmp / "offline2.txt")
        with self.assertRaises(seal.SealError) as caught:
            seal.remove_key(self.house, self.keys["offline"][1], OWNERS)  # the only recovery key goes only with a replacement
        self.assertIn("only recovery key", str(caught.exception))
        seal.add_recipient(self.house, ["human"], "offline", "recovery", new)
        self.assertEqual(seal.check_recipients("human", seal.parse_recipients(self.recipients_text()), OWNERS), [])  # old + new: allowed
        warned = seal.bundle_warnings(self.house, "human")  # allowed, but the old paper still opens the bundle: the gate says so
        self.assertEqual(len(warned), 1)
        self.assertIn("two recovery keys", warned[0])
        shown = io.StringIO()
        with contextlib.redirect_stderr(shown):
            cli.check_all(self.tmp)  # what `make check` calls
        self.assertIn("two recovery keys", shown.getvalue())
        self.assertIn("remove-key", warned[0])
        third = keygen(self.tmp / "offline3.txt")
        seal.add_recipient(self.house, ["human"], "offline", "recovery", third)
        self.assertTrue(any("recovery" in p for p in seal.check_recipients("human", seal.parse_recipients(self.recipients_text()), OWNERS)))
        seal.remove_key(self.house, third, OWNERS)
        removed = seal.remove_key(self.house, self.keys["offline"][1], OWNERS)
        self.assertEqual([r[2] for r in removed], ["recovery"])
        self.assertEqual(seal.check_recipients("human", seal.parse_recipients(self.recipients_text()), OWNERS), [])
        self.assertEqual(seal.bundle_warnings(self.house, "human"), [])
        self.assertIn(new, self.recipients_text())

    def test_remove_key_writes_nothing_when_a_later_bundle_refuses(self):
        spare, key = self.spare_for("alpha", ("human", "agent"))
        agent_key = keygen(self.tmp / "agent.txt")
        seal.add_recipient(self.house, ["agent"], "agent", "agent", agent_key)
        human, agent = self.recipients_text("human"), self.recipients_text("agent")
        real = seal.check_recipients  # the agent bundle would end with a problem: the human file must not have been rewritten already

        def refuse_agent(name, entries, owners):
            return ["agent: boom"] if name == "agent" and len(entries) == 1 else real(name, entries, owners)

        with mock.patch.object(seal, "check_recipients", side_effect=refuse_agent):
            with self.assertRaises(seal.SealError):
                seal.remove_key(self.house, key, OWNERS)
        self.assertEqual((self.recipients_text("human"), self.recipients_text("agent")), (human, agent))

    def run_cmd_remove_key(self, answer, key, unit="x"):
        asked = []
        with mock.patch.object(cli, "need_person"), mock.patch.object(cli, "unit_dir", return_value=self.house), \
                mock.patch.object(cli, "owners", return_value=OWNERS), \
                mock.patch("builtins.input", side_effect=lambda prompt: asked.append(prompt) or answer), \
                contextlib.redirect_stdout(io.StringIO()) as out:
            cli.cmd_remove_key(mock.Mock(unit=unit, key=key))
        self.asked = asked[0]
        return out.getvalue()

    def test_the_remove_key_command_asks_for_the_last_eight_characters(self):
        _, key = self.spare_for("alpha")
        with self.assertRaises(seal.SealError):
            self.run_cmd_remove_key("nope", key)
        self.assertIn(key, self.recipients_text())
        shown = self.run_cmd_remove_key(key[-8:], key, unit=None)  # no --unit: the one unit is used, and the prompt names it
        self.assertNotIn("None", self.asked)
        self.assertIn(self.house.name, self.asked)
        self.assertIn("REMOVED human: alpha spare", shown)
        self.assertIn("make approve", shown)
        self.assertNotIn(key, self.recipients_text())

    def test_the_key_commands_refuse_bad_input_before_any_tool_runs_and_change_nothing(self):
        outside = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, outside, ignore_errors=True)
        (outside / "agent.key").write_text("an older key\n")
        steps = (
            (cli.cmd_add_yubikey, {"owner": "alpha", "kind": "backup", "serial": None}, [], "a primary or a spare"),
            (cli.cmd_add_yubikey, {"owner": "nobody", "kind": "spare", "serial": None}, [], "unknown owner"),
            (cli.cmd_remove_owner, {"name": "nobody"}, [], "is not an owner"),
            (cli.cmd_remove_owner, {"name": "alpha"}, ["alph"], "not confirmed"),
            (cli.cmd_agent_key, {"out": str(outside / "agent.key")}, [], "exists or is inside the repository"),
            (cli.cmd_agent_key, {"out": str(self.tmp / "docs" / "agent.key")}, [], "exists or is inside the repository"),
        )
        before = {p: p.read_bytes() for p in self.tmp.rglob("*") if p.is_file()}
        for step, args, answers, said in steps:
            with self.subTest(step=step.__name__, args=args), mock.patch.object(seal, "run_tool", side_effect=AssertionError("a tool ran")):
                with self.assertRaisesRegex(seal.SealError, said):
                    self.run_cli_step(step, types.SimpleNamespace(unit="x", **args), answers)
        with mock.patch.object(cli, "owners", return_value=["alpha"]), mock.patch.object(cli, "need_person"):
            with self.assertRaisesRegex(seal.SealError, "the last owner"):
                cli.cmd_remove_owner(types.SimpleNamespace(name="alpha"))
        for made in (subprocess.CompletedProcess([], 1, "", "Public key: age1" + "q" * 30), subprocess.CompletedProcess([], 0, "", "")):
            with self.subTest(made=made), mock.patch.object(seal, "run_tool", return_value=made):
                with self.assertRaisesRegex(seal.SealError, "nothing added"):
                    self.run_cli_step(cli.cmd_agent_key, types.SimpleNamespace(unit="x", out=str(outside / "new.key")), [])
        self.assertEqual({p: p.read_bytes() for p in self.tmp.rglob("*") if p.is_file()}, before)

    def paper(self, secret_line="AGE-SECRET-KEY-1" + "Q" * 40):
        """Mocked age tools for recovery-key: age-keygen prints the secret, age -p armors it, age -d reads the paper back."""
        pub = "age1" + "r" * 30
        calls = []

        def fake(cmd, **kwargs):
            calls.append(cmd)
            done = subprocess.CompletedProcess(cmd, 0, b"", b"")
            if cmd[0] == "age-keygen" and cmd[1:] == ["-y"]:
                done.stdout = (pub + "\n").encode()
            elif cmd[0] == "age-keygen":
                text = f"# created: now\n# public key: {pub}\n" + (secret_line + "\n" if secret_line else "")
                done = subprocess.CompletedProcess(cmd, 0, text, "")
            elif cmd[:2] == ["age", "-p"]:
                done.stdout = b"-----BEGIN AGE ENCRYPTED FILE-----\nabc\n-----END AGE ENCRYPTED FILE-----\n"
            elif cmd[:2] == ["age", "-d"]:
                done.stdout = (self.read_back + "\n").encode()
            return done

        return pub, fake, calls

    def run_cmd_recovery_key(self, fake):
        with mock.patch.object(cli, "need_person"), mock.patch.object(cli, "unit_dir", return_value=self.house), \
                mock.patch.object(seal, "run_tool", side_effect=fake), contextlib.redirect_stdout(io.StringIO()) as out:
            cli.cmd_recovery_key(mock.Mock(unit="x"))
        return out.getvalue()

    def test_recovery_key_refuses_an_empty_secret_and_adds_nothing(self):
        _, fake, calls = self.paper(secret_line=None)
        before = self.recipients_text()
        with self.assertRaises(seal.SealError) as caught:
            self.run_cmd_recovery_key(fake)
        self.assertIn("secret", str(caught.exception))
        self.assertEqual(self.recipients_text(), before)
        self.assertFalse(any(c[:2] == ["age", "-p"] for c in calls), "an empty secret must never be armored onto paper")

    def test_recovery_key_adds_the_recipient_only_after_the_paper_reads_back(self):
        secret = "AGE-SECRET-KEY-1" + "Q" * 40
        pub, fake, _ = self.paper(secret)
        self.read_back = "AGE-SECRET-KEY-1" + "X" * 40  # the passphrase was mistyped or the paper is wrong
        before = self.recipients_text()
        with self.assertRaises(seal.SealError) as caught:
            self.run_cmd_recovery_key(fake)
        self.assertIn("nothing added", str(caught.exception))
        self.assertEqual(self.recipients_text(), before)
        self.read_back = secret
        self.run_cmd_recovery_key(fake)
        self.assertIn(f"# offline recovery\n{pub}", self.recipients_text())

    def test_recovery_key_refuses_a_public_key_that_does_not_match_the_secret(self):
        secret = "AGE-SECRET-KEY-1" + "Q" * 40
        _, fake, _ = self.paper(secret)
        self.read_back = secret

        def wrong(cmd, **kwargs):
            done = fake(cmd, **kwargs)
            if cmd[:2] == ["age-keygen", "-y"]:
                done.stdout = b"age1" + b"w" * 30 + b"\n"
            return done

        with self.assertRaises(seal.SealError):
            self.run_cmd_recovery_key(wrong)

    def test_a_new_key_must_open_a_test_message_before_it_is_added(self):
        seal.prove_key(self.keys["alpha"][1], ["-i", str(self.keys["alpha"][0])])
        with self.assertRaises(seal.SealError) as caught:
            seal.prove_key(self.keys["alpha"][1], ["-i", str(self.keys["beta"][0])])  # the identity is another key's
        self.assertIn("nothing was added", str(caught.exception))

    def test_a_key_that_decrypts_to_something_else_is_refused_by_the_comparison(self):
        """age itself passes here (it decrypts without error), so only the comparison with the challenge can refuse."""
        def fake_age(args, data, **kwargs):
            return b"ciphertext" if "-r" in args else b"another message"

        with mock.patch.object(seal, "age", side_effect=fake_age), self.assertRaises(seal.SealError) as caught:
            seal.prove_key("age1" + "q" * 30, ["-i", "x"])
        self.assertIn("returned something else", str(caught.exception))
        seen = []

        def honest_age(args, data, **kwargs):
            if "-r" in args:
                seen.append(data)
                return b"locked"
            return seen[0]

        with mock.patch.object(seal, "age", side_effect=honest_age):
            seal.prove_key("age1" + "q" * 30, ["-i", "x"])  # the same message back: accepted


class UnitFolder(unittest.TestCase):
    def test_a_unit_id_may_hold_underscores_like_the_seal_rules_allow(self):
        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        (root / "policy.toml").write_text('[repo]\nunits_dir = "units"\n')
        (root / "units" / "case_one").mkdir(parents=True)
        self.assertEqual(cli.unit_dir(root, "case_one").name, "case_one")
        self.assertEqual(cli.unit_dir(root, None).name, "case_one")  # the only unit
        for bad, said in (("Case_One", "lowercase letters"), ("_x", "lowercase letters"), ("../units", "lowercase letters"),
                          ("case_two", "no such")):
            with self.subTest(unit=bad), self.assertRaisesRegex(seal.SealError, said):
                cli.unit_dir(root, bad)


class Pure(unittest.TestCase):
    """No age needed."""

    def test_agent_bundle_rules(self):
        agent = ("agent", "agent", "age1" + "q" * 30)
        owner = ("alpha", "primary", "age1" + "d" * 30)
        recovery = ("offline", "recovery", "age1" + "p" * 30)
        self.assertEqual(seal.check_recipients("agent", [agent, owner], OWNERS), [])
        self.assertTrue(seal.check_recipients("agent", [agent, recovery], OWNERS))
        self.assertTrue(seal.check_recipients("agent", [owner], OWNERS))
        self.assertTrue(seal.check_recipients("agent", [], OWNERS))
        human = [("alpha", "primary", "age1" + "a" * 30), ("agent", "agent", "age1" + "b" * 30)]
        self.assertTrue(any("agent key" in p for p in seal.check_recipients("human", human, OWNERS)))

    def test_human_needs_every_owner_and_one_recovery(self):
        e = [("alpha", "primary", "age1" + "a" * 30)]
        problems = seal.check_recipients("human", e, OWNERS)
        self.assertTrue(any("beta" in p for p in problems) and any("recovery" in p for p in problems))
        self.assertIn("human: a recipient is listed twice", seal.check_recipients("human", e * 2, OWNERS))

    def test_recipients_parsing_rejects_junk(self):
        for text in ("age1" + "a" * 30 + "\n", "# alpha primary\nnot-a-key\n", "# alpha odd\n" + "age1" + "a" * 30 + "\n"):
            with self.assertRaises(seal.SealError):
                seal.parse_recipients(text)

    def test_unpack_refuses_unsafe_names_and_links(self):
        import io
        import tarfile
        for name in ("../x", "/etc/x", "a//b", "./a"):
            with self.assertRaises(seal.SealError):
                seal.unpack(seal.pack({name: b"x"}))
        self.assertFalse(seal.safe_name("photo-\udcff.jpg"))  # a byte that is not UTF-8, as Python names it
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as t:
            i = tarfile.TarInfo("l")
            i.type, i.linkname = tarfile.SYMTYPE, "/etc/passwd"
            t.addfile(i)
        with self.assertRaises(seal.SealError):
            seal.unpack(buf.getvalue())

    def test_unpack_limits(self):
        with self.assertRaises(seal.SealError) as caught:
            seal.unpack(seal.pack({"big": b"x" * (seal.MAX_FILE_MIB * 2**20 + 1)}))
        self.assertIn("too large", str(caught.exception))
        with mock.patch.object(seal, "MAX_FILES", 2):
            with self.assertRaises(seal.SealError) as caught:
                seal.unpack(seal.pack({"a": b"1", "b": b"2", "c": b"3"}))
        self.assertIn("too many", str(caught.exception))
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as t:
            for _ in range(2):
                i = tarfile.TarInfo("dup")
                i.size = 1
                t.addfile(i, io.BytesIO(b"x"))
        with self.assertRaises(seal.SealError) as caught:
            seal.unpack(buf.getvalue())
        self.assertIn("not allowed", str(caught.exception))
        with self.assertRaisesRegex(seal.SealError, "not a tar"):
            seal.unpack(b"x" * 1024)

    def ps(self, text, returncode=0):
        return mock.patch.object(seal.subprocess, "run", return_value=subprocess.CompletedProcess([], returncode, text, ""))

    def test_agents_running_finds_agents_started_through_node(self):
        listing = "\n".join([
            "/sbin/launchd", "/usr/bin/vim notes.md", "/bin/zsh -l",
            "node /opt/homebrew/lib/node_modules/@anthropic-ai/claude-code/cli.js --resume",
            "/usr/local/bin/node /Users/x/.npm/_npx/1/node_modules/.bin/codex exec",
            "/Users/x/.local/bin/agy chat", "npm exec gemini", "/Users/x/bin/claude"])
        with self.ps(listing):
            self.assertEqual(seal.agents_running(), ["agy", "claude", "codex", "gemini"])

    def test_agents_running_ignores_look_alikes(self):
        with self.ps("/usr/bin/vim claude-notes.md\n/usr/bin/grep codex file\n/bin/zsh\n"):
            self.assertEqual(seal.agents_running(), [])

    def test_agents_running_fails_closed(self):
        with mock.patch.object(seal.subprocess, "run", side_effect=FileNotFoundError("ps")):
            with self.assertRaises(seal.SealError) as caught:
                seal.agents_running()
        self.assertIn("ps", str(caught.exception))
        with self.ps("", returncode=1):
            with self.assertRaises(seal.SealError):
                seal.agents_running()

    def test_need_person_refuses_without_a_terminal_under_claude_or_with_agents(self):
        tty = mock.patch.object(cli.sys.stdin, "isatty", return_value=True)
        with tty, mock.patch.dict(os.environ, {}), mock.patch.object(seal, "agents_running", return_value=[]):
            os.environ.pop("CLAUDECODE", None)
            cli.need_person()  # a person at a terminal: fine
            with mock.patch.dict(os.environ, {"CLAUDECODE": "1"}), self.assertRaises(seal.SealError) as caught:
                cli.need_person()
            self.assertIn("person at a terminal", str(caught.exception))
            with mock.patch.object(seal, "agents_running", return_value=["codex"]), self.assertRaises(seal.SealError):
                cli.need_person()
        with mock.patch.object(cli.sys.stdin, "isatty", return_value=False), self.assertRaises(seal.SealError):
            cli.need_person()

    def test_missing_tools_are_a_clear_error_not_a_traceback(self):
        with mock.patch.object(seal.subprocess, "run", side_effect=FileNotFoundError("x")):
            with self.assertRaises(seal.SealError) as caught:
                seal.new_yubikey("a-primary")
            self.assertIn("age-plugin-yubikey is not installed (brew install", str(caught.exception))
            with self.assertRaises(seal.SealError) as caught:
                seal.age(["-d"])
            self.assertIn("age is not installed (brew install", str(caught.exception))
            with mock.patch.object(cli, "need_person"), mock.patch.object(cli, "unit_dir"):
                with self.assertRaises(seal.SealError) as caught, contextlib.redirect_stdout(io.StringIO()):
                    cli.cmd_recovery_key(mock.Mock(house="x"))
                self.assertIn("age-keygen is not installed (brew install", str(caught.exception))
                with self.assertRaises(seal.SealError) as caught:
                    cli.cmd_agent_key(mock.Mock(house="x", out="/nonexistent-dir/agent.key"))
                self.assertIn("age-keygen is not installed (brew install", str(caught.exception))

    def test_serial_must_be_digits(self):
        for bad in ("12 --x", "abc", "1;2", ""):
            with self.assertRaises(seal.SealError) as caught:
                seal.new_yubikey("a-primary", bad)
            self.assertIn("serial", str(caught.exception))

    def test_owners_from_policy_must_be_lowercase_letters(self):
        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root)
        (root / "policy.toml").write_text('[keys]\nowners = ["alpha", "Bad Owner"]\n')
        with self.assertRaises(seal.SealError) as caught:
            cli.owners(root)
        self.assertIn("owner", str(caught.exception))
        (root / "policy.toml").write_text('[keys]\nowners = ["alpha", "beta"]\n')
        self.assertEqual(cli.owners(root), ["alpha", "beta"])

    def test_units_dir_defaults_and_rejects_odd_names(self):
        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root)
        self.assertEqual(seal.units_dir(root), "units")
        (root / "policy.toml").write_text('[repo]\nunits_dir = "plots"\n')
        self.assertEqual(seal.units_dir(root), "plots")
        (root / "policy.toml").write_text('[repo]\nunits_dir = "../x"\n')
        with self.assertRaises(seal.SealError):
            seal.units_dir(root)
        for bad in ("unlocked", "private", "originals", "tools", "tests", "docs", "sealed", ".git", ".github", "Plots", "1x"):
            (root / "policy.toml").write_text(f'[repo]\nunits_dir = "{bad}"\n')
            with self.assertRaises(seal.SealError, msg=bad):
                seal.units_dir(root)
        (root / "policy.toml").write_text('[repo]\nunits_dir = "my_plots-2"\n')
        self.assertEqual(seal.units_dir(root), "my_plots-2")

    def test_invalid_toml_is_a_seal_error(self):
        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root)
        (root / "policy.toml").write_text("[repo\n")
        with self.assertRaises(seal.SealError):
            seal.units_dir(root)

    def test_pack_is_deterministic(self):
        self.assertEqual(seal.pack({"b": b"2", "a": b"1"}), seal.pack({"a": b"1", "b": b"2"}))


class Drift(unittest.TestCase):
    """drift.compare reads .foundation-paths with the rules of .githooks/manifest, and fresh_render trusts only a known source."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.root, self.fresh = self.tmp / "root", self.tmp / "fresh"
        for d in (self.root, self.fresh):
            (d / "tools" / "foundation").mkdir(parents=True)
            (d / ".foundation-managed").write_text("tools/foundation/guard.py\n")
        (self.fresh / "tools" / "foundation" / "guard.py").write_text("clean\n")

    def git(self, *args, at=None):
        """git in self.root, or in `at`, as a test identity and without the developer's configuration; its output."""
        return subprocess.run(["git", "-C", str(at or self.root), "-c", "user.name=t", "-c", "user.email=t@example.com", "-c",
                               "commit.gpgsign=false", *args], capture_output=True, text=True, check=True, env=GIT_ENV).stdout.strip()

    def commit_all(self, at=None):
        self.git("add", "-A", at=at)
        self.git("commit", "-q", "-m", "x", at=at)

    def test_a_shared_file_and_its_mapped_copy_may_not_both_exist(self):
        (self.root / "tools" / "foundation" / "guard.py").write_text("tampered\n")
        (self.root / "other").mkdir()
        (self.root / "other" / "guard.py").write_text("clean\n")
        (self.root / ".foundation-paths").write_text("tools/foundation/guard.py other/guard.py\n")
        self.assertTrue([p for p in drift.compare(self.root, self.fresh) if "both exist" in p])

    def test_the_hooks_cannot_be_mapped_and_a_missing_file_is_a_problem(self):
        (self.fresh / ".foundation-managed").write_text("tools/foundation/guard.py\n.githooks/manifest\n")
        (self.fresh / ".githooks").mkdir()
        (self.fresh / ".githooks" / "manifest").write_text("clean\n")
        (self.root / "other").mkdir()
        (self.root / "other" / "manifest").write_text("tampered\n")
        (self.root / ".foundation-paths").write_text(".githooks/manifest other/manifest\n")
        problems = drift.compare(self.root, self.fresh)
        self.assertTrue([p for p in problems if ".githooks/manifest: cannot be mapped" in p])
        self.assertTrue([p for p in problems if "tools/foundation/guard.py: missing here" in p])

    def test_a_target_through_a_symlinked_folder_is_refused(self):
        outside = self.tmp / "outside"
        outside.mkdir()
        (outside / "guard.py").write_text("clean\n")
        (self.root / "link").symlink_to(outside)
        (self.root / ".foundation-paths").write_text("tools/foundation/guard.py link/guard.py\n")
        self.assertTrue([p for p in drift.compare(self.root, self.fresh) if "cannot be mapped" in p])

    def test_a_target_that_leaves_the_checkout_reads_as_an_option_or_is_a_symlink_is_refused(self):
        (self.root / "real.py").write_text("clean\n")
        (self.root / "link.py").symlink_to("real.py")
        for to, why in ((str(self.root / "real.py"), "is relative"), ("tools/../real.py", "has no .. part"), ("-real.py", "start with -"),
                        ("link.py", "not a symlink")):
            with self.subTest(to=to):
                self.assertIn(why, drift.unmappable(self.root, "tools/foundation/guard.py", to))
        self.assertIsNone(drift.unmappable(self.root, "tools/foundation/guard.py", "real.py"))
        (self.root / "tools" / "foundation" / "guard.py").symlink_to("nowhere")
        self.assertIn("both exist", drift.unmappable(self.root, "tools/foundation/guard.py", "real.py"))

    def test_a_missing_or_extra_shared_file_is_named(self):
        (self.fresh / ".foundation-managed").write_text("tools/foundation/guard.py\ntools/foundation/new.py\n")
        (self.root / ".foundation-managed").write_text((self.fresh / ".foundation-managed").read_text())
        (self.root / "tools" / "foundation" / "guard.py").write_text("clean\n")
        problems = drift.compare(self.root, self.fresh)
        self.assertEqual(problems, ["tools/foundation/new.py: missing here"])
        (self.root / "tools" / "foundation" / "new.py").write_text("x\n")
        self.assertEqual(drift.compare(self.root, self.fresh), ["tools/foundation/new.py: not in the template at the pinned commit"])

    def test_the_list_of_shared_files_is_compared_too(self):
        (self.root / "tools" / "foundation" / "guard.py").write_text("clean\n")
        self.assertEqual(drift.compare(self.root, self.fresh), [])
        (self.root / ".foundation-managed").write_text("# nothing is shared any more\n")
        self.assertTrue([p for p in drift.compare(self.root, self.fresh) if ".foundation-managed: differs" in p])

    def test_only_the_known_source_and_a_plain_ref_are_rendered(self):
        for src in ("gh:someone/repo-foundation", "https://github.com/someone/repo-foundation.git", "https://github.com/someone/rf"):
            drift.check_source(src, "v0.5.0")
        for src in ("/tmp/evil-template", "../evil", "file:///tmp/evil", "https://evil.example/repo", "git@evil.example:a/b",
                    "https://github.com.evil.example/a/b", "gh:a/b --trust", "https://github.com/a/b\n", "-c"):
            with self.subTest(src=src), self.assertRaises(seal.SealError):
                drift.check_source(src, "v0.5.0")
        for ref in ("--exec", "-x", "a b", "", "v1;x"):
            with self.subTest(ref=ref), self.assertRaises(seal.SealError):
                drift.check_source("gh:a/b", ref)

    def template_repo(self):
        """A local template repository with v0.4.0, v0.5.0 and a later commit on main; returns the three commit ids."""
        repo = self.tmp / "tpl"
        repo.mkdir()
        self.git("init", "-q", "-b", "main", at=repo)
        ids = []
        for n, tag in enumerate(("v0.4.0", "v0.5.0", None)):
            (repo / "f").write_text(f"{n}\n")
            self.commit_all(at=repo)
            if tag:
                self.git("tag", tag, at=repo)
            ids.append(self.git("rev-parse", "HEAD", at=repo))
        return repo, ids

    def test_an_update_target_must_descend_from_the_pin_in_the_template_repository(self):
        repo, (old, mid, new) = self.template_repo()
        after = f"v0.5.0-1-g{new[:7]}"  # how copier names a pin between two releases
        for pinned, older, fine in ((after, (old, old[:12], mid, "v0.4.0", "v0.5.0", "no-such-ref", "0" * 40), (new, "main")),
                                    (mid, (old,), (new,)), ("v0.5.0", ("v0.4.0",), ("v0.5.0", after)), ("no-such-pin", ("main",), ())):
            for ref in older + fine:
                with self.subTest(pinned=pinned, ref=ref):
                    self.assertEqual(drift.descends(str(repo), pinned, ref), ref in fine)

    def test_update_checks_the_source_before_copier_runs_it_with_trust(self):
        self.git("init", "-q")
        answers = self.root / ".copier-answers.yml"
        for text in ("_src_path: /tmp/elsewhere\n_commit: v0.5.0\n", "_src_path: https://example.org/o/r\n_commit: v0.5.0\n",
                     "_commit: v0.5.0\n", "_src_path: gh:owner/name\n"):
            answers.write_text(text)
            ran = []

            def fake(cmd, ran=ran, **kwargs):
                ran.append(cmd)
                return subprocess.CompletedProcess(cmd, 0, "", "")

            with self.subTest(text=text), mock.patch.dict(os.environ, {"FOUNDATION_DRIFT_SOURCE": ""}), \
                    mock.patch.object(drift.subprocess, "run", fake), self.assertRaises(seal.SealError):
                drift.update(self.root)
            self.assertFalse([c for c in ran if "copier" in c], ran)

    def run_update(self, ref=None):
        """update() with copier faked (every other command runs): the copier commands it would have run, and what it raised."""
        ran, real = [], subprocess.run

        def fake(cmd, **kwargs):
            if "copier" not in cmd:
                return real(cmd, **kwargs)
            ran.append(cmd)
            return subprocess.CompletedProcess(cmd, 1, "", "")

        with mock.patch.dict(os.environ, {"CI": ""}), mock.patch.object(drift.subprocess, "run", fake):
            try:
                drift.update(self.root, ref)
            except seal.SealError as err:
                return ran, str(err)
        return ran, ""

    def committed_answers(self, src, commit="v0.5.0"):
        (self.root / ".copier-answers.yml").write_text(f"_src_path: {src}\n_commit: {commit}\n")
        self.git("init", "-q")
        self.commit_all()

    def test_update_refuses_a_source_other_than_origin_mains_before_copier_runs(self):
        self.committed_answers("gh:owner/name")
        self.git("update-ref", "refs/remotes/origin/main", "HEAD")
        self.committed_answers("gh:someone/else")
        ran, raised = self.run_update()
        self.assertEqual(ran, [])
        self.assertIn("differs from origin/main", raised)

    def test_update_refuses_a_bad_ref_and_runs_copier_for_a_described_pin(self):
        self.committed_answers("gh:owner/name", "v0.5.1-4-gabc1234")
        for bad in ("-x", "a b"):
            with self.subTest(ref=bad):
                ran, raised = self.run_update(bad)
                self.assertEqual(ran, [])
                self.assertIn("not a plain commit", raised)
        repo, (_, _, new) = self.template_repo()
        self.committed_answers(repo, f"v0.5.0-1-g{new[:7]}")
        with mock.patch.dict(os.environ, {"FOUNDATION_DRIFT_SOURCE": str(repo)}):
            ran, raised = self.run_update("main")
            self.assertEqual([c[-2:] for c in ran], [["--vcs-ref", "main"]], raised)
            ran, raised = self.run_update("v0.4.0")
            self.assertEqual(ran, [])
            self.assertIn("is not shown to be newer than the pinned", raised)
            ran, raised = self.run_update()  # the newest release is held to the same rule: here v0.5.0, older than the pin
            self.assertEqual(ran, [])
            self.assertIn("v0.5.0 is not shown to be newer than the pinned", raised)
            for tag in ("v0.10.0", "v1.0.0rc1", "other"):
                self.git("tag", tag, at=repo)
            ran, raised = self.run_update()
            self.assertEqual([c[-2:] for c in ran], [["--vcs-ref", "v0.10.0"]], raised)
            (self.root / "unsaved").write_text("x\n")
            ran, raised = self.run_update("main")
            self.assertEqual(ran, [])
            self.assertIn("needs a clean working tree", raised)

    def test_dot_segments_are_not_a_github_source(self):
        with mock.patch.dict(os.environ, {"FOUNDATION_DRIFT_SOURCE": ""}):
            for bad in ("gh:../x", "gh:x/..", "gh:./x", "https://github.com/../x", "https://github.com/x/."):
                with self.subTest(src=bad), self.assertRaises(seal.SealError):
                    drift.check_source(bad, "v0.5.0")
            for fine in ("gh:o/.github", "gh:o/a..b", "https://github.com/o/repo-foundation"):
                drift.check_source(fine, "v0.5.0")

    def test_origin_main_without_an_answers_file_is_skipped_in_ci_and_an_unreachable_template_is_refused_clearly(self):
        self.main_with({"README": "x\n"})  # an adoption pull request: main has no answers file yet
        for actions, shown in (("", "drift: origin/main has no"), ("true", "::warning::drift: origin/main has no")):
            with self.subTest(actions=actions), mock.patch.dict(os.environ, {"CI": "true", "GITHUB_ACTIONS": actions}):
                err = io.StringIO()
                with contextlib.redirect_stderr(err):
                    drift.check_source_unchanged(self.root, "gh:owner/repo-foundation", "v0.5.0")
                self.assertTrue(err.getvalue().startswith(shown), err.getvalue())
                self.assertIn("adopts gh:owner/repo-foundation at v0.5.0", err.getvalue())
        for failure in (subprocess.TimeoutExpired("git", 1), FileNotFoundError("git")):
            with self.subTest(failure=failure), mock.patch.object(drift.subprocess, "run", side_effect=failure):
                self.assertFalse(drift.descends("gh:owner/repo-foundation", "v0.5.0", "main"))
        self.assertFalse(drift.descends("/nonexistent/tpl", "v0.5.0", "main"))

    def main_with(self, files):
        """A repository whose refs/remotes/origin/main holds `files` (path -> text); HEAD is that commit."""
        self.git("init", "-q", "-b", "main")
        for rel, text in files.items():
            (self.root / rel).parent.mkdir(parents=True, exist_ok=True)
            (self.root / rel).write_text(text)
        self.commit_all()
        self.git("update-ref", "refs/remotes/origin/main", "HEAD")

    def test_main_with_the_engine_but_no_answers_file_is_refused(self):
        for engine in ("tools/foundation/seal.py", "foundation.manifest"):
            with self.subTest(engine=engine):
                shutil.rmtree(self.root / ".git", ignore_errors=True)
                self.main_with({engine: "x\n"})
                with mock.patch.dict(os.environ, {"CI": "true"}), self.assertRaises(seal.SealError) as caught:
                    drift.check_source_unchanged(self.root, "gh:owner/repo-foundation", "v0.5.0")
                self.assertIn("has the foundation engine but no .copier-answers.yml", str(caught.exception))

    def test_an_answers_file_listed_on_main_but_unreadable_is_refused(self):
        self.main_with({".copier-answers.yml": "_src_path: gh:owner/repo-foundation\n"})
        real = subprocess.run

        def fake(cmd, *a, **k):
            if "show" in cmd:
                return subprocess.CompletedProcess(cmd, 128, "", "fatal: unable to read blob")
            return real(cmd, *a, **k)
        with mock.patch.dict(os.environ, {"CI": "true"}), mock.patch.object(drift.subprocess, "run", side_effect=fake):
            with self.assertRaises(seal.SealError) as caught:
                drift.check_source_unchanged(self.root, "gh:owner/repo-foundation", "v0.5.0")
        self.assertIn("could not read .copier-answers.yml on origin/main", str(caught.exception))

    def test_missing_or_hung_git_is_refused_not_a_traceback(self):
        self.main_with({".copier-answers.yml": "_src_path: gh:owner/repo-foundation\n"})
        for failure in (FileNotFoundError("git"), PermissionError("git"), subprocess.TimeoutExpired("git", 1)):
            with self.subTest(failure=failure), mock.patch.dict(os.environ, {"CI": "true"}):
                with mock.patch.object(drift.subprocess, "run", side_effect=failure), self.assertRaises(seal.SealError) as caught:
                    drift.check_source_unchanged(self.root, "gh:owner/repo-foundation", "v0.5.0")
                self.assertIn("cannot be compared", str(caught.exception))

    def test_a_non_utf8_answers_file_on_main_is_refused_not_a_traceback(self):
        self.main_with({".copier-answers.yml": "x\n"})
        (self.root / ".copier-answers.yml").write_bytes(b"_src_path: \xff\n")
        self.commit_all()
        self.git("update-ref", "refs/remotes/origin/main", "HEAD")
        with mock.patch.dict(os.environ, {"CI": "true"}), self.assertRaises(seal.SealError):
            drift.check_source_unchanged(self.root, "gh:owner/repo-foundation", "v0.5.0")

    def test_answers_that_copier_and_this_check_could_read_differently_are_refused(self):
        for text in ("_src_path: a\n_src_path : gh:evil/tpl\n", "_src_path: a\n? _src_path\n: gh:evil/tpl\n", "_src_path: a\n_src_path: b\n",
                     "_src_path: a\n\"_src_path\": b\n", "_src_path: a\n{_src_path: b}\n", "---\n_src_path: a\n",
                     " {\n_src_path: gh:o/r\n ,\n_commit: v1\n , _src_path: gh:evil/tpl\n }\n", "_src_path: \"'gh:o/r'\"\n",
                     "_src_path: gh:o/r\n  more\n", "_src_path: &a gh:o/r\n", "_src_path: gh:o/r # x\n", "foo:\n  bar: [a,\n_commit: v9]\n", "_commit:\n- v0\n", "k: \"abc\\\"\n_src_path: gh:evil/r\nz: y\"\n", "k: 'abc''\n_src_path: gh:evil/r\nz: y'\n",
                     "foo:\n  \"abc\n_src_path: gh:evil/r\nz: y\"\n", "_src_path: \"gh:o/r\n", "list:\n  - a\n", "list:\n- b\n",
                     "_src_path: gh:o/r\n \u00a0\n", "k: it's\n", "k: - x\n",
                     "_src_path:  >\n", "k:  &x y\n", "k:  !!int 3\n", "k:   [a,\nb: c]\n"):  # more than one space hides nothing
            with self.subTest(text=text), self.assertRaises(seal.SealError):
                drift.parse_answers(text)
        self.assertEqual(drift.parse_answers("# c\n\n_src_path: 'gh:o/r'\n_commit: v1 \nowners: alpha, beta\nempty: ''\nnone:\nyes: true\nwide:   x \nblank:  \n"),
                         {"_src_path": "gh:o/r", "_commit": "v1", "owners": "alpha, beta", "empty": "", "none": "", "yes": "true",
                          "wide": "x", "blank": ""})

    def test_such_a_file_on_the_working_tree_and_on_main_is_refused(self):
        self.main_with({".copier-answers.yml": "_src_path: gh:owner/repo-foundation\n_src_path : gh:evil/tpl\n"})
        with mock.patch.dict(os.environ, {"CI": "true"}), self.assertRaises(seal.SealError):
            drift.check_source_unchanged(self.root, "gh:owner/repo-foundation", "v0.5.0")
        (self.root / ".copier-answers.yml").write_text("_src_path: gh:owner/repo-foundation\n_src_path : gh:evil/tpl\n")
        with self.assertRaises(seal.SealError):
            drift.read_answers(self.root)

    def test_a_failing_listing_of_main_is_refused(self):
        self.main_with({"README": "x\n"})
        real = subprocess.run

        def fake(cmd, *a, **k):
            if "ls-tree" in cmd:
                return subprocess.CompletedProcess(cmd, 128, "", "fatal")
            return real(cmd, *a, **k)
        for ci in ("true", ""):
            with self.subTest(ci=ci), mock.patch.dict(os.environ, {"CI": ci}), mock.patch.object(drift.subprocess, "run", side_effect=fake):
                with self.assertRaises(seal.SealError) as caught:
                    drift.check_source_unchanged(self.root, "gh:owner/repo-foundation", "v0.5.0")
                self.assertIn("could not list origin/main", str(caught.exception))

    def test_main_needs_exactly_one_plain_source_line_and_the_quoted_values_are_read(self):
        src = "gh:owner/repo-foundation"
        for text, said in (("_commit: v1\n", "has no _src_path"), (f"_src_path: {src}\n_src_path: {src}\n", "repeats the key"),
                           ("# nothing\n", "has no _src_path"), (f'"_src_path": "{src}"\n', "not a plain key: value")):
            with self.subTest(text=text):
                shutil.rmtree(self.root / ".git", ignore_errors=True)
                self.main_with({".copier-answers.yml": text})
                with mock.patch.dict(os.environ, {"CI": "true"}), self.assertRaises(seal.SealError) as caught:
                    drift.check_source_unchanged(self.root, src, "v0.5.0")
                self.assertIn(said, str(caught.exception))
        for text in (f"_src_path: '{src}'\n", f'_src_path: "{src}"\n'):
            with self.subTest(text=text):
                shutil.rmtree(self.root / ".git", ignore_errors=True)
                self.main_with({".copier-answers.yml": text})
                drift.check_source_unchanged(self.root, src, "v0.5.0")
                with self.assertRaises(seal.SealError) as caught:
                    drift.check_source_unchanged(self.root, "gh:other/tpl", "v0.5.0")
                self.assertIn("differs from origin/main's", str(caught.exception))

    def test_a_copier_render_that_does_not_finish_is_refused(self):
        (self.root / ".copier-answers.yml").write_text("_src_path: gh:owner/repo-foundation\n_commit: v0.5.0\n")
        with mock.patch.object(drift, "check_source_unchanged"), \
                mock.patch.object(drift.subprocess, "run", side_effect=subprocess.TimeoutExpired("copier", 600)):
            with self.assertRaises(seal.SealError) as caught:
                drift.fresh_render(self.root, str(self.tmp / "out"))
        self.assertIn("did not finish rendering gh:owner/repo-foundation at v0.5.0", str(caught.exception))
        seen = []
        with mock.patch.object(drift, "check_source_unchanged"), mock.patch.object(
                drift.subprocess, "run", side_effect=lambda cmd, **k: seen.append(k.get("timeout")) or subprocess.CompletedProcess(cmd, 1, "", "")):
            with self.assertRaises(seal.SealError):
                drift.fresh_render(self.root, str(self.tmp / "out"))
        self.assertEqual(seen, [600])  # the render has a deadline

    def test_a_tag_named_like_the_remote_branch_does_not_stand_in_for_it(self):
        self.main_with({"README": "x\n"})  # origin/main has no answers file and no engine
        (self.root / ".copier-answers.yml").write_text("_src_path: gh:evil/tpl\n")
        self.commit_all()
        self.git("tag", "origin/main", "HEAD")
        with mock.patch.dict(os.environ, {"CI": "true"}), contextlib.redirect_stderr(io.StringIO()) as err:
            drift.check_source_unchanged(self.root, "gh:owner/repo-foundation", "v0.5.0")  # judged on the real ref: an adoption
        self.assertIn("adoption", err.getvalue())

    def test_a_missing_origin_main_fails_in_ci_and_passes_elsewhere(self):
        self.git("init", "-q")
        for ci, fails in (("true", True), ("", False)):
            with self.subTest(ci=ci), mock.patch.dict(os.environ, {"CI": ci}):
                if fails:
                    with self.assertRaises(seal.SealError):
                        drift.check_source_unchanged(self.root, "gh:owner/repo-foundation")
                else:
                    drift.check_source_unchanged(self.root, "gh:owner/repo-foundation")

    def test_a_source_changed_against_the_merged_branch_is_refused(self):
        self.main_with({".copier-answers.yml": "_src_path: gh:owner/repo-foundation\n_commit: v0.5.0\n"})
        drift.check_source_unchanged(self.root, "gh:owner/repo-foundation")
        with self.assertRaises(seal.SealError):
            drift.check_source_unchanged(self.root, "gh:attacker/repo-foundation")


if __name__ == "__main__":
    unittest.main()
