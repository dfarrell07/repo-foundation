"""Sealed bundles against the real `age` CLI with software keys. A stand-in plays age-plugin-yubikey; a real YubiKey is not needed."""

import contextlib
import fcntl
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
from tools.foundation import drift, history, policy, seal  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
UNITS = seal.units_dir(ROOT)  # the project's unit folder name (policy.toml [repo] units_dir)
OWNERS = ["alpha", "beta"]
REAL_EXCLUDE = seal.exclude_from_backup
for _name in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_COMMON_DIR", "GIT_OBJECT_DIRECTORY", "GIT_PREFIX"):
    os.environ.pop(_name, None)  # set by a hook or `git rebase --exec` in a worktree: the tests' git would write to the real repository
GIT_ENV = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}  # the developer's git config never leaks in


def keygen(path):
    for option in (["-pq=false"], []):  # a classic key, whatever this age makes by default; before 1.3.0 there is no option
        out = subprocess.run(["age-keygen", *option, "-o", str(path)], capture_output=True, text=True)
        if not out.returncode:
            break
    out.check_returncode()
    return re.search(r"(age1[a-z0-9]+)", out.stderr + out.stdout).group(1)


def add_key(unit, names, owner, kind, key):
    seal.add_recipients(unit, names, [(owner, kind, key)])


# What the engine uses of age-plugin-yubikey: its options, its output and its half of age's plugin protocol. There is no cryptography in it:
# the "sealed" file key is readable. The keys are the lines of the file $FAKE_YUBIKEY, which is the YubiKey that is plugged in.
FAKE_PLUGIN = """#!{python}
import base64, os, sys
from pathlib import Path
ALPHABET, key = "qpzry9x8gf2tvdw0s3jn54khce6mua7l", Path(os.environ["FAKE_YUBIKEY"])
def bech32(hrp, data):
    bits = "".join(f"{{b:08b}}" for b in data)
    five = [int(bits[i:i + 5].ljust(5, "0"), 2) for i in range(0, len(bits), 5)]
    def polymod(values):
        chk = 1
        for v in values:
            top, chk = chk >> 25, (chk & 0x1FFFFFF) << 5 ^ v
            for i, g in enumerate((0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)):
                chk ^= g if top >> i & 1 else 0
        return chk
    pm = polymod([ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp] + five + [0] * 6) ^ 1
    return hrp + "1" + "".join(ALPHABET[v] for v in five + [pm >> 5 * (5 - i) & 31 for i in range(6)])
def show(name):
    print(f"#       Serial: 1, Slot: 1\\n#         Name: {{'-'.join(name.split('-')[:2])}}\\n#   PIN policy: Once   (A PIN ...)")
    print(f"# Touch policy: Always (A physical ...)\\n#    Recipient: {{bech32('age1yubikey', name.encode())}}")
    print(bech32("age-plugin-yubikey-", name.encode()).upper() + "\\n")
def read():
    line = sys.stdin.readline().split()[1:]
    body = ""
    while True:
        part = sys.stdin.readline().strip()
        body += part
        if len(part) < 64:
            return line, body
def say(*words, body=""):
    print("-> " + " ".join(words) + "\\n" + body, flush=True)
args, held = sys.argv[1:], key.read_text().split() if key.exists() else []
if args == ["--version"]:
    print("age-plugin-yubikey 0.5.1")
elif args[0] == "--generate":
    held.append(args[args.index("--name") + 1] + f"-{{len(held)}}-{{key.name}}")
    key.write_text("\\n".join(held))
    show(held[-1])
elif args == ["--identity"]:
    [show(name) for name in held]
else:
    given = []
    while (got := read())[0] != ["done"]:
        given.append(got)
    names = [line[1] for line, _ in given if line[0].startswith("add-")]
    if args == ["--age-plugin=recipient-v1"]:
        for (line, body) in given:
            if line[0] == "wrap-file-key":
                for name in names:
                    say("recipient-stanza", "0", "piv-p256", name, body=body)
                    read()
    else:
        mine = {{bech32("age1yubikey", n.encode()) for n in held if bech32("age-plugin-yubikey-", n.encode()).upper() in names}}
        for (line, body) in given:
            if line[0] == "recipient-stanza" and line[2] == "piv-p256" and line[3] in mine:
                say("file-key", "0", body=body)
                read()
                break
    say("done")
"""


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
            add_key(self.house, ["human"], who, kind, self.keys[who][1])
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

    def test_lock_refuses_unsealed_changes(self):
        self.make()
        seal.seal(self.house, "human", OWNERS)
        (self.human() / "codes.yml").write_text("changed")
        with self.assertRaises(seal.SealError):
            seal.lock(self.house, "human")
        self.assertTrue(self.human().exists())
        self.assertTrue(seal.lock(self.house, "human", discard=True))
        self.assertFalse(self.human().exists())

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
        add_key(self.house, ["human"], "alpha", "spare", extra)
        with self.assertRaises(seal.SealError) as caught:
            seal.unlock(self.house, "human", self.keys["alpha"][0], OWNERS)
        self.assertIn("never approved", str(caught.exception))
        # the stale ciphertext no longer matches the recipients: the gate says so
        self.assertTrue(any("its list changed after the seal" in p for p in seal.bundle_warnings(self.house, "human")))

    def test_unapproved_recipient_change_blocks_seal(self):
        self.make()
        seal.seal(self.house, "human", OWNERS)
        add_key(self.house, ["human"], "alpha", "spare", keygen(self.tmp / "evil.txt"))
        with self.assertRaises(seal.SealError) as caught:
            seal.seal(self.house, "human", OWNERS)
        self.assertIn("was not approved", str(caught.exception))

    def test_swapping_a_key_with_the_same_count_is_caught_and_rewrapped(self):
        self.make()
        seal.seal(self.house, "human", OWNERS)
        seal.lock(self.house, "human")
        rec = self.house / "sealed" / "human.recipients"
        newer = self.tmp / "ew2.txt"
        rec.write_text(rec.read_text().replace(self.keys["beta"][1], keygen(newer)))
        self.assertTrue(any("its list changed after the seal" in p for p in seal.bundle_warnings(self.house, "human")))
        seal.approve(self.house, "human", OWNERS)
        seal.unlock(self.house, "human", self.keys["alpha"][0], OWNERS)
        self.assertTrue(seal.seal(self.house, "human", OWNERS))
        seal.lock(self.house, "human")
        self.assertEqual(seal.check_bundle(self.house, "human", OWNERS), [])
        seal.unlock(self.house, "human", newer, OWNERS)
        seal.lock(self.house, "human")
        with self.assertRaises(seal.SealError):
            seal.unlock(self.house, "human", self.keys["beta"][0], OWNERS)  # the retired key no longer opens it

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
        with self.assertRaisesRegex(seal.SealError, "inventory.age does not exist"):
            seal.unlock(self.house, "inventory", self.keys["alpha"][0], OWNERS)
        seal.unlock(self.house, "human", self.keys["alpha"][0], OWNERS)
        self.assertEqual((self.human() / "codes.yml").stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.human().stat().st_mode & 0o777, 0o700)
        self.assertEqual((self.house / "unlocked").stat().st_mode & 0o777, 0o700)

    def test_seal_says_what_is_missing_and_refuses_recipients_that_break_the_rules(self):
        with self.assertRaisesRegex(seal.SealError, "nothing to seal"):
            seal.seal(self.house, "human", OWNERS)
        (self.house / "unlocked" / "inventory").mkdir(parents=True)
        with self.assertRaisesRegex(seal.SealError, "no inventory.recipients"):
            seal.seal(self.house, "inventory", OWNERS)
        self.make()  # approved, with a primary key for alpha and beta
        with self.assertRaisesRegex(seal.SealError, "no primary key for gamma"):
            seal.seal(self.house, "human", [*OWNERS, "gamma"])

    def test_the_gate_compares_the_ciphertext_with_the_list_of_keys(self):
        """The sidecar is a plain file, so a ciphertext sealed to other keys than the list says is found even when it vouches for it."""
        self.make()
        seal.seal(self.house, "human", OWNERS)
        add_key(self.house, ["human"], "alpha", "spare", keygen(self.tmp / "s.txt"))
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
        self.assertRegex("\n".join(seal.check_bundle(self.house, "human", OWNERS)), "recipients line 1: a list holds its keys")

    def test_a_recipient_is_added_only_once_with_a_known_kind_and_a_plain_owner_name(self):
        before = self.recipients_text()
        for owner, kind, key, said in (("alpha", "primary", self.keys["alpha"][1], "already a recipient"), ("alpha", "boss", "age1" + "q" * 30, "kind is"),
                                       ("Al pha", "spare", "age1" + "q" * 30, "lowercase"), ("alpha", "spare", "ssh-ed25519 AAAA", "not an age")):
            with self.subTest(said=said), self.assertRaisesRegex(seal.SealError, said):
                add_key(self.house, ["human"], owner, kind, key)
        self.assertEqual(self.recipients_text(), before)
        rec = self.house / "sealed" / "human.recipients"
        rec.write_text(before.rstrip("\n"))  # a file without a last newline
        add_key(self.house, ["human"], "alpha", "spare", "age1" + "q" * 30)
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
        for running in ([["claude"]], [[], ["claude"]]):  # one that starts while the YubiKey waits for its PIN
            with mock.patch.object(seal, "agents_running", side_effect=running), self.assertRaisesRegex(seal.SealError, "agent programs run"):
                seal.unlock(self.house, "human", self.keys["alpha"][0], OWNERS)
            self.assertFalse(self.human().exists())

    def test_a_working_copy_in_any_project_of_this_computer_is_known_until_it_is_locked(self):
        self.make()
        seal.seal(self.house, "human", OWNERS)
        with mock.patch.dict(os.environ, {seal.CONFIG_ENV: str(self.tmp / "another project")}):  # beside this one's folder, as in ~/.config
            self.assertEqual(seal.unlocked_here(), [self.human()])
            seal.lock(self.house, "human")
            self.assertEqual(seal.unlocked_here(), [])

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

    def test_backup_and_verify_accept_a_unit_folder_with_an_underscore(self):
        (self.tmp / "policy.toml").write_text('[repo]\nunits_dir = "my_units"\n')
        house = self.tmp / "my_units" / "first_floor"
        (house / "sealed").mkdir(parents=True)
        for who, kind in (("alpha", "primary"), ("beta", "primary"), ("offline", "recovery")):
            add_key(house, ["human"], who, kind, self.keys[who][1])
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

    def test_lock_warns_while_the_ciphertext_is_in_no_commit(self):
        self.make()
        seal.seal(self.house, "human", OWNERS)
        args = types.SimpleNamespace(unit="x", bundle="human", discard=False)

        def warned():
            with mock.patch.object(cli, "ROOT", self.tmp), contextlib.redirect_stdout(io.StringIO()), \
                    contextlib.redirect_stderr(io.StringIO()) as shown:
                cli.cmd_lock(args)
            return shown.getvalue()

        self.git("init", "-q", "-b", "main")
        self.assertIn("warning: human.age is not committed, and it is the only copy", warned())  # new
        self.assertFalse(self.human().exists())
        self.git("add", f"{UNITS}/x/sealed")
        self.assertIn("warning: human.age", warned())  # staged, and already locked
        self.git("commit", "-q", "-m", "x")
        self.assertEqual(warned(), "")
        age_file = self.house / "sealed" / "human.age"
        age_file.write_bytes(age_file.read_bytes() + b"sealed again")
        self.assertIn("warning: human.age", warned())
        shutil.rmtree(self.tmp / ".git")
        self.assertEqual(warned(), "")

    def test_unlock_refuses_while_the_ciphertext_is_unmerged_in_git(self):
        self.make()
        seal.seal(self.house, "human", OWNERS)
        seal.lock(self.house, "human")
        self.conflict()
        with self.assertRaises(seal.SealError) as caught:
            seal.unlock(self.house, "human", self.keys["alpha"][0], OWNERS)
        self.assertRegex(str(caught.exception), "unmerged.*git merge --abort .*git rebase --abort")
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

    def fail_on_write(self, nth):
        real, count = seal.atomic_write, [0]

        def flaky(*a, **k):
            count[0] += 1
            if count[0] == nth:
                raise RuntimeError("simulated crash")
            return real(*a, **k)
        return mock.patch.object(seal, "atomic_write", flaky)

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

    def test_a_bundle_that_no_commit_would_take_is_not_sealed(self):
        """The limit is the one of the commit hook: with the plain copy locked away, a refused ciphertext would be the only copy."""
        text = (self.tmp / "policy.toml").read_text()
        (self.tmp / "policy.toml").write_text(text + "\n[files]\nmax_mib = 1\n")
        files, rel = policy.load(self.tmp / "policy.toml")["files"], f"{UNITS}/x/sealed/human.age"
        self.make("x" * (2**20 - 20 * 1024))
        self.assertTrue(seal.seal(self.house, "human", OWNERS))
        self.assertEqual(policy.violations([rel], files, self.tmp), [])
        (self.human() / "scan.pdf").write_bytes(b"x" * 20 * 1024)
        before = {p: p.read_bytes() for p in self.tmp.rglob("*") if p.is_file()}
        with self.assertRaisesRegex(seal.SealError, r"human.age would have 1.01 MiB.*max_mib lets 1 MiB into a commit.*an owner raises max_mib there.*or move files"):
            seal.seal(self.house, "human", OWNERS)
        self.assertEqual({p: p.read_bytes() for p in self.tmp.rglob("*") if p.is_file()}, before)
        with self.assertRaisesRegex(seal.SealError, "changes that are not sealed"):
            seal.lock(self.house, "human")
        (self.tmp / "policy.toml").write_text(text)
        self.assertTrue(seal.seal(self.house, "human", OWNERS))
        self.assertEqual(policy.violations([rel], files, self.tmp), [f"{rel}: larger than 1 MiB"])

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
        add_key(self.house, ["human"], "beta", "spare", spare)
        rec = self.house / "sealed" / "human.recipients"
        changes = seal.recipient_changes(self.house, "human")
        self.assertEqual(len(changes), 1)
        self.assertIn("ADDED", changes[0])
        self.assertIn(f"...{spare[-8:]}  fingerprint {seal.fingerprint(spare)}", changes[0])
        self.assertIn(seal.fingerprint(spare), changes[0])
        self.assertRegex(seal.fingerprint(spare), r"^([0-9a-f]{4} ){4}[0-9a-f]{4}$")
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
                add_key(self.house, ["human", "inventory"], "alpha", "spare", keygen(self.tmp / "both.txt"))
        with mock.patch.object(seal.os, "replace", side_effect=OSError("disk full")):  # a rename that fails cleans up too
            with self.assertRaises(OSError):
                add_key(self.house, ["human"], "alpha", "spare", keygen(self.tmp / "sp.txt"))
        self.assertEqual((self.house / "sealed" / "human.recipients").read_text(), before)
        self.assertFalse((self.house / "sealed" / "inventory.recipients").exists())
        self.assertEqual(list((self.house / "sealed").glob("*.tmp")), [])

    def test_locked_refuses_an_unknown_house_without_creating_it(self):
        ghost = self.tmp / UNITS / "nope"
        with self.assertRaises(seal.SealError):
            seal.lock(ghost, "human")
        self.assertFalse(ghost.exists())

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

    def test_agent_detection_scans_every_argument_after_a_launcher_ignoring_case(self):
        for argv in (["node", "--max-old-space-size=4096", "--no-warnings", "/x/claude-code/cli.js"], ["npm", "exec", "-y", "codex"],
                     ["/usr/bin/Node", "/x/CLAUDE/cli.js"]):
            self.assertTrue(seal._agent_in(argv), argv)
        for argv in (["python3.12", "-m", "claude"], ["uvx", "codex"], ["pipx", "run", "agy"], ["uv", "run", "gemini"],
                     ["node", "--require=claude", "server.js"], ["python3", "--file=/x/codex/run.py"], ["npx", "@openai/codex@latest"],
                     ["node", "/x/node_modules/@zed-industries/claude-code-acp/dist/index.js"], ["node", "/x/@google/gemini-cli/dist/index.js"],
                     ["node", "/x/node_modules/@anthropic-ai/claude-agent-sdk/cli.js"], ["node", "/x/node_modules/claude-flow/bin/run.js"],
                     ["/x/.local/share/claude/versions/2.1.3"], ["/x/vendor/codex-aarch64-apple-darwin"], ["/usr/lib/claude-desktop/electron"],
                     ["/Applications/Claude.app/Contents/MacOS/Claude"], ["/x/anthropic.claude-code-2.0/resources/native-binary/claude"]):
            self.assertTrue(seal._agent_in(argv), argv)
        for argv in (["node", "server.js"], ["vim", "claude.txt"], ["python3", "/x/claude-skills/lint.py"],
                     ["/x/claude-skills/.venv/bin/python", "-m", "http.server"],
                     ["/x/claude-skills/bin/lint"], ["node", "/x/codex-notes/server.js"], ["python3", "/x/claude-agents-list/show.py"]):
            self.assertFalse(seal._agent_in(argv), argv)

    def test_exclude_from_backup_runs_tmutil_on_macos_and_ignores_failure(self):
        with mock.patch.object(seal.sys, "platform", "darwin"), mock.patch.object(seal.shutil, "which", return_value="/usr/bin/tmutil"), \
                mock.patch.object(seal.subprocess, "run", side_effect=OSError("no")) as run:
            REAL_EXCLUDE(Path("/x/unlocked"))
        self.assertEqual(run.call_args[0][0], ["tmutil", "addexclusion", "/x/unlocked"])


    def test_approve_records_the_bytes_that_were_shown_not_a_later_read(self):
        raw = seal.read_recipients(self.house, "human")
        shown = seal.recipient_changes(self.house, "human", raw)
        self.assertEqual(len(shown), 3)
        add_key(self.house, ["human"], "alpha", "spare", keygen(self.tmp / "late.txt"))  # changed after it was shown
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
        (sealed / "agent.recipients").write_text("no bundle")
        (sealed / "sub").mkdir()
        (sealed / "sub" / "codes.yml").write_text("plain")
        (sealed / "sub" / ".human.sealing").write_text("a marker belongs beside its bundle")
        (sealed / "link.age").symlink_to("human.age")
        (sealed / "linked").symlink_to("sub")
        (sealed / ".human.sealing").write_text("pending")  # the marker of an interrupted seal is not a stray file
        found = "\n".join(seal.check_sealed_folder(self.house))
        for name in ("notes.txt", "other.age", "agent.recipients: the bundles are human and inventory", "sub/codes.yml", "sub/.human.sealing", "link.age: a link", "linked: a link"):
            self.assertIn(name, found)
        self.assertEqual(len(seal.check_sealed_folder(self.house)), 7)
        problems = cli.check_all(self.tmp)
        self.assertTrue(any("notes.txt" in p for p in problems))

    def test_a_ciphertext_or_a_sidecar_that_carries_text_is_named(self):
        """Its sidecar can match all the same, so nothing else would tell."""
        self.make()
        seal.seal(self.house, "human", OWNERS)
        age_path, side = seal.paths(self.house, "human")[0], seal.sidecar(self.house, "human")
        good, text = age_path.read_bytes(), b"the safe is in the closet\n"
        head = good.index(b"\n", good.index(b"\n--- ") + 1) + 1
        filled = (text * 400)[:len(good) - head]
        for data in (good[:head] + text, good[:head] + filled, good + text, good[:-len(text)] + text * 60, good.replace(b"\n--- ", b"\n" + text + b"--- "),
                     good[:head] + "za\u017c\u00f3\u0142\u0107 ".encode("utf-16") * 1000, good[:head]):
            age_path.write_bytes(data)
            side.write_text(seal.sealed_pair(self.house, "human") + "\n")
            with self.subTest(data=data[-40:]):
                self.assertEqual(seal.check_sealed_folder(self.house), ["x/sealed/human.age: holds something that the sealing tool does not write"])
        age_path.write_bytes(good)
        side.write_text(seal.sealed_pair(self.house, "human") + "\n")
        self.assertEqual(seal.check_sealed_folder(self.house), [])
        side.write_text(seal.sealed_pair(self.house, "human") + "\n# in the closet\n")
        self.assertIn("human.sealed-to: holds something", seal.check_sealed_folder(self.house)[0])

    def test_a_ciphertext_of_any_size_and_with_post_quantum_keys_is_one_of_the_sealing_tool(self):
        stanzas = "".join(f"-> {kind} {'q' * args}\n{'A' * 64}\n{'A' * rest}\n" for kind, args, rest in (("mlkem768x25519", 1494, 0), ("p256mlkem768tag abcd", 1538, 22)))
        head = f"age-encryption.org/v1\n{stanzas}--- {'A' * 43}\n".encode()
        for plain in (10240, 65536 * 5, 655360, 5 * 2**20):  # a tar is made of 10240 bytes at a time, and age adds 16 to each 65536
            self.assertTrue(seal.is_ciphertext(head + os.urandom(16 + plain + -(-plain // 65536) * 16)), plain)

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
        (self.tmp / "notes").mkdir()
        for kind in ("", "PQ-"):  # a classic key and a post-quantum one, as age-keygen prints them
            with self.subTest(kind=kind):
                fake = f"AGE-SECRET-KEY-{kind}1" + "Q" * 20
                (self.tmp / "notes" / "todo.bin").write_bytes(b"\x00\x01 " + fake.encode() + b" \x02")
                problems = cli.check_all(self.tmp)
                self.assertTrue(any("notes/todo.bin" in p and "age secret key" in p for p in problems), problems)
                self.assertNotIn(fake, "\n".join(problems))

    def git_checkout(self):
        """A git work tree at self.tmp with an engine file, pushed to a bare origin as main."""
        env = mock.patch.dict(os.environ, {"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"})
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
            with mock.patch.object(cli, "ROOT", self.tmp), mock.patch.object(cli, "owners", return_value=OWNERS):
                return [p for p in cli.check_all(self.tmp) if "human" in p], "\n".join(cli.warn_all(self.tmp))

        rec = self.house / "sealed" / "human.recipients"
        old = rec.read_text()
        add_key(self.house, ["human"], "beta", "spare", keygen(self.tmp / "spare.txt"))
        new = rec.read_text()
        problems, shown = gate()
        self.assertEqual(problems, [])
        self.assertRegex(shown, r"^x/human: beta spare \.\.\.\w{8} was added and cannot open human.age yet: make reseal$")
        rec.write_text(old.replace(self.keys["beta"][1], keygen(self.tmp / "beta2.txt")))
        self.assertRegex(gate()[1], rf"beta primary \.\.\.{self.keys['beta'][1][-8:]} was removed and still opens human.age, beta primary \S+ was added")
        rec.write_text(old + "\n")
        self.assertIn("x/human: a comment in its list changed", gate()[1])
        rec.write_text(new)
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
        add_key(self.house, ["human"], "beta", "spare", keygen(self.tmp / "spare.txt"))
        rel = f"{UNITS}/x/sealed/human.age"
        self.assertTrue(seal.list_from_main(self.tmp, rel, self.tmp / rel))

    def test_a_key_change_in_a_clone_without_the_history_of_main_names_what_is_missing(self):
        self.make()
        seal.seal(self.house, "human", OWNERS)
        git = self.git_checkout()
        git("add", "-A")
        git("commit", "-q", "-m", "sealed")
        add_key(self.house, ["human"], "beta", "spare", keygen(self.tmp / "spare.txt"))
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
        add_key(self.house, ["human"], "alpha", "spare", keygen(new))
        seal.remove_key(self.tmp, self.keys["alpha"][1], OWNERS)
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
            add_key(other, ["human"], who, kind, self.keys[who][1])
        return other

    def policy_with_owners(self, line='owners = ["alpha", "beta"]'):
        (self.tmp / "policy.toml").write_text(f'[repo]\nunits_dir = "{UNITS}"\n\n[keys]\n{line}\n')

    def test_remove_owner_covers_every_unit_and_the_policy(self):
        other = self.second_house()
        (other / "sealed" / "inventory.recipients").write_bytes((other / "sealed" / "human.recipients").read_bytes())
        self.policy_with_owners()
        removed = seal.remove_owner(self.tmp, "beta")
        self.assertEqual(sorted((u, b) for u, b, _, _, _ in removed), [("x", "human"), ("y", "human"), ("y", "inventory")])
        for house in (self.house, other):
            for rec in (house / "sealed").glob("*.recipients"):
                self.assertNotIn(self.keys["beta"][1], rec.read_text())
                self.assertIn(self.keys["alpha"][1], rec.read_text())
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
        without = other / "sealed" / "human.recipients"  # beta has no key here; the line ends are another editor's
        without.write_bytes(f"# alpha primary\r\n{self.keys['alpha'][1]}".encode())
        before = without.read_bytes()
        self.policy_with_owners("owners = ['alpha', \"beta\"]")
        seal.remove_owner(self.tmp, "beta")
        self.assertEqual(cli.owners(self.tmp), ["alpha"])
        self.assertEqual(without.read_bytes(), before)

    def test_remove_owner_changes_nothing_when_the_owners_line_cannot_be_edited(self):
        other = self.second_house()
        before = {p: p.read_bytes() for p in other.parent.glob("*/sealed/*.recipients")}
        for line in ('owners = [\n  "alpha",\n  "beta",\n]', 'owners = ["alpha", "beta"]  # both\n[billing]\nowners = ["beta"]',
                     'owners = ["alpha", "beta" #]\n]'):
            self.policy_with_owners(line)
            with self.subTest(line=line), self.assertRaisesRegex(seal.SealError, "single-line `owners"):
                seal.remove_owner(self.tmp, "beta")
            self.assertEqual(before, {p: p.read_bytes() for p in other.parent.glob("*/sealed/*.recipients")})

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
        add_key(self.house, ["human"], "beta", "recovery", recovery)  # the paper is labelled with its keeper
        self.policy_with_owners()
        self.assertEqual([r[4] for r in seal.remove_owner(self.tmp, "beta")], [self.keys["beta"][1]])
        self.assertIn(recovery, self.recipients_text())

    def test_the_proof_of_a_new_key_fails_when_the_decrypted_challenge_differs(self):
        replies = iter([b"locked", b"not the challenge"])
        with mock.patch.object(seal, "age", side_effect=lambda *a, **k: next(replies)):
            with self.assertRaises(seal.SealError) as caught:
                seal.prove_key(self.keys["alpha"][1], "x")
        self.assertIn("something else", str(caught.exception))

    def test_a_yubikey_from_its_enrolment_to_unlock(self):
        self.policy_with_owners()
        plug_in(self.tmp, "spare")
        args = mock.Mock(unit="x", kind="spare", owner="alpha")
        [asked] = self.run_cli_step(cli.cmd_add_yubikey, args, [""])
        self.assertIn("Plug in only the key to enroll (alpha spare), then press Enter", asked)
        self.assertEqual(self.recipients_text().count("age1yubikey1"), 1)
        self.make()
        seal.seal(self.house, "human", OWNERS)
        seal.lock(self.house, "human")
        self.assertEqual(seal.unlock(self.house, "human", None, OWNERS), ["codes.yml"])
        seal.lock(self.house, "human")
        plug_in(self.tmp, "another")
        with self.assertRaisesRegex(seal.SealError, "no YubiKey with an age key is plugged in"):
            seal.unlock(self.house, "human", None, OWNERS)

    def test_the_plugin_is_asked_only_for_a_key_that_fits_the_list(self):
        old, new = "age1yubikey1q" + "q" * 40, "age1tagpq1q" + "q" * 40
        block = "#    Recipient: {}\nAGE-PLUGIN-YUBIKEY-1QQQ\n"
        #         the list, the plugin's version, whether age knows post-quantum keys, the options, the key it prints or the refusal
        cases = (([], "0.6.0", True, ["--type", "tagpq"], new), ([new], "1.0.0", True, ["--type", "tagpq"], new),
                 ([old], "0.6.0", True, ["--type", "tag"], "age1tag1q" + "q" * 40), ([old], "0.5.1", False, ["--pin-policy", "once"], old),
                 ([], "0.5.1", True, None, "0.5 cannot make a post-quantum key"), ([new], "?", True, None, "version unknown"),
                 ([], "0.6.0", False, None, "age too old"), ([old], "0.6.0", False, None, "age too old"))
        for listed, version, modern, options, outcome in cases:
            made = []

            def fake(cmd, *, _made=made, _version=version, _modern=modern, _printed=outcome, **_):
                if cmd[0] == "age-keygen":
                    return subprocess.CompletedProcess(cmd, not _modern, "", "public key: age1pq1" + "q" * 30 if _modern else "")
                if cmd[1] == "--version":
                    return subprocess.CompletedProcess(cmd, 0, f"{seal.PLUGIN} {_version}\n", "")
                _made.append(cmd)
                return subprocess.CompletedProcess(cmd, 0, block.format(_printed), "")

            with self.subTest(listed=listed, version=version, modern=modern), mock.patch.object(seal, "run_tool", side_effect=fake):
                entries = [("alpha", "primary", key) for key in listed]
                if options:
                    self.assertEqual(seal.new_yubikey("a", entries), (outcome, "AGE-PLUGIN-YUBIKEY-1QQQ"))
                    self.assertEqual(made[0][2:4], options)
                else:
                    with self.assertRaisesRegex(seal.SealError, outcome):
                        seal.new_yubikey("a", entries)
                    self.assertEqual(made, [], "a slot was used")

    def test_what_the_plugin_prints_is_checked(self):
        for status, printed, said in ((1, "", "plugin-yubikey failed"), (0, "", "could not find"),
                                      (0, "# Recipient: age1" + "q" * 40 + "\nAGE-PLUGIN-YUBIKEY-1QQQ\n", "not age1yubikey1")):
            with mock.patch.object(seal, "yubikey_type", return_value=([], "age1yubikey1")), self.assertRaisesRegex(seal.SealError, said), \
                    mock.patch.object(seal, "run_tool", return_value=mock.Mock(returncode=status, stdout=printed)):
                seal.new_yubikey("alpha-primary", [])

    def test_post_quantum_keys_seal_and_open_and_do_not_mix_with_classic_ones(self):
        quantum = ("alpha", "primary", "age1tagpq1" + "q" * 30)
        self.assertIn("age refuses to seal to", "\n".join(seal.check_recipients("human", [quantum, ("offline", "recovery", "age1" + "q" * 30)], [])))
        self.assertEqual(seal.check_recipients("human", [quantum, ("offline", "recovery", "age1pq1" + "q" * 30)], ["alpha"]), [])
        try:
            made = [seal.new_age_key(True) for _ in range(3)]
        except seal.SealError as e:
            self.assertIn("age too old", str(e))
            self.skipTest("this age is older than 1.3.0")
        self.rec_path("human").write_text("".join(f"# {who}\n{key}\n" for who, (_, key) in
                                                  zip(("alpha primary", "beta primary", "offline recovery"), made, strict=True)))
        self.make()
        seal.seal(self.house, "human", OWNERS)
        self.assertEqual(seal.check_bundle(self.house, "human", OWNERS), [])
        for printed, _ in made:
            seal.lock(self.house, "human")
            (self.tmp / "key.txt").write_text(printed)
            self.assertEqual(seal.unlock(self.house, "human", self.tmp / "key.txt", OWNERS), ["codes.yml"])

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

    def test_a_key_that_a_failed_enrolment_left_on_the_yubikey_is_offered_before_a_new_one(self):
        self.policy_with_owners()
        plug_in(self.tmp, "spare")
        args = mock.Mock(unit="x", kind="spare", owner="alpha")

        def slots():
            return len((self.tmp / "spare").read_text().split())

        with mock.patch.object(seal, "prove_key", side_effect=seal.SealError("no touch")), self.assertRaises(seal.SealError):
            self.run_cli_step(cli.cmd_add_yubikey, args, [""])
        self.assertEqual((slots(), self.recipients_text().count("alpha spare")), (1, 0))
        asked = self.run_cli_step(cli.cmd_add_yubikey, args, ["", ""])
        self.assertIn("It already holds a key for alpha spare that no list on this computer has", asked[1])
        self.assertEqual((slots(), self.recipients_text().count("alpha spare")), (1, 1))
        self.assertEqual(len(self.run_cli_step(cli.cmd_add_yubikey, args, [""])), 1)  # the first is in a list now
        with mock.patch.object(seal, "prove_key", side_effect=seal.SealError("no touch")), self.assertRaises(seal.SealError):
            self.run_cli_step(cli.cmd_add_yubikey, args, [""])
        self.run_cli_step(cli.cmd_add_yubikey, args, ["", "new"])
        self.assertEqual((slots(), self.recipients_text().count("alpha spare")), (4, 3))

    def test_only_a_key_like_a_new_one_is_taken_from_the_yubikey(self):
        key = "age1yubikey1q" + "q" * 40
        block = (f"#         Name: alpha-spare\n#   PIN policy: Once   (A PIN)\n# Touch policy: Always (A touch)\n#    Recipient: {key}\n"
                 "AGE-PLUGIN-YUBIKEY-1QQQ\n")
        cases = (("as it is", str, True), ("another name", lambda text: text.replace("alpha-spare", "alpha-spare-2"), False),
                 ("no PIN", lambda text: text.replace("Once ", "Never"), False), ("no touch", lambda text: text.replace("Always", "Cached"), False),
                 ("another sort", lambda text: text.replace("age1yubikey1", "age1tag1"), False))
        for what, change, taken in cases:
            printed = mock.Mock(returncode=0, stdout=change(block))
            with self.subTest(what), mock.patch.object(seal, "yubikey_type", return_value=([], "age1yubikey1")), \
                    mock.patch.object(seal, "run_tool", return_value=printed):
                found = seal.unused_key(self.house, "alpha-spare", [])
                self.assertEqual(found, (key, "AGE-PLUGIN-YUBIKEY-1QQQ") if taken else None)
        rec = self.rec_path("human")
        rec.write_text(rec.read_text() + seal.removed_mark("alpha", "spare", key) + "\n")
        with mock.patch.object(seal, "yubikey_type", return_value=([], "age1yubikey1")), \
                mock.patch.object(seal, "run_tool", return_value=mock.Mock(returncode=0, stdout=block)):
            self.assertIsNone(seal.unused_key(self.house, "alpha-spare", []))

    def test_add_yubikey_writes_only_after_the_key_proved_itself(self):
        self.policy_with_owners()
        key = "age1yubikey1q" + "q" * 40
        args = mock.Mock(unit="x", kind="spare", owner="alpha")
        events = []
        rec = self.house / "sealed" / "human.recipients"
        for patch in (mock.patch.object(seal, "unused_key", return_value=None), mock.patch.object(seal, "new_yubikey", return_value=(key, "x"))):
            patch.start()
            self.addCleanup(patch.stop)
        with mock.patch.object(seal, "prove_key", side_effect=lambda *a: events.append(key in rec.read_text())):
            self.run_cli_step(cli.cmd_add_yubikey, args, [""])
        self.assertEqual(events, [False])
        self.assertIn(key, rec.read_text())
        before = rec.read_text()
        with mock.patch.object(seal, "new_yubikey", return_value=("age1yubikey1q" + "r" * 40, "x")), \
                mock.patch.object(seal, "prove_key", side_effect=seal.SealError("no touch")):
            with self.assertRaises(seal.SealError):
                self.run_cli_step(cli.cmd_add_yubikey, args, [""])
        self.assertEqual(rec.read_text(), before)

    def test_approve_records_nothing_until_yes_and_nothing_when_a_bundle_breaks_the_rules(self):
        self.policy_with_owners()
        good = self.recipients_text()
        self.rec_path().write_text(good)
        args = mock.Mock(unit="x", all=False)
        with self.assertRaises(seal.SealError):
            self.run_cli_step(cli.cmd_approve, args, ["no"])
        self.assertFalse(seal.approved(self.house, "human"))
        self.rec_path().write_text(good.replace("# offline recovery", "# gamma spare"))  # a rule break in the later bundle
        with self.assertRaises(seal.SealError):
            self.run_cli_step(cli.cmd_approve, args, ["yes"])
        self.assertFalse(seal.approved(self.house, "human"), "the human bundle was recorded although the inventory failed")
        self.rec_path().write_text(good)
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
        self.run_cli_step(cli.cmd_approve, mock.Mock(unit="x", all=False), ["yes"])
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
                    [*owners, recovery, ("gamma", "spare", "age1" + "s" * 30)],
                    [*owners, recovery, ("offline", "recovery", "age1" + "t" * 30), ("offline", "recovery", "age1" + "u" * 30)]):
            self.assertTrue(seal.check_recipients("inventory", bad, OWNERS), bad)

    def test_an_empty_owner_list_fails_a_sealed_inventory(self):
        self.policy_with_owners()
        self.with_inventory()
        self.policy_with_owners("owners = []")
        self.assertIn("x/inventory: policy.toml [keys] owners is empty", cli.check_all(self.tmp))

    def test_add_yubikey_and_recovery_key_also_write_an_existing_inventory(self):
        self.policy_with_owners()
        self.with_inventory()
        plug_in(self.tmp, "spare")
        self.run_cli_step(cli.cmd_add_yubikey, mock.Mock(unit="x", kind="spare", owner="alpha"), [""])
        self.assertIn("# alpha spare\nage1yubikey1", self.recipients_text("human"))
        self.assertIn("# alpha spare\nage1yubikey1", self.recipients_text("inventory"))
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
        done = seal.remove_key(self.tmp, primary, OWNERS)
        self.assertEqual([d[0] for d in done], ["x/human", "x/inventory"])
        for name in seal.BUNDLES:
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

    def spare_for(self, owner, bundles=("human",)):
        path = self.tmp / f"{owner}-spare.txt"
        key = keygen(path)
        add_key(self.house, list(bundles), owner, "spare", key)
        return path, key

    def recipients_text(self, name="human"):
        return (self.house / "sealed" / f"{name}.recipients").read_text()

    def test_losing_a_primary_promotes_that_owners_spare_and_the_lost_key_stops_opening_new_data(self):
        _, other = self.spare_for("beta")  # listed first, and never the one promoted for alpha
        spare, spare_key = self.spare_for("alpha")
        self.make()
        seal.seal(self.house, "human", OWNERS)
        seal.lock(self.house, "human")
        removed = seal.remove_key(self.tmp, self.keys["alpha"][1], OWNERS)
        self.assertEqual([(r[0], r[1], r[2]) for r in removed], [("x/human", "alpha", "primary")])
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
            seal.remove_key(self.tmp, self.keys["alpha"][1], OWNERS)
        self.assertIn("add-yubikey", str(caught.exception))
        self.assertEqual(self.recipients_text(), before)

    def test_remove_key_covers_every_bundle_and_refuses_an_unknown_key(self):
        self.rec_path().write_text(self.recipients_text())
        _, key = self.spare_for("alpha", ("human", "inventory"))
        removed = seal.remove_key(self.tmp, key, OWNERS)
        self.assertEqual(sorted(r[0] for r in removed), ["x/human", "x/inventory"])
        self.assertNotIn(key, self.recipients_text("human") + self.recipients_text("inventory"))
        with self.assertRaises(seal.SealError) as caught:
            seal.remove_key(self.tmp, "age1" + "z" * 30, OWNERS)
        self.assertIn("not a recipient", str(caught.exception))
        with self.assertRaisesRegex(seal.SealError, "not an age public key"):
            seal.remove_key(self.tmp, "alpha", OWNERS)
        rec = self.house / "sealed" / "human.recipients"
        rec.write_text(rec.read_text() + f"# beta spare\n{self.keys['beta'][1]}\n")
        with self.assertRaisesRegex(seal.SealError, "more than once"):
            seal.remove_key(self.tmp, self.keys["beta"][1], OWNERS)

    def test_the_recovery_key_is_replaced_with_one_old_and_one_new_during_the_swap(self):
        new = keygen(self.tmp / "offline2.txt")
        with self.assertRaises(seal.SealError) as caught:
            seal.remove_key(self.tmp, self.keys["offline"][1], OWNERS)  # the only recovery key goes only with a replacement
        self.assertIn("only recovery key", str(caught.exception))
        add_key(self.house, ["human"], "offline", "recovery", new)
        self.assertEqual(seal.check_recipients("human", seal.parse_recipients(self.recipients_text()), OWNERS), [])  # old + new: allowed
        warned = seal.bundle_warnings(self.house, "human")  # allowed, but the old paper still opens the bundle: the gate says so
        self.assertEqual(len(warned), 1)
        self.assertIn("two recovery keys", warned[0])
        self.assertEqual(cli.warn_all(self.tmp), warned)  # what `make check` calls
        self.assertIn("remove-key", warned[0])
        third = keygen(self.tmp / "offline3.txt")
        add_key(self.house, ["human"], "offline", "recovery", third)
        self.assertTrue(any("recovery" in p for p in seal.check_recipients("human", seal.parse_recipients(self.recipients_text()), OWNERS)))
        seal.remove_key(self.tmp, third, OWNERS)
        removed = seal.remove_key(self.tmp, self.keys["offline"][1], OWNERS)
        self.assertEqual([r[2] for r in removed], ["recovery"])
        self.assertEqual(seal.check_recipients("human", seal.parse_recipients(self.recipients_text()), OWNERS), [])
        self.assertEqual(seal.bundle_warnings(self.house, "human"), [])
        self.assertIn(new, self.recipients_text())

    def test_remove_key_writes_nothing_when_a_later_bundle_refuses(self):
        self.rec_path().write_text(self.recipients_text())
        _, key = self.spare_for("alpha", ("human", "inventory"))
        before = self.recipients_text("human"), self.recipients_text("inventory")
        real = seal.check_recipients  # the inventory would end with a problem: the human file must not have been rewritten already

        def refuse_inventory(name, entries, owners):
            return ["inventory: boom"] if name == "inventory" and len(entries) == 3 else real(name, entries, owners)

        with mock.patch.object(seal, "check_recipients", side_effect=refuse_inventory):
            with self.assertRaises(seal.SealError):
                seal.remove_key(self.tmp, key, OWNERS)
        self.assertEqual((self.recipients_text("human"), self.recipients_text("inventory")), before)

    def run_cmd_remove_key(self, answer, key):
        asked = []
        with mock.patch.object(cli, "need_person"), mock.patch.object(cli, "ROOT", self.tmp), \
                mock.patch.object(cli, "owners", return_value=OWNERS), \
                mock.patch("builtins.input", side_effect=lambda prompt: asked.append(prompt) or answer), \
                contextlib.redirect_stdout(io.StringIO()) as out:
            cli.cmd_remove_key(mock.Mock(key=key, all=False))
        self.asked = asked[0]
        return out.getvalue()

    def test_the_remove_key_command_asks_for_the_last_eight_characters(self):
        _, key = self.spare_for("alpha")
        with self.assertRaises(seal.SealError):
            self.run_cmd_remove_key("nope", key)
        self.assertIn(key, self.recipients_text())
        shown = self.run_cmd_remove_key(key[-8:], key)
        self.assertIn(f"alpha spare {key[:12]}...{key[-8:]}  fingerprint {seal.fingerprint(key)} from x/human?", self.asked)
        self.assertIn("REMOVED x/human: alpha spare", shown)
        self.assertIn("make reseal", shown)
        self.assertNotIn(key, self.recipients_text())

    def test_the_key_commands_refuse_bad_input_before_any_tool_runs_and_change_nothing(self):
        steps = (
            (cli.cmd_add_yubikey, {"owner": "alpha", "kind": "backup"}, [], "a primary or a spare"),
            (cli.cmd_add_yubikey, {"owner": "nobody", "kind": "spare"}, [], "unknown owner"),
            (cli.cmd_remove_owner, {"name": "nobody"}, [], "is not an owner"),
            (cli.cmd_remove_owner, {"name": "alpha"}, ["alph"], "not confirmed"),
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
                    self.run_cli_step(cli.cmd_recovery_key, types.SimpleNamespace(unit="x"), [])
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
        seal.prove_key(self.keys["alpha"][1], self.keys["alpha"][0].read_text())
        with self.assertRaises(seal.SealError) as caught:
            seal.prove_key(self.keys["alpha"][1], self.keys["beta"][0].read_text())  # the identity is another key's
        self.assertIn("nothing was added", str(caught.exception))

    def test_a_key_that_decrypts_to_something_else_is_refused_by_the_comparison(self):
        """age itself passes here (it decrypts without error), so only the comparison with the challenge can refuse."""
        def fake_age(args, data, **kwargs):
            return b"ciphertext" if "-r" in args else b"another message"

        with mock.patch.object(seal, "age", side_effect=fake_age), self.assertRaises(seal.SealError) as caught:
            seal.prove_key("age1" + "q" * 30, "x")
        self.assertIn("returned something else", str(caught.exception))
        seen = []

        def honest_age(args, data, **kwargs):
            if "-r" in args:
                seen.append(data)
                return b"locked"
            return seen[0]

        with mock.patch.object(seal, "age", side_effect=honest_age):
            seal.prove_key("age1" + "q" * 30, "x")  # the same message back: accepted


def plug_in(tmp, name):
    """Plug in the stand-in YubiKey of that name, with the keys it was given before. The caller puts os.environ back."""
    tools = tmp / "bin"
    if not tools.exists():
        tools.mkdir()
        (tools / seal.PLUGIN).write_text(FAKE_PLUGIN.format(python=sys.executable))
        (tools / seal.PLUGIN).chmod(0o755)
        os.environ["PATH"] = f"{tools}{os.pathsep}{os.environ['PATH']}"
    os.environ["FAKE_YUBIKEY"] = str(tmp / name)


class OneSetOfKeys(unittest.TestCase):
    """The owners' keys in several units and projects, through the key commands, with stand-in YubiKeys."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp()).resolve()
        self.addCleanup(shutil.rmtree, self.tmp)
        for patch in (mock.patch.dict(os.environ), mock.patch.object(cli, "need_person"), mock.patch.object(seal, "exclude_from_backup"),
                      mock.patch.object(seal, "agents_running", return_value=[])):
            patch.start()
            self.addCleanup(patch.stop)
        os.environ.pop("CLAUDECODE", None)
        self.one, self.two = (self.project(name, "alpha", "beta") for name in ("one", "two"))
        self.first = self.unit(self.one, "first")
        self.paper = keygen(self.tmp / "paper.txt")  # a classic key, so that the list fits any age and the stand-in plugin

    def project(self, name, *owners):
        root = self.tmp / name
        root.mkdir()
        (root / "policy.toml").write_text(f'[repo]\nunits_dir = "{UNITS}"\n\n[keys]\nowners = [{", ".join(repr(o) for o in owners)}]\n')
        return root

    def unit(self, root, name):
        (root / UNITS / name / "sealed").mkdir(parents=True)
        return root / UNITS / name

    def step(self, func, unit, *answers, **args):
        """What a key command prints for a person who gives these answers, and its refusal."""
        root, left, real = unit.parents[1], list(answers), cli.owners

        os.environ[seal.CONFIG_ENV] = str(self.tmp / "config" / root.name)  # as ~/.config/<project>
        with mock.patch.object(cli, "ROOT", root), mock.patch.object(cli, "owners", lambda at=root: real(at)), \
                mock.patch("builtins.input", lambda _: left.pop(0)), contextlib.redirect_stdout(io.StringIO()) as out:
            try:
                func(types.SimpleNamespace(**{'unit': unit.name, 'all': False, **args}))
            except seal.SealError as e:
                print(f"refused: {e}")
        return out.getvalue()

    def enroll(self, unit, owner, kind="primary"):
        plug_in(self.tmp, f"{owner}-{kind}")
        return self.step(cli.cmd_add_yubikey, unit, "", owner=owner, kind=kind)

    def take(self, unit, source, paper="same"):
        return self.step(cli.cmd_add_keys, unit, source=str(source), paper=paper)

    def listed(self, unit):
        return [(owner, kind) for owner, kind, _ in cli.human_keys(unit)]

    def round_trip(self, unit, text):
        """Approve, open what is there, write, seal, lock, open again: with the YubiKey that is plugged in."""
        folder, said = unit / "unlocked" / "human", [self.step(cli.cmd_approve, unit, "yes")]
        if (unit / "sealed" / "human.age").exists():
            said.append(self.step(cli.cmd_unlock, unit, bundle="human"))
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "a.txt").write_text(text)
        for func, args in ((cli.cmd_seal, {"force": False}), (cli.cmd_lock, {"discard": False}), (cli.cmd_unlock, {})):
            said.append(self.step(func, unit, bundle="human", **args))
        self.assertEqual((folder / "a.txt").read_text(), text)
        said.append(self.step(cli.cmd_lock, unit, bundle="human", discard=False))
        self.assertNotIn("refused", "".join(said))
        return said

    def first_unit(self):
        add_key(self.first, ["human"], "offline", "recovery", self.paper)
        return [self.enroll(self.first, "alpha"), self.enroll(self.first, "alpha", "spare"), self.enroll(self.first, "beta")]

    def test_a_first_setup_says_what_is_missing_until_the_list_is_whole(self):
        self.assertIn("no keys to approve yet: make add-yubikey", self.step(cli.cmd_approve, self.first))
        told = self.first_unit()
        for said in told[:2]:
            self.assertIn("not complete, so do not approve or commit it yet. human: no primary key for beta (make add-yubikey OWNER=beta", said)
            self.assertNotIn("Next: make approve", said)
        self.assertIn("Next: make approve, put the files into first/unlocked/human/", told[2])
        self.assertIn("Compare the fingerprint", self.round_trip(self.first, "one")[0])
        self.assertIn("make reseal, which shows them for approval", self.enroll(self.first, "beta", "spare"))

    def test_approve_names_what_is_missing_before_it_asks(self):
        add_key(self.first, ["human"], "offline", "recovery", self.paper)
        self.assertIn("refused: human: no primary key for alpha (make add-yubikey OWNER=alpha", self.step(cli.cmd_approve, self.first))

    def test_a_printed_step_works_when_it_is_typed(self):
        """It names the unit where there are several, and the bundle unless it is human, which `make` takes by itself."""
        self.first_unit()
        self.assertNotIn("UNIT=", self.step(cli.cmd_add_inventory, self.first) + self.step(cli.cmd_seal, self.first, bundle="human", force=False))
        self.unit(self.one, "second")
        steps = ((cli.cmd_add_yubikey, {"owner": "beta", "kind": "spare"}, "Next: make approve UNIT=first"),
                 (cli.cmd_seal, {"bundle": "human", "force": False}, "make unlock UNIT=first, or"),
                 (cli.cmd_seal, {"bundle": "inventory", "force": False}, "make unlock UNIT=first B=inventory, or"))
        plug_in(self.tmp, "beta-spare")
        for step, args, said in steps:
            with self.subTest(said=said):
                self.assertRegex(self.step(step, self.first, "", **args), said)
        (self.first / "sealed" / "inventory.age").write_bytes(seal.MAGIC + b"/v1\n")
        with mock.patch.object(cli, "owners", return_value=["alpha", "beta"]):
            self.assertIn("re-seal: make seal UNIT=first B=inventory", "\n".join(cli.check_all(self.one)))
        self.assertIn("make add-yubikey UNIT=second, or make add-keys UNIT=second", self.step(cli.cmd_approve, self.one / UNITS / "second"))

    def test_the_keys_of_one_unit_serve_the_next_unit(self):
        self.first_unit()
        second = self.unit(self.one, "second")
        with mock.patch.object(seal, "prove_key", side_effect=seal.SealError("no touch")):
            self.assertIn("refused: no touch", self.take(second, "first"))
        plug_in(self.tmp, "nobodys")
        self.assertIn("no YubiKey with an age key", self.take(second, "first"))
        self.assertEqual(self.listed(second), [])
        plug_in(self.tmp, "alpha-spare")
        self.assertIn("Next: make approve", self.take(second, "first"))
        self.assertEqual(self.listed(second), self.listed(self.first))
        self.assertIn("no key of alpha, beta that is not in this list already", self.take(second, "first"))
        (second / "unlocked" / "human").mkdir(parents=True)
        self.assertIn("not approved on this computer", self.step(cli.cmd_seal, second, bundle="human", force=False))
        self.round_trip(second, "two")

    def test_another_project_takes_its_own_owners_keys_and_the_paper_if_wanted(self):
        self.first_unit()
        self.step(cli.cmd_approve, self.first, "yes")
        plug_in(self.tmp, "alpha-primary")
        whole = self.unit(self.two, "a")
        self.assertIn("Next: make approve", self.take(whole, self.one))
        approval = self.round_trip(whole, "two")[0]
        self.assertEqual(approval.count(f"(approved here before, for {self.first}/human)"), 3)
        self.assertRegex(approval, r"ADDED   offline recovery .*[0-9a-f]\n")  # a paper is nobody's by name
        self.assertIn("Compare the fingerprint", approval)
        alone = self.unit(self.project("three", "alpha"), "a")
        self.assertIn("one recovery key is required (make recovery-key", self.take(alone, self.first, paper="own"))
        self.assertEqual(self.listed(alone), [("alpha", "primary"), ("alpha", "spare")])
        self.assertIn("Next: make approve", self.take(alone, self.one))  # the paper after all
        self.assertEqual(self.listed(alone)[2:], [("offline", "recovery")])
        self.assertIn("name this project's owners there first", self.take(self.unit(self.project("four"), "a"), self.one))

    def test_a_key_under_another_owners_name_is_not_marked_as_compared(self):
        self.first_unit()
        self.step(cli.cmd_approve, self.first, "yes")
        plug_in(self.tmp, "alpha-primary")
        second = self.unit(self.one, "second")
        self.take(second, "first")
        rec = second / "sealed" / "human.recipients"
        rec.write_text(rec.read_text().replace("# alpha spare", "# beta spare"))
        shown = self.step(cli.cmd_approve, second, "no")
        self.assertEqual(shown.count("(approved here before"), 2)
        self.assertIn("Compare the fingerprint", shown)

    def test_only_a_list_of_the_same_owners_marks_a_key_as_compared(self):
        """Another project's alpha may be somebody else."""
        self.first_unit()
        self.step(cli.cmd_approve, self.first, "yes")
        plug_in(self.tmp, "alpha-primary")
        alone = self.unit(self.project("three", "alpha"), "a")
        self.take(alone, self.one)
        shown = self.step(cli.cmd_approve, alone, "yes")
        self.assertNotIn("(approved here before", shown)
        self.assertIn("Compare the fingerprint", shown)
        same = self.unit(self.project("four", "alpha"), "a")
        self.take(same, self.one)
        self.assertEqual(self.step(cli.cmd_approve, same, "no").count(f"(approved here before, for {alone}/human)"), 2)

    def test_a_source_that_is_not_one_list_or_does_not_fit_is_refused(self):
        self.first_unit()
        second = self.unit(self.one, "second")
        new = self.unit(self.two, "a")
        for source in ("", "nowhere", str(self.two)):
            with self.subTest(source=source):
                self.assertIn("FROM= is a", self.take(new, source))
        (second / "sealed" / "human.recipients").write_text(f"# alpha primary\nage1tagpq1{'q' * 60}\n")
        self.assertIn(f"differ; name one: FROM={self.first}", self.take(new, self.one))
        self.assertIn("age refuses to seal to; nothing added", self.take(second, "first"))
        self.assertEqual((self.listed(new), self.listed(second)), ([], [("alpha", "primary")]))

    def test_a_lost_key_does_not_come_back_from_a_list_that_still_has_it(self):
        self.first_unit()
        other, third = self.unit(self.two, "a"), self.unit(self.two, "b")
        plug_in(self.tmp, "beta-primary")
        self.take(other, self.one)
        for unit in (self.first, other):
            self.step(cli.cmd_approve, unit, "yes")
        lost = cli.human_keys(self.first)[1][2]
        self.step(cli.cmd_remove_key, self.first, lost[-8:], key=lost[-8:])
        self.assertIn(f"# removed alpha primary {seal.fingerprint(lost)}", (self.first / "sealed" / "human.recipients").read_text())
        for unit in (self.first, third):
            before = self.listed(unit)
            said = self.take(unit, other)
            self.assertIn(f"alpha primary age1yubikey1...{lost[-8:]}", said)
            self.assertIn(f"was removed from {self.first}/human as lost or retired", said)
            self.assertEqual(self.listed(unit), before)
        rec = self.first / "sealed" / "human.recipients"  # by hand, or in a pull request
        rec.write_text(rec.read_text() + f"# alpha spare\n{lost}\n")
        shown = self.step(cli.cmd_approve, self.first, "no")
        self.assertIn(f"WARNING: removed before from {self.first}/human as lost or retired", shown)
        self.assertIn("Compare the fingerprint", shown)

    def test_a_new_paper_reaches_the_other_lists_while_the_old_one_is_replaced(self):
        self.first_unit()
        plug_in(self.tmp, "beta-primary")
        other = self.unit(self.two, "a")
        self.take(other, self.one)
        for unit in (self.first, other):
            self.step(cli.cmd_approve, unit, "yes")
        new = keygen(self.tmp / "paper2.txt")
        add_key(self.first, ["human"], "offline", "recovery", new)
        self.assertIn("Next: make approve", self.take(other, self.one))  # both papers are in use
        self.step(cli.cmd_remove_key, self.first, self.paper[-8:], key=self.paper[-8:])
        self.step(cli.cmd_remove_key, other, self.paper[-8:], key=self.paper[-8:])
        self.assertEqual([key for _, kind, key in cli.human_keys(other) if kind == "recovery"], [new])

    def reseal(self, *answers):
        return self.step(lambda _: cli.cmd_reseal(types.SimpleNamespace(unit=None, all=False)), self.first, *answers)

    def two_units_after_a_key_change(self):
        """Two sealed and locked units, the first with an inventory, after an owner's only YubiKey was replaced in both. The old one is in."""
        add_key(self.first, ["human"], "offline", "recovery", self.paper)
        for owner in ("alpha", "beta"):
            self.enroll(self.first, owner)
        self.step(cli.cmd_add_inventory, self.first)
        second = self.unit(self.one, "second")
        self.take(second, "first")
        for unit, name in ((self.first, "human"), (self.first, "inventory"), (second, "human")):
            self.step(cli.cmd_approve, unit, "yes")
            (unit / "unlocked" / name).mkdir(parents=True)
            (unit / "unlocked" / name / "a.txt").write_text(f"{unit.name} {name}")
            seal.seal(unit, name, ["alpha", "beta"])
            seal.lock(unit, name)
        old = cli.human_keys(self.first)[1][2]
        self.enroll(self.first, "alpha", "spare")
        self.take(second, "first")
        self.step(cli.cmd_remove_key, self.first, old[-8:], key=old[-8:])
        plug_in(self.tmp, "alpha-primary")
        return second

    def assert_opens(self, unit, name, yubikey, opens=True):
        plug_in(self.tmp, yubikey)
        said = self.step(cli.cmd_unlock, unit, bundle=name)
        self.assertEqual("unlocked 1 files" in said, opens, said)
        if opens:
            self.assertEqual((unit / "unlocked" / name / "a.txt").read_text(), f"{unit.name} {name}")
            self.step(cli.cmd_lock, unit, bundle=name, discard=False)

    def test_reseal_seals_every_bundle_of_a_changed_list_again_without_plain_text_on_the_disk(self):
        second = self.two_units_after_a_key_change()
        bundles = [(self.first, "human"), (self.first, "inventory"), (second, "human")]
        sealed = {seal.paths(*bundle)[0]: seal.paths(*bundle)[0].read_bytes() for bundle in bundles}
        self.assertIn("refused: not approved", self.reseal("no"))
        self.assertEqual({path: path.read_bytes() for path in sealed}, sealed)
        written = []
        with mock.patch.object(seal, "_stage", side_effect=lambda path, data, real=seal._stage: written.append(data) or real(path, data)), \
                mock.patch.object(seal, "write_tree", side_effect=AssertionError("plain text on the disk")):
            said = self.reseal("yes", "yes")  # each unit's list once: the keys are new to this computer
        for unit, name in bundles:
            self.assertIn(f"{unit.name}/{name}: sealed again, to offline recovery, beta primary, alpha primary", said)
            self.assertFalse((unit / "unlocked" / name).exists())
            self.assertFalse(seal.paths(unit, name)[3].exists())
            self.assertFalse(any(f"{unit.name} {name}".encode() in data for data in written))
        self.assertIn("ommit", said)
        self.assertEqual(cli.check_all(self.one), [])
        self.assertEqual(cli.warn_all(self.one), [])
        for unit, name in bundles:
            self.assert_opens(unit, name, "alpha-spare")
            self.assert_opens(unit, name, "alpha-primary", opens=False)
        self.assertIn("nothing to do", self.reseal())

    def test_a_reseal_that_was_cut_short_is_finished_by_the_next_one(self):
        second = self.two_units_after_a_key_change()
        real = seal.atomic_write
        for target in (".human.sealing", "human.age", "human.sealed-to"):
            def killed(path, *args, _target=target):
                if Path(path).name == _target and Path(path).parents[1] == second:
                    raise RuntimeError("killed")
                return real(path, *args)

            with self.subTest(target=target):
                with mock.patch.object(seal, "atomic_write", killed), self.assertRaises(RuntimeError):
                    self.reseal("yes", "yes")
                said = "\n".join(cli.check_all(self.one) + cli.warn_all(self.one))
                self.assertIn("make reseal", said)
                self.assertNotIn("FORCE", said)
        plug_in(self.tmp, "alpha-spare")  # what was written opens with the new key
        self.assertIn("second/human: sealed again", self.reseal())
        self.assertFalse(seal.sealing_marker(second, "human").exists())
        self.assertEqual(cli.check_all(self.one) + cli.warn_all(self.one), [])
        self.assert_opens(second, "human", "alpha-spare")

    def test_reseal_leaves_edits_alone_and_keeps_a_working_copy_without_any_in_step(self):
        second = self.two_units_after_a_key_change()
        for unit in (self.first, second):
            self.step(cli.cmd_approve, unit, "yes")
        self.step(cli.cmd_unlock, second, bundle="human")
        note = second / "unlocked" / "human" / "a.txt"
        note.write_text("an edit")
        before = seal.paths(second, "human")[0].read_bytes()
        self.assertIn("second/human: human has changes that are not sealed: make seal UNIT=second", self.reseal())
        self.assertEqual((note.read_text(), seal.paths(second, "human")[0].read_bytes()), ("an edit", before))
        note.write_text("second human")
        self.assertIn("second/human: sealed again", self.reseal())
        self.assertEqual(self.step(cli.cmd_lock, second, bundle="human", discard=False), "locked\n")
        self.assert_opens(second, "human", "alpha-spare")

    def test_reseal_refuses_what_unlock_and_seal_refuse(self):
        self.two_units_after_a_key_change()
        with mock.patch.object(seal, "agents_running", return_value=["claude"]):
            self.assertIn("agent programs run", self.reseal())  # before the first question, for which this test has no answer
        owners = ["alpha", "beta"]
        before = seal.paths(self.first, "human")[0].read_bytes()
        with self.assertRaisesRegex(seal.SealError, "was not approved on this computer"):
            seal.reseal(self.first, "human", None, owners)
        self.step(cli.cmd_approve, self.first, "yes")
        refusals = (("agents_running", {"return_value": ["claude"]}, "agent programs run"),
                    ("refuse_unmerged", {"side_effect": seal.SealError("unmerged")}, "unmerged"),
                    ("refuse_unreviewed_engine", {"side_effect": seal.SealError("the engine")}, "the engine"),
                    ("refuse_oversized", {"side_effect": seal.SealError("too large")}, "too large"))
        for name, does, said in refusals:
            with self.subTest(refuses=name), mock.patch.object(seal, name, **does), self.assertRaisesRegex(seal.SealError, said):
                seal.reseal(self.first, "human", None, owners)
        with mock.patch.dict(os.environ, {"CLAUDECODE": "1"}), self.assertRaisesRegex(seal.SealError, "agent session"):
            seal.reseal(self.first, "human", None, owners)
        with mock.patch.object(cli, "need_person", side_effect=seal.SealError("for a person")):
            self.assertIn("refused: for a person", self.reseal())
        self.assertEqual(seal.paths(self.first, "human")[0].read_bytes(), before)
        self.assertFalse(seal.sealing_marker(self.first, "human").exists())

    def test_a_key_is_removed_from_every_unit_at_once_or_from_none(self):
        self.first_unit()
        second, other, third = self.unit(self.one, "second"), self.unit(self.two, "a"), self.unit(self.two, "b")
        plug_in(self.tmp, "beta-primary")
        for unit, source in ((second, "first"), (other, self.first), (third, self.first)):
            self.take(unit, source)
        for unit in (self.first, other):  # third holds the key too, and was never approved here
            self.step(cli.cmd_approve, unit, "yes")
        lost, spare = (key for owner, _, key in cli.human_keys(self.first) if owner == "alpha")
        rec = second / "sealed" / "human.recipients"
        whole = rec.read_text()
        rec.write_text(whole.replace(f"# alpha spare\n{spare}\n", ""))
        before = self.listed(self.first)
        said = self.step(cli.cmd_remove_key, self.first, lost[-8:], key=lost[-8:])
        self.assertIn("second/human: alpha has no other key in this list: add one first (make add-yubikey UNIT=second OWNER=alpha", said)
        self.assertEqual(self.listed(self.first), before)
        rec.write_text(whole)
        said = self.step(cli.cmd_remove_key, self.first, lost[-8:], key=lost[-8:])
        for unit in (self.first, second):
            self.assertIn(f"REMOVED {unit.name}/human: alpha primary", said)
            self.assertNotIn(lost, [key for *_, key in cli.human_keys(unit)])
            self.assertIn(f"\n  cd {self.two} && make remove-key KEY={lost[-8:]} && make reseal\n", said)  # the spare is there already

    def test_a_key_that_a_list_of_the_checkout_marks_as_removed_is_not_sealed_to(self):
        self.first_unit()
        plug_in(self.tmp, "beta-primary")
        second = self.unit(self.one, "second")
        self.take(second, "first")
        lost = cli.human_keys(self.first)[1][2]
        rec = second / "sealed" / "human.recipients"
        old = rec.read_text()
        self.step(cli.cmd_remove_key, self.first, lost[-8:], key=lost[-8:])
        rec.write_text(old)  # a merge that brings the key back into one of the lists
        (second / "unlocked" / "human").mkdir(parents=True)
        self.step(cli.cmd_approve, second, "yes")
        said = f"alpha primary {lost[:12]}...{lost[-8:]}  fingerprint {seal.fingerprint(lost)} was removed from first/human as lost or retired"
        self.assertIn(said, self.step(cli.cmd_seal, second, bundle="human", force=False))
        self.assertIn(f"second/human: {said}: make remove-key KEY={lost[-8:]}", "\n".join(cli.check_all(self.one)))
        self.step(cli.cmd_remove_key, second, lost[-8:], key=lost[-8:])
        self.assertNotIn("was removed from", "\n".join(cli.check_all(self.one)))
        self.assertIn(f"was removed from {self.first}/human", self.take(self.unit(self.one, "third"), self.project_with(old)))

    def test_what_remove_key_prints_for_another_project_works_as_it_is_typed(self):
        """add-keys only for a list that lacks what replaces the key, and a checkout may lie in a folder with a space."""
        add_key(self.first, ["human"], "offline", "recovery", self.paper)
        for owner in ("alpha", "beta"):
            self.enroll(self.first, owner)
        spaced = self.project("my papers", "alpha", "beta")
        a, b, clone = self.unit(spaced, "a"), self.unit(spaced, "b"), self.unit(self.project("clone", "alpha", "beta"), "first")
        for unit in (a, b, clone):
            self.take(unit, self.first)
            self.step(cli.cmd_approve, unit, "yes")
        for root in (self.one, clone.parents[1]):
            for command in (("init", "-q"), ("remote", "add", "origin", "https://example.invalid/one.git")):
                subprocess.run(["git", "-C", str(root), *command], check=True, env=GIT_ENV)
        lost = cli.human_keys(self.first)[1][2]
        self.enroll(self.first, "alpha", "spare")
        self.take(a, self.first)
        said = self.step(cli.cmd_remove_key, self.first, lost[-8:], key=lost[-8:])
        self.assertIn(f"\n  cd '{spaced}' && make add-keys UNIT=b FROM={self.first} && make remove-key KEY={lost[-8:]} && make reseal\n", said)
        self.assertNotIn(f"cd {clone.parents[1]}", said)
        self.assertIn("git pull", said)

    def test_approve_without_a_unit_covers_each_that_waits(self):
        self.first_unit()
        second, third = self.unit(self.one, "second"), self.unit(self.one, "third")
        plug_in(self.tmp, "alpha-spare")
        for unit in (second, third):
            self.take(unit, "first")
        self.step(cli.cmd_approve, second, "yes")
        whole = types.SimpleNamespace(unit=None, all=False)
        said = self.step(lambda _: cli.cmd_approve(whole), self.first, "yes", "yes")
        self.assertEqual(re.findall(r"^\w+ (\w+):$", said, re.M), ["first", "third"])
        self.assertIn("nothing to approve", self.step(lambda _: cli.cmd_approve(whole), self.first))

    def type_for_all(self, *command, answers):
        """Type a key command in the project one, with ALL=1. `answers`: those for each step, the ones in other checkouts included.
        Returns the steps that ran after it and what was said."""
        steps, said, left = [], [], list(answers)

        def run(root, *args):
            steps.append(f"{root.name}: {' '.join(args)}")
            config, status = os.environ.get(seal.CONFIG_ENV, ""), []
            said.append(self.step(lambda _: status.append(cli.main(list(args))), next((root / UNITS).iterdir()), *left.pop(0)))
            os.environ[seal.CONFIG_ENV] = config
            return status[0] == 0

        with mock.patch.object(cli, "run_in", run), contextlib.redirect_stderr(io.StringIO()) as refused:
            run(self.one, *command, "--all")
        self.assertEqual(left, [])
        return steps[1:], "".join(said) + refused.getvalue()

    def three_projects(self):
        """The same keys in three projects, the third with two units, each approved, sealed and locked."""
        self.first_unit()
        three, units = self.project("three", "alpha", "beta"), [self.first, self.unit(self.two, "a")]
        units += [self.unit(three, "b"), self.unit(three, "c")]
        plug_in(self.tmp, "beta-primary")
        for root in {unit.parents[1] for unit in units}:
            (root / "tools" / "foundation").mkdir(parents=True)
            (root / "tools" / "foundation" / "launch.py").touch()
        for unit in units:
            if unit != self.first:
                self.take(unit, self.first)
            self.round_trip(unit, unit.name)
        return units

    def test_a_lost_key_leaves_every_project_with_one_command(self):
        units = self.three_projects()
        lost, spare = (key for owner, _, key in cli.human_keys(self.first) if owner == "alpha")
        c = units[3] / "sealed" / "human.recipients"
        c.write_text(c.read_text().replace(f"# alpha spare\n{spare}\n", ""))  # one list never got the spare
        end = lost[-8:]
        plug_in(self.tmp, "alpha-spare")
        steps, said = self.type_for_all("remove-key", end, answers=[[end], ["yes"], [], [end], ["yes", "yes"], [end], ["yes"]])
        self.assertEqual(steps, ["one: reseal", f"three: --unit c add-keys {self.first}", f"three: remove-key {lost}", "three: reseal",
                                 f"two: remove-key {lost}", "two: reseal"], said)

    def test_a_new_spare_reaches_every_list_of_the_same_owners(self):
        units = self.three_projects()
        self.enroll(self.first, "beta", "spare")
        stranger = self.unit(self.project("theirs", "alpha"), "x")
        self.take(stranger, self.first)
        self.step(cli.cmd_approve, stranger, "yes")
        steps, said = self.type_for_all("add-keys", str(self.first), answers=[["yes"], [], [], []])
        self.assertEqual(steps, [f"{name}: --unit {unit} add-keys {self.first} --paper same" for name, unit in (("three", "b"), ("three", "c"), ("two", "a"))], said)
        self.assertEqual([len(self.listed(unit)) for unit in units], [5] * 4)
        add_key(self.first, ["human"], "offline", "recovery", keygen(self.tmp / "paper2.txt"))  # a paper that replaces the one they share
        own = units[1] / "sealed" / "human.recipients"
        own.write_text(own.read_text().replace(self.paper, keygen(self.tmp / "paper3.txt")))
        self.assertEqual(self.type_for_all("add-keys", str(self.first), "--paper", "own", answers=[[]])[0], [])
        self.assertEqual([step[:15] for step in self.type_for_all("add-keys", str(self.first), answers=[["yes"], [], []])[0]],
                         ["three: --unit b", "three: --unit c"])
        self.assertEqual([len(self.listed(unit)) for unit in units], [6, 5, 6, 6])
        plug_in(self.tmp, "alpha-primary")
        steps, said = self.type_for_all("approve", answers=[["yes"], ["yes", "yes"], ["no"]])
        self.assertEqual(steps, ["three: approve", "two: approve"])
        self.assertIn(f"not finished: {self.two}", said)
        plug_in(self.tmp, "beta-primary")
        steps, said = self.type_for_all("reseal", answers=[[], [], ["yes"]])
        self.assertEqual(steps, ["three: reseal", "two: reseal"], said)
        for unit in units:
            self.assertFalse(seal.reseal_pending(unit, "human"), unit)

    def test_a_step_in_another_checkout_runs_the_engine_there(self):
        other = self.tmp / "other"
        (other / "tools" / "foundation").mkdir(parents=True)
        (other / "tools" / "foundation" / "launch.py").write_text("import os, sys\nsys.exit(sys.argv[1:] + [os.getcwd()] != "
                                                                  f"['tools.foundation', 'approve', {str(other)!r}])\n")
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertTrue(cli.run_in(other, "approve"))
            self.assertFalse(cli.run_in(other, "reseal"))
        self.assertIn(f"{other}: approve", out.getvalue())

    def project_with(self, listed):
        unit = self.unit(self.project("elsewhere", "alpha", "beta"), "a")
        (unit / "sealed" / "human.recipients").write_text(listed)
        return unit

    def test_a_lost_key_is_replaced_in_every_list_with_one_enrolment(self):
        self.first_unit()
        plug_in(self.tmp, "alpha-spare")
        other = self.unit(self.two, "a")
        self.take(other, self.one)
        self.round_trip(self.first, "one")
        self.round_trip(other, "two")
        lost = cli.human_keys(self.first)[1][2]
        self.assertIn("KEY= is a key of this project or its last 8 characters: \n  offline recovery", self.step(cli.cmd_remove_key, self.first, key=""))
        said = self.step(cli.cmd_remove_key, self.first, lost[-8:], key=lost[-8:])
        self.assertIn("promoted alpha's spare", said)
        self.assertIn(f"\n  cd {self.two} && make remove-key KEY={lost[-8:]} && make reseal\n", said)
        self.assertNotIn(f"cd {self.one}", said)
        approval = self.step(cli.cmd_approve, self.first, "no")  # the new primary was compared when it was the spare
        self.assertIn("(was alpha spare)", approval)
        self.assertNotIn("Compare the fingerprint", approval)
        self.enroll(self.first, "alpha", "spare")  # in another slot of the YubiKey that is now the primary
        self.round_trip(self.first, "one again")
        self.assertIn("make reseal, which shows", self.take(other, self.one))
        self.assertNotIn("same key is still", self.step(cli.cmd_remove_key, other, lost[-8:], key=lost))
        self.assertEqual(sorted(self.listed(other)), sorted(self.listed(self.first)))
        self.round_trip(other, "two again")
        plug_in(self.tmp, "alpha-primary")
        self.assertIn("opens with offline recovery, alpha primary, beta primary, alpha spare", self.step(cli.cmd_unlock, other, bundle="human"))

    def test_the_old_yubikey_opens_the_data_until_the_new_seal(self):
        """An owner with one YubiKey enrolls its successor and removes it, with the old one still in hand."""
        add_key(self.first, ["human"], "offline", "recovery", self.paper)
        self.enroll(self.first, "alpha")
        self.enroll(self.first, "beta")
        self.round_trip(self.first, "one")
        old = cli.human_keys(self.first)[1][2]
        self.enroll(self.first, "alpha", "spare")
        self.step(cli.cmd_remove_key, self.first, old[-8:], key=old[-8:])
        self.step(cli.cmd_approve, self.first, "yes")
        self.assertIn("was sealed before the last change of its list, so it opens with a key of the list before",
                      self.step(cli.cmd_unlock, self.first, bundle="human"))
        plug_in(self.tmp, "alpha-primary")
        with (self.tmp / "alpha-primary").open("a") as held:
            held.write("\nmade-for-something-else")  # age asks the plugin about each key of the YubiKey
        self.assertIn("unlocked 1 files", self.step(cli.cmd_unlock, self.first, bundle="human"))
        self.assertEqual(self.step(cli.cmd_seal, self.first, bundle="human", force=False), "sealed\n")
        self.step(cli.cmd_lock, self.first, bundle="human", discard=False)
        self.assertIn("refused: age failed", self.step(cli.cmd_unlock, self.first, bundle="human"))
        plug_in(self.tmp, "alpha-spare")
        self.assertIn("unlocked 1 files", self.step(cli.cmd_unlock, self.first, bundle="human"))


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

    def test_human_needs_every_owner_and_one_recovery(self):
        e = [("alpha", "primary", "age1" + "a" * 30)]
        problems = seal.check_recipients("human", e, OWNERS)
        self.assertTrue(any("beta" in p for p in problems) and any("recovery" in p for p in problems))
        self.assertIn("human: a recipient is listed twice", seal.check_recipients("human", e * 2, OWNERS))

    def test_recipients_parsing_rejects_junk(self):
        key, removed = "age1" + "a" * 30, seal.removed_mark("beta", "spare", "age1" + "b" * 30)
        listed = f"# alpha primary\n{key}\n{removed}\n"
        self.assertEqual(seal.parse_recipients(listed), [("alpha", "primary", key)])
        for text in (f"{key}\n", "# alpha primary\nnot-a-key\n", f"# alpha odd\n{key}\n", f"# the safe is in the closet\n{listed}",
                     f"{listed}# the safe is in the closet\n", f"# the primary\n{listed}", f"{listed}# alpha primary\n", f"{removed} in the closet\n"):
            with self.subTest(text=text), self.assertRaisesRegex(seal.SealError, r"recipients line \d: ") as caught:
                seal.parse_recipients(text)
            self.assertNotIn("closet", str(caught.exception))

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
        cli_js = "/opt/homebrew/lib/node_modules/@anthropic-ai/claude-code/cli.js"
        listing = "\n".join([
            "    1 /sbin/launchd", "   20 /usr/bin/vim notes.md", "  300 /bin/zsh -l", f" 4000 node {cli_js} --resume",
            "50000 /usr/local/bin/node /Users/x/.npm/_npx/1/node_modules/.bin/codex exec",
            "60000 /Users/x/.local/bin/agy chat", "70000 npm exec gemini", "80000 /Users/x/bin/claude -p 'what it was asked'"])
        with self.ps(listing), mock.patch.object(seal, "_folder", side_effect=lambda pid: f"/work/{pid}"):
            self.assertEqual(seal.agents_running(), [
                f"process 4000: {cli_js} in /work/4000", "process 50000: /Users/x/.npm/_npx/1/node_modules/.bin/codex in /work/50000",
                "process 60000: /Users/x/.local/bin/agy in /work/60000", "process 70000: gemini in /work/70000",
                "process 80000: /Users/x/bin/claude in /work/80000"])

    def test_the_folder_of_a_process_is_named(self):
        self.assertEqual(seal._folder(os.getpid()), os.getcwd())
        with mock.patch.object(seal.os, "readlink", side_effect=OSError), self.ps("p1\nfcwd\nn/work/one\n"):  # macOS has no /proc
            self.assertEqual(seal._folder(1), "/work/one")
        with mock.patch.object(seal.os, "readlink", side_effect=OSError), mock.patch.object(seal.subprocess, "run", side_effect=OSError):
            self.assertEqual(seal._folder(1), "an unknown folder")

    def test_agents_running_ignores_look_alikes(self):
        with self.ps("1 /usr/bin/vim claude-notes.md\n2 /usr/bin/grep codex file\n3 /bin/zsh\n"):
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
            with mock.patch.object(seal, "agents_running", return_value=["process 7: codex in /work"]), \
                    self.assertRaisesRegex(seal.SealError, "agent programs run.*\n  process 7: codex in /work"):
                cli.need_person()
        with mock.patch.object(cli.sys.stdin, "isatty", return_value=False), self.assertRaises(seal.SealError):
            cli.need_person()

    def test_missing_tools_are_a_clear_error_not_a_traceback(self):
        for system, brew, said in (("darwin", None, "brew install age"), ("linux", "/x/brew", "brew install age"),
                                   ("linux", None, "docs/keys-runbook.md, section 'A new computer'")):
            with mock.patch.object(sys, "platform", system), mock.patch.object(shutil, "which", return_value=brew):
                self.assertIn(said, seal.get_tools())
        with mock.patch.object(seal.subprocess, "run", side_effect=FileNotFoundError("x")):
            with self.assertRaises(seal.SealError) as caught:
                seal.new_yubikey("a-primary", [])
            self.assertIn("age-plugin-yubikey is not installed (", str(caught.exception))
            with self.assertRaises(seal.SealError) as caught:
                seal.age(["-d"])
            self.assertIn("age is not installed (", str(caught.exception))
            with mock.patch.object(cli, "need_person"), mock.patch.object(cli, "unit_dir"):
                with self.assertRaises(seal.SealError) as caught, contextlib.redirect_stdout(io.StringIO()):
                    cli.cmd_recovery_key(mock.Mock(house="x"))
                self.assertIn("age-keygen is not installed (", str(caught.exception))
    def test_an_age_that_does_not_know_the_keys_of_a_list_is_named_as_too_old(self):
        for name, old in (("tagpq", True), ("tag", True), ("pq", True), ("yubikey", False)):
            said = f"age: error: {name} plugin: couldn't start plugin: exec: \"age-plugin-{name}\": executable file not found in $PATH"
            with mock.patch.object(seal.subprocess, "run", return_value=subprocess.CompletedProcess([], 1, b"", said.encode())):
                with self.assertRaises(seal.SealError) as caught:
                    seal.age(["-r", f"age1{name}1"], b"x")
                self.assertEqual("this age is too old" in str(caught.exception), old, name)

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


SOURCE = "https://github.com/dfarrell07/repo-foundation"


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

    def test_only_this_template_and_a_plain_ref_are_rendered(self):
        for src in (SOURCE, f"{SOURCE}.git", "gh:dfarrell07/repo-foundation"):
            drift.check_source(src, "v0.5.0")
        for src in ("gh:someone/repo-foundation", "/tmp/evil-template", f"{SOURCE}/", f"{SOURCE}\n", f"{SOURCE} --trust", "-c", "", None):
            with self.subTest(src=src), self.assertRaises(seal.SealError):
                drift.check_source(src, "v0.5.0")
        for ref in ("--exec", "-x", "a b", "", "v1;x"):
            with self.subTest(ref=ref), self.assertRaises(seal.SealError):
                drift.check_source(SOURCE, ref)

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
                     "_commit: v0.5.0\n", f"_src_path: {SOURCE}\n"):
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
            if "copy" in cmd:  # the render of the pinned release, before the update
                Path(cmd[-1]).mkdir()
            return subprocess.CompletedProcess(cmd, "update" in cmd, "", "")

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

    def test_update_refuses_a_bad_ref_and_runs_copier_for_a_described_pin(self):
        self.committed_answers(SOURCE, "v0.5.1-4-gabc1234")
        for bad in ("-x", "a b"):
            with self.subTest(ref=bad):
                ran, raised = self.run_update(bad)
                self.assertEqual(ran, [])
                self.assertIn("not a plain commit", raised)
        repo, (_, _, new) = self.template_repo()
        self.committed_answers(repo, f"v0.5.0-1-g{new[:7]}")
        with mock.patch.dict(os.environ, {"FOUNDATION_DRIFT_SOURCE": str(repo)}):
            ran, raised = self.run_update("main")
            self.assertEqual([c[-2:] for c in ran if "update" in c], [["--vcs-ref", "main"]], raised)
            ran, raised = self.run_update("v0.4.0")
            self.assertEqual(ran, [])
            self.assertIn("is not shown to be newer than the pinned", raised)
            ran, raised = self.run_update()  # the newest release is held to the same rule: here v0.5.0, older than the pin
            self.assertEqual(ran, [])
            self.assertIn("v0.5.0 is not shown to be newer than the pinned", raised)
            for tag in ("v0.10.0", "v1.0.0rc1", "other"):
                self.git("tag", tag, at=repo)
            ran, raised = self.run_update()
            self.assertEqual([c[-2:] for c in ran if "update" in c], [["--vcs-ref", "v0.10.0"]], raised)
            (self.root / "unsaved").write_text("x\n")
            ran, raised = self.run_update("main")
            self.assertEqual(ran, [])
            self.assertIn("needs a clean working tree", raised)

    def test_the_pin_needs_an_origin_main_to_compare_with_but_for_an_adoption(self):
        for ci, files, said in (("true", None, "origin/main is not here"), ("", None, ""), ("true", {"README": "x\n"}, ""),
                                ("true", {"tools/foundation/seal.py": "x\n"}, "no .copier-answers.yml"), ("true", {"foundation.manifest": "x\n"}, "no .copier-answers.yml"),
                                ("true", {".copier-answers.yml": "_commit: v1\n_commit : v2\n"}, "not a plain key")):
            with self.subTest(ci=ci, files=files), mock.patch.dict(os.environ, {"CI": ci}):
                shutil.rmtree(self.root / ".git", ignore_errors=True)
                self.main_with(files) if files else self.git("init", "-q")
                with self.assertRaisesRegex(seal.SealError, said) if said else contextlib.nullcontext():
                    drift.check_release(self.root)

    def test_an_unreachable_template_has_no_descendants(self):
        for failure in (subprocess.TimeoutExpired("git", 1), FileNotFoundError("git")):
            with self.subTest(failure=failure), mock.patch.object(drift.subprocess, "run", side_effect=failure):
                self.assertFalse(drift.descends(SOURCE, "v0.5.0", "main"))
        self.assertFalse(drift.descends("/nonexistent/tpl", "v0.5.0", "main"))

    def main_with(self, files):
        """A repository whose refs/remotes/origin/main holds `files` (path -> text); HEAD is that commit."""
        self.git("init", "-q", "-b", "main")
        for rel, text in files.items():
            (self.root / rel).parent.mkdir(parents=True, exist_ok=True)
            (self.root / rel).write_text(text)
        self.commit_all()
        self.git("update-ref", "refs/remotes/origin/main", "HEAD")

    def test_missing_or_hung_git_is_refused_not_a_traceback(self):
        for failure in (FileNotFoundError("git"), PermissionError("git"), subprocess.TimeoutExpired("git", 1)):
            with self.subTest(failure=failure), mock.patch.object(drift.subprocess, "run", side_effect=failure):
                with self.assertRaisesRegex(seal.SealError, "cannot be compared"):
                    drift.check_release(self.root)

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

    def test_a_copier_render_that_does_not_finish_is_refused(self):
        (self.root / ".copier-answers.yml").write_text(f"_src_path: {SOURCE}\n_commit: v0.5.0\n")
        with mock.patch.object(drift.subprocess, "run", side_effect=subprocess.TimeoutExpired("copier", 600)):
            with self.assertRaises(seal.SealError) as caught:
                drift.fresh_render(self.root, str(self.tmp / "out"))
        self.assertIn(f"did not finish rendering {SOURCE} at v0.5.0", str(caught.exception))
        seen = []
        with mock.patch.object(
                drift.subprocess, "run", side_effect=lambda cmd, **k: seen.append(k.get("timeout")) or subprocess.CompletedProcess(cmd, 1, "", "")):
            with self.assertRaises(seal.SealError):
                drift.fresh_render(self.root, str(self.tmp / "out"))
        self.assertEqual(seen, [600])  # the render has a deadline

    def test_a_tag_named_like_the_remote_branch_does_not_stand_in_for_it(self):
        self.main_with({"README": "x\n"})  # origin/main has no answers file and no engine
        (self.root / ".copier-answers.yml").write_text("_commit: v9\n")
        self.commit_all()
        self.git("tag", "origin/main", "HEAD")
        with mock.patch.dict(os.environ, {"CI": "true"}):
            drift.check_release(self.root)  # judged on the real ref: an adoption


if __name__ == "__main__":
    unittest.main()
