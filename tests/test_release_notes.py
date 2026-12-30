"""The release-note generator, run on a scratch template repository."""

import hashlib
import importlib.util
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("release_notes", ROOT / "scripts" / "release_notes.py")
rn = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rn)

COPIER = "_skip_if_exists:\n  - /policy.toml\n  - \"/tools/{{ package }}\"\n  - /docs/decisions.md\n"


class Notes(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.repo = Path(self.tmp.name)
        self.env = {**{k: v for k, v in os.environ.items() if not k.startswith("GIT_")}, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
        self.git("init", "-q", "-b", "main")
        self.git("config", "user.email", "t@example.invalid")
        self.git("config", "user.name", "t")
        self.git("config", "commit.gpgsign", "false")
        self.git("config", "tag.gpgsign", "false")
        self.write("copier.yml", COPIER)
        self.write("template/foundation.mk", "a\n")
        self.write("template/docs/guard.md.jinja", "g\n")
        self.write("template/policy.toml.jinja", "p\n")
        self.write("template/tools/{{ package }}/x.py", "x\n")
        self.write("template/tools/foundation/__pycache__/x.pyc", "junk\n")
        self.release("v1")
        self.addCleanup(setattr, rn, "ROOT", rn.ROOT)
        rn.ROOT = self.repo

    def git(self, *args):
        done = subprocess.run(["git", "-C", str(self.repo), *args], capture_output=True, text=True, env=self.env, check=False)
        self.assertEqual(done.returncode, 0, done.stderr)

    def write(self, name, text):
        path = self.repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)

    def release(self, tag):
        self.git("add", "-A")
        self.git("commit", "-q", "-m", tag)
        self.git("tag", tag)

    def test_nothing_changed_for_adopters(self):
        self.write("README.md", "only the template repository changed\n")
        self.release("v2")
        out = rn.notes("v1", "v2")
        self.assertIn("Shared files changed (`copier update` rewrites them): none", out)
        self.assertIn("Project-owned files changed (an update merges them where it can): none", out)

    def test_shared_and_owned_are_sorted_and_rendered_names(self):
        self.write("template/docs/guard.md.jinja", "g2\n")
        self.write("template/policy.toml.jinja", "p2\n")
        self.write("template/tools/{{ package }}/x.py", "x2\n")
        self.write("template/docs/new.md", "n\n")
        (self.repo / "template/foundation.mk").unlink()
        self.release("v2")
        out = rn.notes("v1", "v2")
        shared, owned = out.split("Project-owned")
        self.assertIn("- docs/guard.md (changed)", shared)
        self.assertIn("- docs/new.md (added)", shared)
        self.assertIn("- foundation.mk (removed)", shared)
        self.assertIn("- policy.toml (changed)", owned)
        self.assertIn("- tools/{{ package }}/x.py (changed)", owned)
        self.assertNotIn("pyc", out)
        self.assertNotIn(".jinja", out)

    def test_hashes_cover_shared_files_only(self):
        out = rn.notes("v1", "v1", hashes=True)
        digest = hashlib.sha256(b"a\n").hexdigest()
        self.assertIn(f"{digest}  template/foundation.mk", out)
        self.assertNotIn("guard.md", out.split("SHA-256")[1])  # a .jinja source is not what a project holds
        self.assertNotIn("policy.toml", out.split("SHA-256")[1])
        self.assertNotIn("tools/{{ package }}", out.split("SHA-256")[1])
        self.assertNotIn("pyc", out)

    def test_a_file_that_gains_or_loses_the_jinja_suffix_is_changed_not_removed(self):
        self.write("template/docs/x.md", "x\n")
        self.release("v2")
        (self.repo / "template" / "docs" / "x.md").rename(self.repo / "template" / "docs" / "x.md.jinja")
        self.release("v3")
        self.assertIn("- docs/x.md (changed)", rn.notes("v2", "v3"))

    def test_bad_refs_fail_and_options_never_reach_git(self):
        for old, new in (("v1", "v9"), ("v9", "v1"), ("--output=" + str(self.repo / "pwn.txt"), "v1"), ("v1", "-x")):
            with self.assertRaises(SystemExit, msg=(old, new)):
                rn.notes(old, new)
        self.assertFalse((self.repo / "pwn.txt").exists())

    def test_a_same_named_file_in_a_subfolder_is_shared_and_odd_names_parse(self):
        self.write("template/docs/policy.toml", "p\n")
        self.write("template/docs/with space.md", "s\n")
        self.release("v2")
        out = rn.notes("v1", "v2")
        shared, _ = out.split("Project-owned")
        self.assertIn("- docs/policy.toml (added)", shared)
        self.assertIn("- docs/with space.md (added)", shared)


if __name__ == "__main__":
    unittest.main()
