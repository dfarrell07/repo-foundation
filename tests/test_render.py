"""Render the template into scratch repositories and run what a generated project runs."""

import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
COPIER = [sys.executable, "-m", "copier"]


def sh(cmd, cwd, check=True):
    done = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)
    if check and done.returncode:
        raise AssertionError(f"{cmd} failed:\n{done.stdout[-800:]}\n{done.stderr[-1500:]}")
    return done


def git_init(path):
    sh(["git", "init", "-q", "-b", "main"], path)
    sh(["git", "config", "user.email", "t@example.invalid"], path)
    sh(["git", "config", "user.name", "t"], path)
    sh(["git", "config", "commit.gpgsign", "false"], path)
    sh(["git", "config", "core.hooksPath", "/dev/null"], path)


def snapshot_template(dst):
    """The working tree of the template as a committed git repository (copier reads templates from git)."""
    shutil.copytree(ROOT, dst, ignore=shutil.ignore_patterns(".git", ".venv", "__pycache__"))
    git_init(dst)
    sh(["git", "add", "-A"], dst)
    sh(["git", "commit", "-qm", "t"], dst)
    sh(["git", "tag", "v0.0.1"], dst)


class Render(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.tpl = self.tmp / "tpl"
        snapshot_template(self.tpl)

    def copy(self, name, **answers):
        dest = self.tmp / name
        dest.mkdir()
        git_init(dest)
        args = [a for k, v in answers.items() for a in ("-d", f"{k}={v}")]
        sh([*COPIER, "copy", "--trust", "--defaults", *args, str(self.tpl), str(dest)], dest)
        return dest

    def test_engine_project_passes_its_own_gate(self):
        dest = self.copy("demo", project_name="demo")
        sh(["make", "gate", f"PY={sys.executable}"], dest)
        self.assertEqual(sh(["sh", ".githooks/manifest", "check"], dest).returncode, 0)

    def test_unit_dir_is_a_question_and_the_project_passes_with_it(self):
        default = self.copy("demo", project_name="demo")
        self.assertIn('units_dir = "houses"', (default / "policy.toml").read_text())
        self.assertIn("houses/first/unlocked/", (default / "docs" / "keys-runbook.md").read_text())
        dest = self.copy("plotsdemo", project_name="plotsdemo", units_dir="plots")
        self.assertIn('units_dir = "plots"', (dest / "policy.toml").read_text())
        self.assertIn("plots/first/unlocked/", (dest / "docs" / "keys-runbook.md").read_text())
        self.assertIn("docs/keys-runbook.md", (dest / ".foundation-managed").read_text())
        sh(["make", "gate", f"PY={sys.executable}"], dest)
        (dest / "plots" / "x").mkdir(parents=True)
        done = sh([sys.executable, "-m", "tools.foundation", "--house", "x", "lock", "human"], dest, check=False)
        self.assertNotIn("no such house", done.stderr + done.stdout)
        gone = sh([sys.executable, "-m", "tools.foundation", "--house", "y", "lock", "human"], dest, check=False)
        self.assertIn("no such house", gone.stderr + gone.stdout)

    def test_units_dir_reserved_names_are_rejected(self):
        for bad in ("unlocked", "tools", "docs", "sealed", ".github", "Bad"):
            dest = self.tmp / f"bad{bad.strip('.')}"
            dest.mkdir()
            git_init(dest)
            done = sh([*COPIER, "copy", "--trust", "--defaults", "-d", "project_name=bad", "-d", f"units_dir={bad}",
                       str(self.tpl), str(dest)], dest, check=False)
            self.assertNotEqual(done.returncode, 0, bad)

    def test_unallowed_sealed_to_gets_a_hint(self):
        dest = self.copy("demo", project_name="demo")
        pol = dest / "policy.toml"
        pol.write_text(pol.read_text().replace('"*.sealed-to", ', ""))
        (dest / "houses" / "a" / "sealed").mkdir(parents=True)
        (dest / "houses" / "a" / "sealed" / "human.sealed-to").write_text("x\n")
        sh(["git", "add", "-A"], dest)
        done = sh([sys.executable, "-m", "tools.demo", "check"], dest, check=False)
        self.assertIn('add "*.sealed-to"', done.stderr)

    def test_pre_commit_hook_runs_the_projects_own_package(self):
        dest = self.copy("acme-app", project_name="acme-app", package="acme_app")
        hook = (dest / ".githooks" / "pre-commit").read_text()
        self.assertIn("-m tools.acme_app check", hook)
        self.assertNotIn("tools.house", hook)
        self.assertNotIn("tools.foundation check", hook)

    def test_policy_allows_gitattributes_and_requirements_in(self):
        dest = self.copy("demo", project_name="demo")
        text = (dest / "policy.toml").read_text()
        self.assertIn('".gitattributes"', text)
        self.assertIn('"requirements*.in"', text)
        self.assertIn("owners = []", text)
        sh(["make", "gate", f"PY={sys.executable}"], dest)

    def test_owners_come_from_a_question(self):
        dest = self.copy("demo", project_name="demo", owners="alpha, beta")
        self.assertIn('owners = ["alpha", "beta"]', (dest / "policy.toml").read_text())
        bad = self.tmp / "badowners"
        bad.mkdir()
        git_init(bad)
        done = sh([*COPIER, "copy", "--trust", "--defaults", "-d", "project_name=bad", "-d", "owners=Bad Name",
                   str(self.tpl), str(bad)], bad, check=False)
        self.assertNotEqual(done.returncode, 0)

    def test_runbook_names_the_unit_variable_of_foundation_mk(self):
        dest = self.copy("demo", project_name="demo")
        runbook = (dest / "docs" / "keys-runbook.md").read_text()
        self.assertIn("HOUSE=", (dest / "foundation.mk").read_text())
        self.assertIn("HOUSE=<unit id>", runbook)

    def test_make_install_git_sets_fsync_and_hooks_path_idempotently(self):
        dest = self.copy("demo", project_name="demo")
        for _ in range(2):
            sh(["make", "install-git"], dest)
            self.assertEqual(sh(["git", "config", "--local", "core.fsync"], dest).stdout.strip(), "committed")
            self.assertEqual(sh(["git", "config", "--local", "core.hooksPath"], dest).stdout.strip(), ".githooks")
            self.assertEqual(sh(["git", "config", "--local", "--get-all", "core.fsync"], dest).stdout.split(), ["committed"])

    def test_security_and_restore_drill_docs(self):
        dest = self.copy("demo", project_name="demo", units_dir="plots")
        sec = (dest / "docs" / "security.md").read_text()
        for needle in ("T0", "T1", "T2", "cleanupPeriodDays", "14", "--strict-mcp-config", "--setting-sources project,local",
                       "Time Machine", "plots/*/unlocked/", "restore drill", "encryption"):
            self.assertIn(needle, sec)
        drill = (dest / "docs" / "restore-drill.md").read_text()
        self.assertIn("Agents never run", drill)
        self.assertIn("make verify-backup", drill)
        managed = (dest / ".foundation-managed").read_text()
        self.assertIn("docs/security.md", managed)
        self.assertIn("docs/restore-drill.md", managed)
        sh(["sh", ".githooks/manifest", "check"], dest)
        lite = self.copy("lite", project_name="lite", with_engine="false", env_prefix="LITE")
        self.assertFalse((lite / "docs" / "security.md").exists())
        self.assertFalse((lite / "docs" / "restore-drill.md").exists())

    def test_readme_documents_update_hand_merge(self):
        text = (ROOT / "README.md").read_text()
        self.assertIn("## Updating", text)
        for name in ("policy.toml", "Makefile", ".gitignore", "requirements-dev.txt"):
            self.assertIn(name, text.split("## Updating")[1])

    def test_without_engine_make_help_works(self):
        dest = self.copy("lite", project_name="lite", with_engine="false", env_prefix="LITE")
        done = sh(["make", "help"], dest)
        self.assertIn("gate", done.stdout)
        sh(["make", "gate"], dest)

    def test_claude_skeleton_follows_units_dir_and_engine(self):
        dest = self.copy("plotsdemo", project_name="plotsdemo", units_dir="plots")
        settings = (dest / ".claude" / "settings.json").read_text()
        self.assertIn("Read(/plots/*/unlocked/**)", settings)
        self.assertNotIn("defaultMode", settings)
        self.assertIn("plots/*/unlocked/**", (dest / "docs" / "guard.md").read_text())
        for managed in ("tools/foundation/guard.py", "tests/test_guard.py", "docs/guard.md"):
            self.assertIn(managed, (dest / ".foundation-managed").read_text())
        lite = self.copy("lite", project_name="lite", with_engine="false", env_prefix="LITE")
        self.assertFalse((lite / ".claude").exists())
        self.assertFalse((lite / "docs" / "guard.md").exists())

    def test_rendered_files_carry_no_private_names(self):
        """Generic leftovers always; real private names only when RF_PRIVATE_NAMES (comma separated) is set."""
        dest = self.copy("demo", project_name="demo")
        private = [n.strip().lower() for n in os.environ.get("RF_PRIVATE_NAMES", "").split(",") if n.strip()]
        if not private:
            print("RF_PRIVATE_NAMES unset: skipping the private-name deny list", file=sys.stderr)
        for tree, words in ((dest, ["dfarrell", *private]), (ROOT, private)):
            for path in tree.rglob("*"):
                if (path.is_file() and not {".git", ".venv", "__pycache__"} & set(path.parts)
                        and path.name != ".copier-answers.yml" and path != Path(__file__).resolve()):
                    text = path.read_text(errors="ignore").lower()
                    for word in words:
                        self.assertNotIn(word, text, f"{word} in {path}")

    def test_drift_is_detected(self):
        dest = self.copy("demo", project_name="demo")
        (dest / "tools" / "foundation" / "seal.py").write_text("# edited\n")
        self.assertNotEqual(sh(["sh", ".githooks/manifest", "check"], dest, check=False).returncode, 0)

    def test_a_path_map_tracks_a_vendored_copy_elsewhere(self):
        dest = self.copy("demo", project_name="demo")
        (dest / "tools" / "check").mkdir(parents=True)
        moved = dest / "tools" / "check" / "runs.py"
        (dest / "tools" / "foundation" / "runs.py").rename(moved)
        (dest / ".foundation-paths").write_text("# vendored elsewhere\ntools/foundation/runs.py tools/check/runs.py\n")
        sh(["sh", ".githooks/manifest", "update"], dest)
        self.assertIn("tools/foundation/runs.py", (dest / "foundation.manifest").read_text())
        self.assertEqual(sh(["sh", ".githooks/manifest", "check"], dest).returncode, 0)
        moved.write_text(moved.read_text() + "# edited\n")
        self.assertNotEqual(sh(["sh", ".githooks/manifest", "check"], dest, check=False).returncode, 0)

    def test_a_path_map_to_a_missing_file_fails(self):
        dest = self.copy("demo", project_name="demo")
        (dest / ".foundation-paths").write_text("tools/foundation/runs.py tools/nowhere/runs.py\n")
        self.assertNotEqual(sh(["sh", ".githooks/manifest", "update"], dest, check=False).returncode, 0)

    def map_fails(self, name, mapping, setup=None):
        dest = self.copy(name, project_name="demo")
        if setup:
            setup(dest)
        (dest / ".foundation-paths").write_text(mapping)
        for verb in ("update", "check"):
            self.assertNotEqual(sh(["sh", ".githooks/manifest", verb], dest, check=False).returncode, 0, verb)

    def test_path_map_refuses_both_copies_present(self):
        def both(dest):
            (dest / "alt").mkdir()
            shutil.copy(dest / "tools" / "foundation" / "runs.py", dest / "alt" / "runs.py")
        self.map_fails("demo", "tools/foundation/runs.py alt/runs.py\n", both)

    def test_path_map_refuses_githooks_paths(self):
        def moved(dest):
            (dest / "alt").mkdir()
            shutil.copy(dest / ".githooks" / "manifest", dest / "alt" / "m")
        self.map_fails("demo", ".githooks/manifest alt/m\n", moved)

    def test_path_map_refuses_unsafe_targets(self):
        def gone(dest):
            (dest / "tools" / "foundation" / "runs.py").unlink()
        outside = self.tmp / "outside.py"
        outside.write_text("x\n")
        self.map_fails("a", f"tools/foundation/runs.py {outside}\n", gone)
        self.map_fails("b", "tools/foundation/runs.py ../outside.py\n", gone)
        self.map_fails("c", "tools/foundation/runs.py a/../b.py\n", gone)

        def link(dest):
            gone(dest)
            (dest / "real.py").write_text("x\n")
            os.symlink("real.py", dest / "alt.py")
        self.map_fails("d", "tools/foundation/runs.py alt.py\n", link)

    def test_path_map_refuses_a_target_under_a_symlinked_parent(self):
        outside = self.tmp / "elsewhere"
        outside.mkdir()
        (outside / "runs.py").write_text("x\n")

        def link(dest):
            (dest / "tools" / "foundation" / "runs.py").unlink()
            os.symlink(outside, dest / "vendor")
        self.map_fails("e", "tools/foundation/runs.py vendor/runs.py\n", link)

    def test_path_map_allows_comments_with_indent_and_trailing(self):
        dest = self.copy("demo", project_name="demo")
        (dest / "tools" / "check").mkdir(parents=True)
        (dest / "tools" / "foundation" / "runs.py").rename(dest / "tools" / "check" / "runs.py")
        (dest / ".foundation-paths").write_text(
            "  # indented comment\n\t# tab comment\n   \ntools/foundation/runs.py tools/check/runs.py  # why\n")
        sh(["sh", ".githooks/manifest", "update"], dest)
        self.assertEqual(sh(["sh", ".githooks/manifest", "check"], dest).returncode, 0)

    def test_path_map_with_cr_characters_says_so(self):
        dest = self.copy("demo", project_name="demo")
        (dest / "tools" / "check").mkdir(parents=True)
        (dest / "tools" / "foundation" / "runs.py").rename(dest / "tools" / "check" / "runs.py")
        (dest / ".foundation-paths").write_bytes(b"tools/foundation/runs.py tools/check/runs.py\r\n")
        for verb in ("update", "check"):
            r = sh(["sh", ".githooks/manifest", verb], dest, check=False)
            self.assertNotEqual(r.returncode, 0, verb)
            self.assertIn("map has CR characters", (r.stderr or "") + (r.stdout or ""), verb)

    def test_path_map_must_be_a_readable_regular_file(self):
        dest = self.copy("demo", project_name="demo")
        (dest / "real-map").write_text("# nothing\n")
        os.symlink("real-map", dest / ".foundation-paths")
        self.assertNotEqual(sh(["sh", ".githooks/manifest", "check"], dest, check=False).returncode, 0)
        (dest / ".foundation-paths").unlink()
        (dest / ".foundation-paths").write_text("# x\n")
        (dest / ".foundation-paths").chmod(0)
        try:
            if os.access(dest / ".foundation-paths", os.R_OK):
                self.skipTest("running as a user that reads mode 000")
            self.assertNotEqual(sh(["sh", ".githooks/manifest", "check"], dest, check=False).returncode, 0)
        finally:
            (dest / ".foundation-paths").chmod(0o644)

    def test_hash_failure_fails_and_records_nothing_empty(self):
        dest = self.copy("demo", project_name="demo")
        runs = dest / "tools" / "foundation" / "runs.py"
        runs.chmod(0)
        try:
            if os.access(runs, os.R_OK):
                self.skipTest("running as a user that reads mode 000")
            for verb in ("update", "check"):
                self.assertNotEqual(sh(["sh", ".githooks/manifest", verb], dest, check=False).returncode, 0, verb)
        finally:
            runs.chmod(0o644)

    def test_editing_the_map_shows_as_drift(self):
        dest = self.copy("demo", project_name="demo")
        (dest / "tools" / "check").mkdir(parents=True)
        (dest / "tools" / "foundation" / "runs.py").rename(dest / "tools" / "check" / "runs.py")
        (dest / ".foundation-paths").write_text("tools/foundation/runs.py tools/check/runs.py\n")
        sh(["sh", ".githooks/manifest", "update"], dest)
        self.assertIn(".foundation-paths", (dest / "foundation.manifest").read_text())
        self.assertEqual(sh(["sh", ".githooks/manifest", "check"], dest).returncode, 0)
        (dest / ".foundation-paths").write_text("# edited\ntools/foundation/runs.py tools/check/runs.py\n")
        self.assertNotEqual(sh(["sh", ".githooks/manifest", "check"], dest, check=False).returncode, 0)

    def test_manifest_has_no_map_line_without_a_map(self):
        dest = self.copy("demo", project_name="demo")
        self.assertNotIn(".foundation-paths", (dest / "foundation.manifest").read_text())

    def test_without_engine_only_shared_hook_scripts(self):
        dest = self.copy("lite", project_name="lite", with_engine="false", env_prefix="LITE")
        self.assertFalse((dest / "tools").exists())
        self.assertFalse((dest / "foundation.mk").exists())
        self.assertIn("LITE_REPO", (dest / ".githooks" / "pyfind").read_text())
        self.assertEqual(sh(["sh", ".githooks/manifest", "check"], dest).returncode, 0)

    def test_update_keeps_project_files_and_replays_template_changes(self):
        dest = self.copy("demo", project_name="demo")
        (dest / "policy.toml").write_text((dest / "policy.toml").read_text() + "# mine\n")
        sh(["git", "add", "-A"], dest)
        sh(["git", "commit", "-qm", "init"], dest)
        (self.tpl / "template" / "tools" / "foundation" / "seal.py").write_text(
            (self.tpl / "template" / "tools" / "foundation" / "seal.py").read_text() + "\n# new in template\n")
        sh(["git", "commit", "-qam", "change"], self.tpl)
        sh(["git", "tag", "v0.0.2"], self.tpl)
        sh([*COPIER, "update", "--trust", "--defaults", "--vcs-ref", "v0.0.2"], dest)
        self.assertIn("# new in template", (dest / "tools" / "foundation" / "seal.py").read_text())
        self.assertIn("# mine", (dest / "policy.toml").read_text())
        self.assertEqual(sh(["sh", ".githooks/manifest", "check"], dest).returncode, 0)


if __name__ == "__main__":
    unittest.main()
