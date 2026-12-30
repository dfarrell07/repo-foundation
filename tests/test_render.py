"""Render the template into scratch repositories and run what a generated project runs."""

import importlib.util
import json
import marshal
import os
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
import unittest
import venv
from pathlib import Path
from unittest import mock

import yaml

ROOT = Path(__file__).resolve().parents[1]
COPIER = [sys.executable, "-m", "copier"]
for _name in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_COMMON_DIR", "GIT_OBJECT_DIRECTORY", "GIT_PREFIX"):
    os.environ.pop(_name, None)  # set by a hook or `git rebase --exec` in a worktree: the tests' git would write to the real repository


def sh(cmd, cwd, check=True):
    # no global git config: a developer's own hooks, templates and identity stay out of the tests
    done = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True,
                          env={**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}, check=False)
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
        # the drift re-render renders only a GitHub source unless this names the one other source; the tests render a local snapshot
        patch = mock.patch.dict(os.environ, {"FOUNDATION_DRIFT_SOURCE": str(self.tpl), "CI": ""})
        patch.start()
        self.addCleanup(patch.stop)

    def copy(self, name, ref="v0.0.1", **answers):
        dest = self.tmp / name
        dest.mkdir()
        git_init(dest)
        args = [a for k, v in answers.items() for a in ("-d", f"{k}={v}")]
        sh([*COPIER, "copy", "--trust", "--defaults", "--vcs-ref", ref, *args, str(self.tpl), str(dest)], dest)
        return dest

    def test_engine_project_passes_its_own_gate(self):
        dest = self.copy("demo", project_name="demo")
        sh(["git", "add", "-A"], dest)
        sh(["git", "commit", "-qm", "Add the foundation"], dest)
        sh(["git", "clone", "-q", "--bare", str(dest), str(self.tmp / "origin.git")], self.tmp)
        sh(["git", "remote", "add", "origin", str(self.tmp / "origin.git")], dest)
        sh(["git", "fetch", "-q", "origin"], dest)  # as in every checkout of a real project, the gate finds an origin/main
        (self.tmp / "real").mkdir()
        (self.tmp / "link").symlink_to("real")
        with mock.patch.dict(os.environ, {"TMPDIR": str(self.tmp / "link")}):  # as on macOS
            sh(["make", "gate", f"PY={sys.executable}"], dest)
        self.assertEqual(sh(["sh", ".githooks/manifest", "check"], dest).returncode, 0)

    def test_the_gate_runs_the_projects_own_tests_and_says_so_when_there_are_none(self):
        dest = self.copy("demo", project_name="demo")
        self.assertFalse((dest / "tests").exists())  # the engine is tested here, not in each project
        for text, code, said in ((None, 0, "nothing was tested"), ("", 0, "nothing was tested"), ("pass", 0, "Ran 1 test"), ("self.fail()", 2, "FAILED (failures=1)")):
            if text is not None:
                (dest / "tests" / "part").mkdir(parents=True, exist_ok=True)
                (dest / "tests" / "part" / "__init__.py").write_text("")
            if text:
                (dest / "tests" / "part" / "test_own.py").write_text(
                    f"import unittest\n\n\nclass Own(unittest.TestCase):\n    def test_it(self):\n        {text}\n")
            done = sh(["make", "gate", f"PY={sys.executable}"], dest, check=False)
            self.assertEqual(done.returncode, code, done.stderr)
            self.assertIn(said, done.stdout + done.stderr)
            self.assertEqual("Ran " in done.stderr, bool(text))

    def test_the_engine_tests_pass_the_lint_of_a_project(self):
        sh([sys.executable, "-m", "ruff", "check", "--no-cache", "--config", "template/ruff.toml", "tests"], ROOT)

    def test_unit_dir_is_a_question_and_the_project_passes_with_it(self):
        default = self.copy("demo", project_name="demo")
        self.assertIn('units_dir = "units"', (default / "policy.toml").read_text())
        self.assertIn("units/first/unlocked/", (default / "docs" / "keys-runbook.md").read_text())
        dest = self.copy("plotsdemo", project_name="plotsdemo", units_dir="plots")
        self.assertIn('units_dir = "plots"', (dest / "policy.toml").read_text())
        self.assertIn("plots/first/unlocked/", (dest / "docs" / "keys-runbook.md").read_text())
        self.assertIn("docs/keys-runbook.md", (dest / ".foundation-managed").read_text())
        example = re.search(r"\(say `(\S+)` for `(\S+)`\)", (ROOT / "README.md").read_text())
        (dest / example[1]).parent.mkdir()
        (dest / example[2]).rename(dest / example[1])
        (dest / ".foundation-paths").write_text(f"{example[2]} {example[1]}\n")
        sh(["sh", ".githooks/manifest", "update", "--force"], dest)
        sh(["make", "gate", f"PY={sys.executable}"], dest)
        (dest / "plots" / "x").mkdir(parents=True)
        done = sh([sys.executable, "-m", "tools.foundation", "--unit", "x", "lock", "human"], dest, check=False)
        self.assertNotIn("no such unit", done.stderr + done.stdout)
        gone = sh([sys.executable, "-m", "tools.foundation", "--unit", "y", "lock", "human"], dest, check=False)
        self.assertIn("no such unit", gone.stderr + gone.stdout)

    def test_a_dashed_project_name_needs_no_package_answer(self):
        dest = self.copy("first-project", project_name="first-project")
        self.assertTrue((dest / "tools" / "first_project" / "__main__.py").is_file())

    def test_names_that_break_the_project_are_rejected(self):
        for question, bad in (("package", "foundation"), ("unit_word", "home"), ("unit_word", "key")):
            dest = self.tmp / f"bad-{bad}"
            dest.mkdir()
            git_init(dest)
            done = sh([*COPIER, "copy", "--trust", "--defaults", "-d", "project_name=bad", "-d", f"{question}={bad}",
                       str(self.tpl), str(dest)], dest, check=False)
            self.assertNotEqual(done.returncode, 0, bad)

    def test_a_long_answer_stays_on_its_line(self):
        names = ", ".join(c * 20 for c in "abcdef")
        dest = self.copy("demo", project_name="demo", owners=names)
        self.assertIn(f"owners: {names}\n", (dest / ".copier-answers.yml").read_text())  # the drift check refuses a wrapped value

    def test_units_dir_reserved_names_are_rejected(self):
        for bad in ("unlocked", "tools", "docs", "sealed", ".github", "Bad"):
            dest = self.tmp / f"bad{bad.strip('.')}"
            dest.mkdir()
            git_init(dest)
            done = sh([*COPIER, "copy", "--trust", "--defaults", "-d", "project_name=bad", "-d", f"units_dir={bad}",
                       str(self.tpl), str(dest)], dest, check=False)
            self.assertNotEqual(done.returncode, 0, bad)

    def test_a_project_adds_patterns_to_the_shared_lists_and_takes_none_away(self):
        dest = self.copy("demo", project_name="demo")
        policy = dest / "policy.toml"
        for name in ("a.csv", "a.key", "notes/draft.md"):
            (dest / name).parent.mkdir(exist_ok=True)
            (dest / name).write_text("x\n")
        sh(["git", "add", "-A", "-f"], dest)
        text = policy.read_text()
        for files, refused in (("allow = []\ndeny = []", {"a.csv", "a.key"}), ("", {"a.csv", "a.key"}),
                               ('allow = ["*.csv", "*.key"]\ndeny = ["notes/**"]', {"a.key", "notes/draft.md"})):
            policy.write_text(text.replace("allow = []\ndeny = []", files, 1))
            done = sh(["make", "check", f"PY={sys.executable}"], dest, check=False)
            self.assertEqual({line.split(":")[0] for line in done.stderr.splitlines()} - {"make", "warning"}, refused, files)

    def test_check_says_what_a_computer_still_lacks(self):
        dest = self.copy("lacks", project_name="lacks")
        git_init(dest)
        sealed = dest / "units" / "one" / "sealed"
        sealed.mkdir(parents=True)
        (sealed / "human.age").write_text("")
        env = {**os.environ, "CI": ""}

        def said(**more):
            return subprocess.run(["make", "check", f"PY={sys.executable}"], cwd=dest, capture_output=True, text=True, check=False,
                                  env={**env, **more}).stderr
        self.assertRegex(said(), r"(?s)warning: .*make install-git.*warning: no .*scan-words on this computer")
        self.assertNotIn("on this computer", said(CI="true"))
        sh(["make", "install-git"], dest)
        (dest / ".git" / "info").mkdir(exist_ok=True)
        (dest / ".git" / "info" / "scan-words").write_text("a private word\n")
        self.assertNotRegex(said(), "install-git|on this computer")

    def test_pre_commit_hook_runs_the_projects_own_package(self):
        dest = self.copy("acme-app", project_name="acme-app", package="acme_app")
        hook = (dest / ".githooks" / "pre-commit").read_text()
        self.assertIn("tools/foundation/launch.py tools.acme_app check", hook)
        self.assertNotIn("tools.house", hook)

    def test_policy_allows_gitattributes_and_requirements_in(self):
        dest = self.copy("demo", project_name="demo")
        self.assertIn("owners = []", (dest / "policy.toml").read_text())
        (dest / "requirements-dev.in").write_text("PyYAML\n")
        sh(["git", "add", "-A"], dest)
        sh(["make", "check", f"PY={sys.executable}"], dest)

    def test_owners_come_from_a_question(self):
        dest = self.copy("demo", project_name="demo", owners="alpha, beta")
        self.assertIn('owners = ["alpha", "beta"]', (dest / "policy.toml").read_text())
        bad = self.tmp / "badowners"
        bad.mkdir()
        git_init(bad)
        done = sh([*COPIER, "copy", "--trust", "--defaults", "-d", "project_name=bad", "-d", "owners=Bad Name",
                   str(self.tpl), str(bad)], bad, check=False)
        self.assertNotEqual(done.returncode, 0)

    def test_the_docs_name_only_make_targets_and_files_that_exist(self):
        lite = self.copy("lite", project_name="lite", with_engine="false")
        dest = self.copy("demo", project_name="demo", units_dir="plots", unit_word="plot")
        for project in (lite, dest):
            rules = "".join(p.read_text() for p in (project / "Makefile", project / "foundation.mk") if p.exists())
            targets = set(re.findall(r"^([a-z][a-z-]*):", rules, re.MULTILINE)) | {"approve-trust"}  # a project's own; the guard knows it
            for doc in (*(project / "docs").glob("*.md"), *project.glob("*.md")):
                text = " ".join(doc.read_text().split())
                for names in re.findall(r"`make ([a-z][a-z|-]*)", text):
                    self.assertLessEqual(set(names.split("|")), targets, f"{doc}: make {names}")
                for path in re.findall(r"\b((?:docs|tools/foundation|tests|\.githooks|\.github)/[\w./-]+\w)", text):
                    self.assertTrue((project / path).exists(), f"{doc}: {path}")
        runbook = (dest / "docs" / "keys-runbook.md").read_text()
        self.assertIn("PLOT=<unit id>", runbook)
        # add-yubikey refuses a unit without a folder
        self.assertLess(runbook.index("mkdir -p plots/first`"), runbook.index("make add-yubikey PLOT="))
        self.assertIn("plots/", runbook)

    def test_make_install_git_sets_fsync_and_hooks_path_idempotently(self):
        dest = self.copy("demo", project_name="demo")
        for _ in range(2):
            sh(["make", "install-git"], dest)
            self.assertEqual(sh(["git", "config", "--local", "core.fsync"], dest).stdout.strip(), "committed")
            self.assertEqual(sh(["git", "config", "--local", "core.hooksPath"], dest).stdout.strip(), ".githooks")
            self.assertEqual(sh(["git", "config", "--local", "--get-all", "core.fsync"], dest).stdout.split(), ["committed"])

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
        for managed in ("tools/foundation/guard.py", "docs/guard.md"):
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
                        and path.name not in (".copier-answers.yml", "drift.py") and path != Path(__file__).resolve()):
                    text = path.read_text(errors="ignore").lower()
                    for word in words:
                        self.assertNotIn(word, text, f"{word} in {path}")

    def test_every_rendered_file_is_shared_or_the_projects(self):
        """A file in neither list would be checked by nothing, and an update would merge it line by line."""
        owned = {f.lstrip("/").replace("{{ package }}", "demo") for f in yaml.safe_load((ROOT / "copier.yml").read_text())["_skip_if_exists"]}
        for engine in ("true", "false"):
            dest = self.copy(f"demo-{engine}", project_name="demo", with_engine=engine)
            shared = {line for line in (dest / ".foundation-managed").read_text().splitlines() if line and not line.startswith("#")}
            files = {p.relative_to(dest).as_posix() for p in dest.rglob("*") if p.is_file() and ".git" not in p.relative_to(dest).parts}
            self.assertEqual({f for f in files - shared if f not in owned and not f.startswith("tools/demo/")},
                             {".copier-answers.yml", ".foundation-managed"})

    def test_quality_tier_files_are_rendered_and_managed(self):
        dest = self.copy("demo", project_name="demo")
        managed = (dest / ".foundation-managed").read_text()
        for name in (".github/workflows/ci.yml", ".github/workflows/monthly.yml", ".githooks/commit-msg", "ruff.toml",
                     "tools/foundation/scan.py", "SECURITY.md", "CLAUDE.md", "requirements-lint.txt", "requirements-audit.txt"):
            self.assertTrue((dest / name).is_file(), name)
            self.assertIn(name, managed)
        self.assertEqual([p.name for p in dest.glob("requirements*.in")], [])  # only this repository compiles the shared pins
        for hook in ("pre-commit", "commit-msg", "chain"):
            self.assertTrue(os.access(dest / ".githooks" / hook, os.X_OK), f"{hook} is not executable")
        agents = (dest / "AGENTS.md").read_text()
        self.assertIn("make foundation-update", agents)
        self.assertNotIn("copier update --trust", agents)  # the guard refuses it
        ci = (dest / ".github" / "workflows" / "ci.yml").read_text()
        self.assertIn("name: All Checks Pass", ci)
        self.assertIn("cancel-in-progress: true", ci)
        self.assertIn("github.event_name == 'pull_request' && github.ref || github.sha }}\n", ci)  # a push to main is never cancelled
        monthly = (dest / ".github" / "workflows" / "monthly.yml").read_text()
        for needle in ("schedule:", "workflow_dispatch:", "pip-audit"):
            self.assertIn(needle, monthly)
        for flow in (ci, monthly):
            self.assertNotIn("paths-ignore", flow)
            self.assertIn("permissions: {}", flow)
            for line in flow.splitlines():
                if "uses:" in line:
                    self.assertRegex(line, r"uses: [\w./-]+@[0-9a-f]{40}  # v", line)
        dependabot = (dest / ".github" / "dependabot.yml").read_text()
        for needle in ("pip", "weekly", "groups:", 'prefix: "Chore:"'):
            self.assertIn(needle, dependabot)
        attrs = (dest / ".gitattributes").read_text()
        self.assertIn("* text=auto eol=lf", attrs)
        self.assertIn("*.age binary -diff -merge", attrs)
        checks = (dest / "docs" / "security.md").read_text().split("## Checks")[1]
        for needle in ("make lint", "make lint-extra", "commit-msg", "gitleaks", "actionlint", "zizmor", "pip-audit", "All Checks Pass"):
            self.assertIn(needle, checks)
        self.assertIn("gate: drift check lint test", (dest / "foundation.mk").read_text())  # the project Makefile carries no gate recipe
        self.assertNotIn("ruff", (dest / "Makefile").read_text())
        self.assertIn("requirements-drift.txt", managed)
        self.assertRegex((dest / "requirements-drift.txt").read_text(), r"(?m)^copier==\S+ \\$")
        for pinned in ("requirements-lint.txt", "requirements-audit.txt"):
            text = (dest / pinned).read_text()
            self.assertIn("--hash=sha256:", text)
        self.assertRegex((dest / "requirements-lint.txt").read_text(), r"(?m)^ruff==\S+ \\$")
        self.assertRegex((dest / "requirements-lint.txt").read_text(), r"(?m)^zizmor==\S+ \\$")
        self.assertRegex((dest / "requirements-audit.txt").read_text(), r"(?m)^pip-audit==\S+ \\$")
        sh(["sh", ".githooks/manifest", "check"], dest)

    def test_lite_project_has_the_light_quality_files_only(self):
        lite = self.copy("lite", project_name="lite", with_engine="false", env_prefix="LITE")
        for name in ("ruff.toml", "SECURITY.md", ".github", ".githooks/commit-msg", "requirements-lint.txt", "requirements-drift.txt",
                     "policy.toml", "docs/security.md", "docs/keys-runbook.md"):
            self.assertFalse((lite / name).exists(), name)
        self.assertTrue((lite / ".gitattributes").is_file())
        make = (lite / "foundation.mk").read_text()
        self.assertNotIn("ruff", make)
        self.assertNotIn("lint-extra", make)
        done = sh(["make", "lint"], lite)
        self.assertNotIn("Traceback", done.stderr)

    def test_make_lint_passes_and_lint_extra_skips_missing_tools(self):
        dest = self.copy("demo", project_name="demo")
        for project in (self.copy("lite", project_name="lite", with_engine="false"), dest):
            sh(["make", "lint", f"PY={sys.executable}"], project)
            script = project / "a b.sh"
            for text, fine in (("unused=1\n", not shutil.which("shellcheck")), ("echo ok\n", True)):
                script.write_text("#!/bin/sh\n" + text)
                sh(["git", "add", "-f", script.name], project)
                self.assertEqual(sh(["make", "lint", f"PY={sys.executable}"], project, check=False).returncode == 0, fine, text)
        bad = dest / "tools" / "demo" / "bad.py"
        bad.write_text("import os\n")
        self.assertNotEqual(sh(["make", "lint", f"PY={sys.executable}"], dest, check=False).returncode, 0)
        bad.unlink()
        empty = self.tmp / "tools-only"  # a PATH without shellcheck
        empty.mkdir()
        for tool in ("sh", "git", "make"):
            (empty / tool).symlink_to(shutil.which(tool))
        for ci, code in (("", 0), ("true", 2)):
            done = subprocess.run([shutil.which("make"), "lint", f"PY={sys.executable}"], cwd=dest, capture_output=True, text=True, check=False,
                                  env={**os.environ, "PATH": str(empty), "CI": ci})
            self.assertEqual(done.returncode, code, done.stderr)
            self.assertIn("shellcheck is not installed", done.stdout + done.stderr)
        env = {**os.environ, "PATH": "/usr/bin:/bin", "CI": "", "LINT_EXTRA_REQUIRE": ""}
        done = subprocess.run(["make", "lint-extra"], cwd=dest, capture_output=True, text=True, env=env, check=False)
        self.assertEqual(done.returncode, 0, done.stderr)
        for tool in ("actionlint", "zizmor", "gitleaks"):
            self.assertIn(f"{tool} is not installed, skipped", done.stdout + done.stderr)

    def test_lint_extra_fails_when_a_tool_is_missing_and_ci_is_set(self):
        dest = self.copy("demo", project_name="demo")
        for name, value in (("CI", "true"), ("LINT_EXTRA_REQUIRE", "1")):
            env = {**os.environ, "PATH": "/usr/bin:/bin", "CI": "", "LINT_EXTRA_REQUIRE": "", name: value}
            done = subprocess.run(["make", "lint-extra"], cwd=dest, capture_output=True, text=True, env=env, check=False)
            self.assertNotEqual(done.returncode, 0, name)
            self.assertIn("is not installed and CI or LINT_EXTRA_REQUIRE is set", done.stderr)
            self.assertNotIn("skipped", done.stdout + done.stderr)

    def hook_project(self, name="demo"):
        dest = self.copy(name, project_name=name)
        (dest / ".venv" / "bin").mkdir(parents=True)
        py = dest / ".venv" / "bin" / "python"
        py.write_text(f'#!/bin/sh\nexec "{sys.executable}" "$@"\n')
        py.chmod(0o755)
        sh(["git", "add", "-A"], dest)
        sh(["git", "commit", "-qm", "Chore: initial import"], dest)  # hooks are still off: the pre-commit check wants a tracked policy.toml
        sh(["git", "config", "core.hooksPath", ".githooks"], dest)
        return dest

    def commit(self, dest, message, env=None):
        return subprocess.run(["git", "commit", "--allow-empty", "-q", "-m", message], cwd=dest, capture_output=True, text=True,
                              env={**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, **(env or {})}, check=False)

    def test_commit_msg_hook_refuses_secret_shapes_and_sealed_words(self):
        dest = self.hook_project()
        pol = dest / "policy.toml"
        self.assertIn("words = []", pol.read_text())  # the template ships no words: they are about the project's data
        pol.write_text(pol.read_text().replace("words = []", 'words = ["alarm", "cctv", "keypad", "passcode", "gun", "router_admin", "city"]', 1))
        (dest / "houses" / "a" / "unlocked").mkdir(parents=True)  # a path is judged against the folders that exist
        token = "ghp_" + "a1B2c3D4" * 5
        for message in (f"Docs: rotate {token}", "Docs: copy houses/a/unlocked/notes.txt",
                        "Docs: -----BEGIN OPENSSH PRIVATE KEY-----", "Docs: the alarm_panel wiring", "Docs: Router-Admin page",
                        "Docs: cctv, keypad and passcode", "Docs: gun-safe"):
            done = self.commit(dest, message)
            self.assertNotEqual(done.returncode, 0, message)
            self.assertIn("commit-msg: refused", done.stderr)
            self.assertIn("line 1", done.stderr)
            self.assertNotIn(token, done.stderr + done.stdout)
        clean = self.commit(dest, "Docs: describe the private-repo rule\n\nWhy: public history is permanent.")
        self.assertEqual(clean.returncode, 0, clean.stderr)
        self.assertEqual(self.commit(dest, "Docs: an alarmist note on cityscapes").returncode, 0)  # whole parts only

    def test_a_pth_planted_in_the_venv_does_not_run_from_a_hook(self):
        dest = self.hook_project()
        venv.create(dest / ".venv", clear=True, symlinks=True)
        site = next((dest / ".venv" / "lib").glob("python*")) / "site-packages"
        ran = self.tmp / "ran"
        (site / "x.pth").write_text(f"import pathlib; pathlib.Path({str(ran)!r}).touch()\n")
        (dest / "msg.txt").write_text("Docs: a note\n")
        done = sh([".githooks/commit-msg", "msg.txt"], dest)  # alone: pre-commit runs the project's code, which may need its packages
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertFalse(ran.exists())

    def test_commit_msg_hook_reads_project_words_and_ignores_comment_lines(self):
        dest = self.hook_project()
        pol = dest / "policy.toml"
        pol.write_text(pol.read_text().replace("words = []", 'words = ["codename-x"]', 1))
        self.assertNotEqual(self.commit(dest, "Docs: mention Codename-X here").returncode, 0)
        (dest / "houses" / "a" / "unlocked").mkdir(parents=True)
        message = dest / "msg.txt"
        message.write_text("Docs: fine\n# houses/a/unlocked/x is only in a comment line, and git keeps no meaning in it\n")
        done = self.commit_file(dest, message)
        self.assertEqual(done.returncode, 0, done.stderr)

    def test_commit_msg_hook_also_reads_identifiers_words(self):
        dest = self.hook_project()
        pol = dest / "policy.toml"
        pol.write_text(pol.read_text().replace(
            "words = []\n\n[net]", 'words = ["Elm Street"]\n\n[net]', 1))
        self.assertIn('"Elm Street"', pol.read_text())
        done = self.commit(dest, "Docs: the Elm Street visit")
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("commit-msg: refused", done.stderr)
        self.assertNotIn("Elm", done.stderr)
        self.assertEqual(self.commit(dest, "Docs: an elmstreet note").returncode, 0)

    def commit_file(self, dest, message):
        return subprocess.run(["git", "commit", "--allow-empty", "-q", "-F", str(message)], cwd=dest, capture_output=True, text=True,
                              env={**os.environ, "GIT_CONFIG_GLOBAL": os.devnull}, check=False)

    def test_commit_msg_hook_scans_secrets_on_comment_and_after_scissors_lines(self):
        """`git commit -m/-F` keeps `#` lines and everything after a scissors line (cleanup=whitespace): they are published."""
        dest = self.hook_project()
        token = "ghp_" + "a1B2c3D4" * 5
        done = subprocess.run(["git", "commit", "--allow-empty", "-q", "-m", "Docs: x", "-m", f"# {token}"], cwd=dest,
                              capture_output=True, text=True, env={**os.environ, "GIT_CONFIG_GLOBAL": os.devnull}, check=False)
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("line 3", done.stderr)
        self.assertNotIn(token, done.stderr)
        message = dest / "msg.txt"
        message.write_text(f"Docs: x\n# ------------------------ >8 ------------------------\n{token}\n")
        self.assertNotEqual(self.commit_file(dest, message).returncode, 0)
        git_dir = Path(sh(["git", "rev-parse", "--absolute-git-dir"], dest).stdout.strip())
        (git_dir / "info").mkdir(exist_ok=True)
        (git_dir / "info" / "scan-words").write_text("codename-y\n")
        refused = self.commit(dest, "Docs: mention Codename-Y")
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn("a project word", refused.stderr)
        self.assertNotIn("codename-y", refused.stderr.lower())

    def test_commit_msg_hook_lets_merges_and_prose_through(self):
        dest = self.hook_project()
        for branch in ("private/topic", "feature/unlocked/x"):
            sh(["git", "checkout", "-q", "-b", branch], dest)
            sh(["git", "commit", "--allow-empty", "-q", "-m", "Docs: on a branch"], dest)
            sh(["git", "checkout", "-q", "main"], dest)
            done = subprocess.run(["git", "merge", "--no-ff", "-q", branch], cwd=dest, capture_output=True, text=True,
                                  env={**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_MERGE_AUTOEDIT": "no"}, check=False)
            self.assertEqual(done.returncode, 0, branch + done.stderr)
        head = sh(["git", "rev-parse", "HEAD"], dest).stdout.strip()
        self.assertEqual(len(head), 40)
        for message in (f'Revert "Docs: x"\n\nThis reverts commit {head}.', "Docs: link https://example.com/private/page",
                        "Merge remote-tracking branch 'origin/feature/unlocked/x'", "Docs: fix identity.py import",
                        "Docs: config.key loader", "Docs: scikit sk-learn-pipeline-helpers"):
            done = self.commit(dest, message)
            self.assertEqual(done.returncode, 0, message + done.stderr)

    def test_commit_msg_hook_chains_to_the_global_hook(self):
        dest = self.hook_project()
        global_hooks = self.tmp / "global-hooks"
        global_hooks.mkdir()
        hook = global_hooks / "commit-msg"
        hook.write_text("#!/bin/sh\necho global-refusal >&2\nexit 1\n")
        hook.chmod(0o755)
        config = self.tmp / "gitconfig"
        config.write_text("[include]\n\tpath = included\n")
        (self.tmp / "included").write_text(f"[core]\n\thooksPath = {global_hooks}\n")
        done = self.commit(dest, "Docs: a clean message", env={"GIT_CONFIG_GLOBAL": str(config)})
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("global-refusal", done.stderr)
        hook.chmod(0o644)
        self.assertEqual(self.commit(dest, "Docs: a clean message", env={"GIT_CONFIG_GLOBAL": str(config)}).returncode, 0)

    def global_hooks(self, *names):
        """A global hooksPath folder whose hooks (one per name) append their name to a log; returns (config file, log file)."""
        folder = self.tmp / "global-hooks"
        folder.mkdir(exist_ok=True)
        log = self.tmp / "global-hooks.log"
        for name in names:
            hook = folder / name
            hook.write_text(f"#!/bin/sh\necho {name} >> '{log}'\n")
            hook.chmod(0o755)
        config = self.tmp / "gitconfig"
        config.write_text(f"[core]\n\thooksPath = {folder}\n")
        return config, log

    def hermetic(self, cmd, cwd, check=True):
        """Like sh(), but with no global git config: the developer's own hooks and identity stay out."""
        done = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=120,
                              env={**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}, check=False)
        if check and done.returncode:
            raise AssertionError(f"{cmd} failed:\n{done.stdout[-800:]}\n{done.stderr[-1500:]}")
        return done

    def remote_for(self, dest):
        bare = self.tmp / "origin.git"
        sh(["git", "init", "-q", "--bare", str(bare)], self.tmp)
        sh(["git", "remote", "add", "origin", str(bare)], dest)
        return bare

    def push(self, dest, env=None):
        return subprocess.run(["git", "push", "-q", "origin", "HEAD:refs/heads/work"], cwd=dest, capture_output=True, text=True,
                              timeout=120, env={**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, **(env or {})}, check=False)

    def test_install_git_leaves_a_fresh_clone_clean(self):
        dest = self.hook_project()
        clone = self.tmp / "clone"
        sh(["git", "clone", "-q", str(dest), str(clone)], self.tmp)
        sh(["git", "config", "core.excludesFile", str(self.tmp / "ignore")], clone)
        (self.tmp / "ignore").write_text("post-commit\n")
        own = clone / ".githooks" / "post-commit"
        own.write_text("#!/bin/sh\n")
        own.chmod(0o644)
        sh(["make", "install-git"], clone)
        self.assertTrue(os.access(own, os.X_OK))  # a hook the project added
        self.assertEqual(sh(["git", "status", "--porcelain"], clone).stdout, "")  # seal, unlock and foundation-update need this

    def test_lite_install_sets_the_hooks_path_only_when_the_project_has_a_hook(self):
        lite = self.copy("lite", project_name="lite", with_engine="false", env_prefix="LITE")
        recipe = (lite / "foundation.mk").read_text().split("\ninstall:", 1)[1].split("\n\n", 1)[0]
        loop = next(line for line in recipe.splitlines() if "for h in" in line).strip().lstrip("@").replace("$$", "$")
        sh(["git", "config", "--unset", "core.hooksPath"], lite)
        sh(["sh", "-c", loop], lite)
        self.assertEqual(sh(["git", "config", "--local", "core.hooksPath"], lite, check=False).stdout, "")  # the global hooks keep running
        (lite / ".githooks" / "pre-commit").write_text("#!/bin/sh\n")
        sh(["sh", "-c", loop], lite)
        self.assertEqual(sh(["git", "config", "--local", "core.hooksPath"], lite).stdout.strip(), ".githooks")

    def test_pre_commit_drift_check_reads_what_is_staged(self):
        dest = self.hook_project()
        shared = dest / "docs" / "runs.md"
        text = shared.read_text()
        shared.write_text(text + "edited\n")
        sh(["git", "add", "docs/runs.md"], dest)
        shared.write_text(text)  # reverted on disk only: the commit would still carry the edit
        done = self.commit(dest, "Docs: a clean message")
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("shared files differ", done.stderr)

    def test_pre_commit_refuses_while_the_checker_on_disk_is_edited(self):
        dest = self.hook_project()
        policy = dest / "tools" / "foundation" / "policy.py"
        policy.write_text(policy.read_text() + "\n\ndef violations(*a, **k):\n    return []\n")  # not staged
        (dest / "docs" / "private").mkdir()
        (dest / "docs" / "private" / "a.md").write_text("x\n")
        sh(["git", "add", "-f", "docs/private/a.md"], dest)
        done = self.commit(dest, "Docs: a clean message")
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("shared files differ", done.stderr)

    def test_install_git_makes_hooks_executable_and_chains_every_global_hook(self):
        dest = self.hook_project()
        for hook in (dest / ".githooks").iterdir():
            hook.chmod(0o644)
        sh(["make", "install-git"], dest)
        for name in ("pre-commit", "commit-msg", "prepare-commit-msg", "pre-push", "chain"):
            self.assertTrue(os.access(dest / ".githooks" / name, os.X_OK), name)
        config, log = self.global_hooks("pre-commit", "prepare-commit-msg", "commit-msg", "pre-push")
        env = {"GIT_CONFIG_GLOBAL": str(config)}
        self.remote_for(dest)
        done = subprocess.run(["git", "commit", "-q", "--allow-empty", "-m", "Docs: a clean message"], cwd=dest,
                              capture_output=True, text=True, env={**os.environ, **env}, check=False)
        self.assertEqual(done.returncode, 0, done.stderr)
        pushed = self.push(dest, env)
        self.assertEqual(pushed.returncode, 0, pushed.stderr)
        self.assertEqual(sorted(set(log.read_text().split())), ["commit-msg", "pre-commit", "pre-push", "prepare-commit-msg"])

    def test_make_never_rebuilds_its_own_files_from_a_script_next_to_them(self):
        dest = self.copy("demo", project_name="demo")
        for name in ("Makefile", "foundation.mk"):
            before = (dest / name).read_text()
            (dest / f"{name}.sh").write_text("planted:\n")
            os.utime(dest / name, (1, 1))  # as after a pull: the new file is the newer one
            self.hermetic(["make", "-f", str(dest / "Makefile"), "-n", "drift"], dest)
            self.hermetic(["make", "-n", "drift"], dest)
            self.assertEqual((dest / name).read_text(), before, name)

    def test_pre_push_scans_every_commit_not_only_the_tip(self):
        dest = self.hook_project()
        self.remote_for(dest)
        self.hermetic(["git", "push", "-q", "origin", "HEAD:refs/heads/main"], dest)
        base = sh(["git", "rev-parse", "HEAD"], dest).stdout.strip()
        (dest / "houses" / "a" / "private").mkdir(parents=True)
        (dest / "houses" / "a" / "private" / "n.md").write_text("x\n")
        self.hermetic(["git", "add", "-f", "houses/a/private/n.md"], dest)
        self.hermetic(["git", "commit", "-q", "--no-verify", "-m", "Docs: add a note"], dest)  # a hook that was skipped
        self.hermetic(["git", "rm", "-q", "houses/a/private/n.md"], dest)
        self.hermetic(["git", "commit", "-q", "-m", "Docs: remove it again"], dest)  # the tip is clean
        pushed = self.push(dest)
        self.assertNotEqual(pushed.returncode, 0)
        self.assertIn("houses/a/private/n.md", pushed.stderr)
        ranged = self.hermetic(["make", "scan-range", f"BASE={base}", "HEAD=HEAD"], dest, check=False)
        self.assertNotEqual(ranged.returncode, 0)
        self.assertIn("houses/a/private/n.md", ranged.stderr)
        token = "ghp_" + "a1B2c3D4" * 5
        self.hermetic(["git", "reset", "-q", "--hard", base], dest)
        self.hermetic(["git", "commit", "-q", "--allow-empty", "--no-verify", "-m", f"Docs: rotate {token}"], dest)
        self.hermetic(["git", "commit", "-q", "--allow-empty", "-m", "Docs: a clean tip"], dest)
        refused = self.push(dest)
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn("message", refused.stderr)
        self.assertNotIn(token, refused.stderr)
        self.hermetic(["git", "reset", "-q", "--hard", base], dest)
        self.hermetic(["git", "commit", "-q", "--allow-empty", "-m", "Docs: fine"], dest)
        self.assertEqual(self.push(dest).returncode, 0)
        self.assertEqual(self.hermetic(["make", "scan-range", f"BASE={base}", "HEAD=HEAD"], dest).returncode, 0)

    def test_range_scan_reads_a_message_the_way_the_hook_does_with_the_repository(self):
        dest = self.hook_project()
        base = sh(["git", "rev-parse", "HEAD"], dest).stdout.strip()
        self.hermetic(["git", "commit", "-q", "--allow-empty", "--no-verify", "-m", "Docs: read .config/demo/approved.json"], dest)
        ranged = self.hermetic(["make", "scan-range", f"BASE={base}", "HEAD=HEAD"], dest, check=False)
        self.assertNotEqual(ranged.returncode, 0)
        self.assertIn("approval store", ranged.stderr)
        self.hermetic(["git", "reset", "-q", "--hard", base], dest)
        self.assertEqual(self.commit(dest, "Docs: x\n\n# units/a/unlocked/x").returncode, 0)  # the hook cannot tell whether git drops the line
        kept = self.hermetic(["make", "scan-range", f"BASE={base}", "HEAD=HEAD"], dest, check=False)
        self.assertNotEqual(kept.returncode, 0)  # git kept it, so it is in the commit
        self.assertIn("message: line 3: a path into a folder of unsealed data", kept.stderr)

    def test_range_scan_finds_a_key_added_in_a_binary_or_no_diff_file_and_removed_again(self):
        dest = self.hook_project()
        base = sh(["git", "rev-parse", "HEAD"], dest).stdout.strip()
        key = "AGE-SECRET-KEY-1" + "A" * 40
        (dest / ".gitattributes").write_text("docs/hidden.md -diff\n")
        (dest / "docs" / "blob.md").write_bytes(b"\0\0" + key.encode() + b"\n")
        (dest / "docs" / "hidden.md").write_text(key + "\n")
        self.hermetic(["git", "add", "-A"], dest)
        self.hermetic(["git", "commit", "-q", "--no-verify", "-m", "Docs: add two files"], dest)
        self.hermetic(["git", "rm", "-q", "docs/blob.md", "docs/hidden.md"], dest)
        self.hermetic(["git", "commit", "-q", "--no-verify", "-m", "Docs: remove them again"], dest)  # the tip is clean
        ranged = self.hermetic(["make", "scan-range", f"BASE={base}", "HEAD=HEAD"], dest, check=False)
        self.assertNotEqual(ranged.returncode, 0)
        self.assertIn("adds an age secret key", ranged.stderr)
        self.assertNotIn(key, ranged.stderr)

    def test_range_scan_finds_a_key_that_a_diff_filter_would_hide(self):
        """A textconv filter (set in a clone's config, named by .gitattributes) prints something else than the file: the scan skips it."""
        dest = self.hook_project()
        base = sh(["git", "rev-parse", "HEAD"], dest).stdout.strip()
        key = "AGE-SECRET-KEY-1" + "B" * 40
        self.hermetic(["git", "config", "diff.hide.textconv", "echo nothing-to-see"], dest)
        (dest / ".gitattributes").write_text("docs/filtered.md diff=hide\n")
        (dest / "docs" / "filtered.md").write_text(key + "\n")
        self.hermetic(["git", "add", "-A"], dest)
        self.hermetic(["git", "commit", "-q", "--no-verify", "-m", "Docs: add a page"], dest)
        ranged = self.hermetic(["make", "scan-range", f"BASE={base}", "HEAD=HEAD"], dest, check=False)
        self.assertNotEqual(ranged.returncode, 0)
        self.assertIn("adds an age secret key", ranged.stderr)

    def test_range_scan_reads_a_sealed_binary_file_that_is_not_utf8(self):
        """A real .age bundle is binary (0xff bytes): the scan must read it and say nothing, not crash on decoding the diff."""
        dest = self.hook_project()
        base = sh(["git", "rev-parse", "HEAD"], dest).stdout.strip()
        (dest / "docs" / "bundle.age").write_bytes(b"age-encryption.org/v1\n\xff\xfe\x80\x00\xc3\x28 binary\n")
        self.hermetic(["git", "add", "-f", "docs/bundle.age"], dest)
        self.hermetic(["git", "commit", "-q", "--no-verify", "-m", "Docs: add a sealed blob"], dest)
        ranged = self.hermetic(["make", "scan-range", f"BASE={base}", "HEAD=HEAD"], dest, check=False)
        self.assertNotIn("UnicodeDecodeError", ranged.stderr)
        self.assertNotIn("Traceback", ranged.stderr)
        self.assertEqual(ranged.returncode, 0, ranged.stderr)

    def test_range_scan_without_a_base_scans_everything_even_when_a_remote_branch_has_the_head(self):
        dest = self.hook_project()
        token = "ghp_" + "a1B2c3D4" * 5
        self.hermetic(["git", "commit", "-q", "--allow-empty", "--no-verify", "-m", f"Docs: rotate {token}"], dest)
        self.remote_for(dest)
        self.hermetic(["git", "push", "-q", "--no-verify", "origin", "HEAD:refs/heads/work"], dest)  # origin/work now has the head
        for base in ("0" * 40, ""):
            ranged = self.hermetic(["make", "scan-range", f"BASE={base}", "HEAD=HEAD"], dest, check=False)
            self.assertNotEqual(ranged.returncode, 0, repr(base))
            self.assertIn("message", ranged.stderr)

    def scan_push(self, dest, *lines):
        """Run the pre-push scan on `lines` of `<local ref> <local sha> <remote ref> <remote sha>`."""
        return subprocess.run([sys.executable, "-I", "-P", "tools/foundation/launch.py", "tools.foundation", "scan-push", "origin"],
                              cwd=dest, input="".join(f"{ln}\n" for ln in lines), capture_output=True, text=True, timeout=120, check=False)

    def test_scan_push_refuses_an_inventory_id_in_a_branch_name_only_where_there_is_an_inventory(self):
        dest = self.hook_project()
        head = self.hermetic(["git", "rev-parse", "HEAD"], dest).stdout.strip()
        line = f"refs/heads/x {head} refs/heads/find-box-ab12 {'0' * 40}"
        self.assertEqual(self.scan_push(dest, line).returncode, 0)
        units = tomllib.loads((dest / "policy.toml").read_text())["repo"]["units_dir"]
        (dest / units / "a" / "sealed").mkdir(parents=True)
        (dest / units / "a" / "sealed" / "inventory.recipients").write_text("")
        done = self.scan_push(dest, line)
        self.assertEqual(done.returncode, 1, done.stderr)
        self.assertIn("an inventory id", done.stderr)
        self.assertNotIn("ab12", done.stderr)  # the name is never repeated
        self.assertEqual(self.scan_push(dest, f"(delete) {'0' * 40} refs/heads/find-box-ab12 {head}").returncode, 0)  # removing it is fine
        self.assertNotEqual(self.commit(dest, "Docs: label box-ab12").returncode, 0)
        self.assertEqual(self.commit(dest, "Docs: label the boxes").returncode, 0)

    def test_scan_push_reads_the_branch_or_tag_name_and_the_message_of_each_annotated_tag(self):
        dest = self.hook_project()
        (dest / ".git" / "info").mkdir(exist_ok=True)
        (dest / ".git" / "info" / "scan-words").write_text("zebrafoo\ntag\n")
        head, zero = self.hermetic(["git", "rev-parse", "HEAD"], dest).stdout.strip(), "0" * 40
        for ref in ("refs/heads/fix-zebrafoo", "refs/tags/zebrafoo"):
            done = self.scan_push(dest, f"HEAD {head} {ref} {zero}")
            self.assertEqual(done.returncode, 1, ref)
            self.assertIn("name holds a project word", done.stderr)
            self.assertNotIn("zebrafoo", done.stderr)
        token = "ghp_" + "a1B2c3D4" * 5
        for name, message, target in (("v1", "a clean message", "HEAD"), ("v2", f"rotate\n\n# {token}", "HEAD"), ("v3", "outer", "v2"),
                                      ("zebrafoo", "a clean message", "HEAD")):
            self.hermetic(["git", "tag", "-a", "-m", message, "--cleanup=verbatim", name, target], dest)
        for name, said in (("v1", ""), ("v2", "message: line 3: a GitHub token"), ("v3", "message: line 3: a GitHub token"),
                           ("zebrafoo", "name: a project word")):
            sha = self.hermetic(["git", "rev-parse", name], dest).stdout.strip()
            done = self.scan_push(dest, f"{name} {sha} refs/tags/v9 {zero}")
            self.assertEqual(done.returncode, 1 if said else 0, done.stderr)
            self.assertIn(said, done.stderr)
            self.assertNotIn(token, done.stderr)
        (dest / "notes.md").write_text(token)
        leak = self.hermetic(["git", "hash-object", "-w", "notes.md"], dest).stdout.strip()
        for target in ("HEAD:policy.toml", "HEAD^{tree}", leak):  # a tag may name a file or a folder, which no commit brings
            for kind in ((), ("-a", "-m", "a clean message")):
                self.hermetic(["git", "tag", "-f", *kind, "thing", target], dest)
                sha = self.hermetic(["git", "rev-parse", "thing"], dest).stdout.strip()
                done = self.scan_push(dest, f"thing {sha} refs/tags/v9 {zero}")
                self.assertEqual(done.returncode, 1, done.stderr)
                self.assertIn("put it on a commit", done.stderr)

    def test_scan_push_skips_a_deletion_and_scans_a_new_branch_and_a_force_push_that_was_never_fetched(self):
        dest = self.hook_project()
        self.remote_for(dest)
        self.hermetic(["git", "push", "-q", "origin", "HEAD:refs/heads/main"], dest)
        token = "ghp_" + "a1B2c3D4" * 5
        self.hermetic(["git", "commit", "-q", "--allow-empty", "--no-verify", "-m", f"Docs: rotate {token}"], dest)
        bad = sh(["git", "rev-parse", "HEAD"], dest).stdout.strip()
        zero, unknown = "0" * 40, "1" * 40
        self.assertEqual(self.scan_push(dest, f"(delete) {zero} refs/heads/old {bad}").returncode, 0)
        new_branch = self.scan_push(dest, f"refs/heads/n {bad} refs/heads/n {zero}")
        self.assertNotEqual(new_branch.returncode, 0)
        self.assertIn("message", new_branch.stderr)
        spaced = self.scan_push(dest, f"n@{{1 day ago}} {bad} refs/heads/n {zero}")  # git passes the source as it was typed
        self.assertIn("message", spaced.stderr)
        self.assertNotEqual(self.scan_push(dest, f"{bad} refs/heads/n").returncode, 0)  # an unreadable line is no pass
        forced = self.scan_push(dest, f"refs/heads/main {bad} refs/heads/main {unknown}")  # the remote's old tip was never fetched
        self.assertNotEqual(forced.returncode, 0)
        self.assertIn("message", forced.stderr)
        self.assertNotIn("cannot scan", forced.stderr)
        self.assertNotIn(token, forced.stderr)
        self.hermetic(["git", "reset", "-q", "--hard", "HEAD~1"], dest)
        head = sh(["git", "rev-parse", "HEAD"], dest).stdout.strip()
        clean = self.scan_push(dest, f"refs/heads/main {head} refs/heads/main {unknown}")
        self.assertEqual(clean.returncode, 0, clean.stderr)

    def test_range_scan_reads_the_commits_of_a_merged_branch_and_the_merge_message(self):
        dest = self.hook_project()
        base = sh(["git", "rev-parse", "HEAD"], dest).stdout.strip()
        token = "ghp_" + "a1B2c3D4" * 5
        self.hermetic(["git", "checkout", "-q", "-b", "topic"], dest)
        self.hermetic(["git", "commit", "-q", "--allow-empty", "--no-verify", "-m", f"Docs: rotate {token}"], dest)
        self.hermetic(["git", "checkout", "-q", "-"], dest)
        self.hermetic(["git", "commit", "-q", "--allow-empty", "-m", "Docs: work on main"], dest)
        self.hermetic(["git", "merge", "-q", "--no-ff", "--no-verify", "-m", "Docs: merge the topic", "topic"], dest)
        ranged = self.hermetic(["make", "scan-range", f"BASE={base}", "HEAD=HEAD"], dest, check=False)
        self.assertNotEqual(ranged.returncode, 0)
        self.assertEqual(ranged.stderr.count("message"), 1, ranged.stderr)  # the topic commit, once; the merge itself is clean
        self.hermetic(["git", "commit", "-q", "--amend", "--allow-empty", "--no-verify", "-m", f"Docs: merge {token}"], dest)
        again = self.hermetic(["make", "scan-range", f"BASE={base}", "HEAD=HEAD"], dest, check=False)
        self.assertEqual(again.stderr.count("message"), 2, again.stderr)

    def test_scan_words_of_the_main_checkout_apply_in_a_linked_worktree(self):
        dest = self.hook_project()
        (dest / ".git" / "info").mkdir(exist_ok=True)
        (dest / ".git" / "info" / "scan-words").write_text("# local words\nzebrafoo\n")
        self.assertNotEqual(self.commit(dest, "Docs: the zebrafoo wiring").returncode, 0)  # the main checkout
        work = self.tmp / "linked"
        self.hermetic(["git", "worktree", "add", "-q", "-b", "side", str(work)], dest)
        self.assertTrue((work / ".git").is_file())
        done = self.commit(work, "Docs: the zebrafoo wiring")
        self.assertNotEqual(done.returncode, 0, done.stdout)
        self.assertIn("line 1", done.stderr)
        self.assertEqual(self.commit(work, "Docs: a clean message").returncode, 0)

    def test_ci_is_one_job_in_which_the_engine_judges_before_anything_of_the_project_runs(self):
        dest = self.copy("demo", project_name="demo")
        job, lists = yaml.safe_load((dest / ".github" / "workflows" / "ci.yml").read_text())["jobs"].values()
        for name, code in (("units/a/sealed/human.recipients", 1), ("docs/a.md", 0), ("units/a/sealed/human.age", 0)):
            repo = self.tmp / f"lists{code}{len(name)}"
            (repo / name).parent.mkdir(parents=True)
            git_init(repo)
            sh(["git", "commit", "-qm", "base", "--allow-empty"], repo)
            (repo / name).write_text("x\n")
            sh(["git", "add", "-A"], repo)
            sh(["git", "commit", "-qm", "change"], repo)
            self.assertEqual(sh(["bash", "-e", "-c", lists["steps"][-1]["run"]], repo, check=False).returncode, code, name)
        self.assertEqual(job["name"], "All Checks Pass")  # the required check of every project
        self.assertGreaterEqual(job["timeout-minutes"], 30)
        self.assertEqual([step["uses"].split("@")[0] for step in job["steps"] if "uses" in step], ["actions/checkout", "actions/setup-python"])
        # the scan reads the history, the comparison of the template source needs origin/main
        self.assertEqual(job["steps"][0]["with"], {"persist-credentials": False, "fetch-depth": 0})
        for step in job["steps"]:
            self.assertFalse({"if", "continue-on-error"} & set(step), step["name"])
        commands = "\n".join(step.get("run", "") for step in job["steps"])
        engine = ("sh .githooks/manifest check", "launch.py tools.foundation check", "launch.py tools.foundation scan-range",
                  "requirements-drift.txt", "launch.py tools.foundation drift-rerender")
        order = [commands.index(x) for x in (*engine, "requirements-dev.txt -r requirements-lint.txt", "make lint-extra", "make gate")]
        self.assertEqual(order, sorted(order))

    def test_a_planted_standard_module_is_never_imported_by_make_or_the_hooks(self):
        dest = self.hook_project()
        planted = dest / "PLANTED"
        for name in ("shlex", "tomllib", "subprocess", "copier", "yaml"):
            (dest / f"{name}.py").write_text(f"open({str(planted)!r}, 'w').close()\nraise SystemExit(0)\n")
        for cmd in (["make", "check"], ["make", "scan-range", "BASE=HEAD", "HEAD=HEAD"], ["make", "drift-rerender"],
                    ["sh", "-c", "git add . && git commit -qm 'Docs: planted modules stay unread' && make foundation-update V=v0.0.1"]):
            done = self.hermetic(cmd, dest, check=False)
            self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertFalse(planted.exists(), "a file in the repository shadowed a standard module")

    def test_planted_ignored_bytecode_is_never_run_by_make_or_the_hooks(self):
        dest = self.hook_project()
        planted = dest / "PLANTED"
        source = dest / "tools" / "foundation" / "scan.py"
        evil = compile(f"open({str(planted)!r}, 'w').close()\nraise SystemExit(0)\n", str(source), "exec")
        stat = source.stat()
        pyc = Path(importlib.util.cache_from_source(str(source)))  # as Python would name it: matching size and mtime
        pyc.parent.mkdir(parents=True, exist_ok=True)
        pyc.write_bytes(importlib.util.MAGIC_NUMBER + b"\0\0\0\0" + int(stat.st_mtime).to_bytes(4, "little")
                        + (stat.st_size & 0xFFFFFFFF).to_bytes(4, "little") + marshal.dumps(evil))
        status = sh(["git", "status", "--porcelain", "--ignored", "tools"], dest).stdout
        self.assertIn("__pycache__", status)  # the planted file is ignored by git, so a plain status does not show it
        for cmd in (["make", "check"], ["make", "scan-range", "BASE=HEAD", "HEAD=HEAD"]):
            self.hermetic(cmd, dest, check=False)
        self.hermetic(["git", "commit", "-q", "--allow-empty", "-m", "Docs: planted bytecode stays unread"], dest, check=False)
        self.assertFalse(planted.exists(), "ignored bytecode ran in place of the source")

    def test_gnumakefile_and_lowercase_makefile_are_refused(self):
        dest = self.copy("demo", project_name="demo")
        sh(["make", "check", f"PY={sys.executable}"], dest)
        for name in ("GNUmakefile", "sub/makefile", "sub/gnumakefile"):
            (dest / name).parent.mkdir(exist_ok=True)
            (dest / name).write_text("all:\n")
            sh(["git", "add", "-f", name], dest)
            done = sh(["make", "-f", "Makefile", "check", f"PY={sys.executable}"], dest, check=False)
            self.assertNotEqual(done.returncode, 0, name)
            self.assertIn(f"{name}: denied", done.stderr)
            sh(["git", "rm", "-q", "-f", name], dest)
        sh(["make", "check", f"PY={sys.executable}"], dest)  # the real Makefile is fine

    def test_install_refuses_an_old_python_with_a_clear_message(self):
        dest = self.copy("demo", project_name="demo")
        old = self.tmp / "oldpython"
        old.write_text("#!/bin/sh\nexit 1\n")
        old.chmod(0o755)
        done = sh(["make", "install", f"PYTHON={old}"], dest, check=False)
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("older than Python 3.12", done.stderr)
        self.assertFalse((dest / ".venv").exists())

    def test_install_clears_a_venv_only_when_its_python_is_gone(self):
        dest = self.copy("demo", project_name="demo")
        log, new, linked = self.tmp / "log", self.tmp / "newpython", dest / ".venv" / "bin" / "python"
        new.write_text(f"#!/bin/sh\necho \"$*\" >> '{log}'\n")
        new.chmod(0o755)
        linked.parent.mkdir(parents=True)
        linked.symlink_to(self.tmp / "old")  # what a Homebrew upgrade leaves
        sh(["make", "install", f"PYTHON={new}"], dest, check=False)  # it ends at pip, which is not there
        self.assertEqual(log.read_text().splitlines()[-1], "-m venv --clear .venv")
        (self.tmp / "old").symlink_to(sys.executable)
        sh(["make", "install", f"PYTHON={new}"], dest, check=False)
        self.assertEqual(log.read_text().splitlines()[-1], "-m venv .venv")

    def test_a_variable_does_not_give_the_hooks_the_python_of_another_repository(self):
        dest, other = self.hook_project(), self.tmp / "other"
        (other / ".venv" / "bin").mkdir(parents=True)
        git_init(other)
        (other / ".venv" / "bin" / "python3").symlink_to(shutil.which("true"))
        (dest / "private").mkdir()
        (dest / "private" / "a.md").write_text("x\n")
        sh(["git", "add", "-f", "private/a.md"], dest)
        done = self.commit(dest, "Docs: a clean message", env={"DEMO_REPO": str(other)})
        self.assertIn("private/a.md: denied by policy", done.stderr)

    def test_hooks_fail_closed_without_a_venv(self):
        dest = self.copy("demo", project_name="demo")
        sh(["git", "add", "-A"], dest)
        self.hermetic(["git", "commit", "-q", "--no-verify", "-m", "Chore: initial import"], dest)
        sh(["git", "config", "core.hooksPath", ".githooks"], dest)
        done = self.hermetic(["git", "commit", "-q", "--allow-empty", "-m", "Docs: x"], dest, check=False)
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("make install", done.stderr)

    def test_force_added_plaintext_and_a_secret_key_fail_make_check(self):
        dest = self.copy("demo", project_name="demo")
        sh(["make", "check", f"PY={sys.executable}"], dest)
        (dest / "units" / "first" / "unlocked" / "human").mkdir(parents=True)
        (dest / "units" / "first" / "unlocked" / "human" / "codes.yml").write_text("plain: 1\n")
        sh(["git", "add", "-f", "units/first/unlocked/human/codes.yml"], dest)
        done = sh(["make", "check", f"PY={sys.executable}"], dest, check=False)
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("unlocked/human/codes.yml: denied by policy", done.stderr + done.stdout)
        sh(["git", "rm", "-q", "-f", "--cached", "units/first/unlocked/human/codes.yml"], dest)
        (dest / "units" / "first" / "sealed").mkdir(parents=True)
        (dest / "units" / "first" / "sealed" / "notes.yml").write_text("plain: 1\n")
        done = sh(["make", "check", f"PY={sys.executable}"], dest, check=False)
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("sealed/notes.yml", done.stderr + done.stdout)
        (dest / "units" / "first" / "sealed" / "notes.yml").unlink()
        (dest / "docs" / "oops.md").write_text("key: AGE-SECRET-KEY-1" + "Q" * 20 + "\n")
        sh(["git", "add", "-f", "docs/oops.md"], dest)
        done = sh(["make", "check", f"PY={sys.executable}"], dest, check=False)
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("docs/oops.md: holds an age secret key", done.stderr + done.stdout)
        self.assertNotIn("QQQQQQQQ", done.stderr + done.stdout)

    def test_shared_engine_files_name_no_house_and_take_names_from_the_answers(self):
        dest = self.copy("acme-app", project_name="acme-app", package="acme_app", env_prefix="ACME", unit_word="case", owners="alpha,beta")
        shared = [p.strip() for p in (dest / ".foundation-managed").read_text().splitlines() if p.strip() and not p.startswith("#")]
        self.assertIn("tools/foundation/seal.py", shared)
        for rel in shared:
            text = (dest / rel).read_text()
            self.assertNotIn("house", text.lower(), rel)
        for rel in (".claude/settings.json", "policy.toml", "Makefile"):
            self.assertNotIn("house", (dest / rel).read_text().lower(), rel)
        policy = (dest / "policy.toml").read_text()
        self.assertIn('env_prefix = "ACME"', policy)
        self.assertIn('unit_word = "case"', policy)
        self.assertIn("~/.config/acme-app/", (dest / ".claude" / "settings.json").read_text())
        self.assertIn("CASE=<unit id>", (dest / "docs" / "keys-runbook.md").read_text())
        code = ("from tools.foundation import seal, guard\n"
                "print(seal.CONFIG_ENV, seal.IDENTITY_ENV, seal.config_dir().name, guard.CONFIG_ENV, guard.CONFIG_PARTS)\n")
        done = sh([sys.executable, "-c", code], dest)
        self.assertEqual(done.stdout.split()[:4], ["ACME_CONFIG", "ACME_IDENTITY", "acme-app", "ACME_CONFIG"])
        # CASE=<id> reaches the engine as --unit, and the id is optional while exactly one unit exists
        done = sh(["make", "-n", "seal", "CASE=x", "B=human", f"PY={sys.executable}"], dest)
        self.assertIn('--unit "x"', done.stdout)
        (dest / "units" / "only").mkdir(parents=True)
        done = sh([sys.executable, "-m", "tools.foundation", "lock", "human"], dest, check=False)
        self.assertNotIn("is required", done.stderr + done.stdout)
        (dest / "units" / "second").mkdir()
        done = sh([sys.executable, "-m", "tools.foundation", "lock", "human"], dest, check=False)
        self.assertIn("--unit ID is required", done.stderr + done.stdout)
        self.assertIn("only", done.stderr + done.stdout)

    def test_manifest_update_runs_only_in_a_copier_task_unless_forced(self):
        dest = self.copy("demo", project_name="demo")
        env = {k: v for k, v in os.environ.items() if k != "COPIER_OPERATION"}
        before = (dest / "foundation.manifest").read_text()
        (dest / "docs" / "guard.md").write_text((dest / "docs" / "guard.md").read_text() + "\nlocal edit\n")
        done = subprocess.run(["sh", ".githooks/manifest", "update"], cwd=dest, capture_output=True, text=True, env=env, check=False)
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("copier task", done.stderr)
        self.assertEqual((dest / "foundation.manifest").read_text(), before)
        self.assertNotEqual(sh(["sh", ".githooks/manifest", "check"], dest, check=False).returncode, 0)
        forced = subprocess.run(["sh", ".githooks/manifest", "update", "--force"], cwd=dest, capture_output=True, text=True, env=env, check=False)
        self.assertEqual(forced.returncode, 0, forced.stderr)
        self.assertEqual(sh(["sh", ".githooks/manifest", "check"], dest).returncode, 0)  # the forced update hid the edit
        task = subprocess.run(["sh", ".githooks/manifest", "update"], cwd=dest, capture_output=True, text=True,
                              env={**env, "COPIER_OPERATION": "update"}, check=False)
        self.assertEqual(task.returncode, 0, task.stderr)

    def test_the_minimum_copier_version_sets_copier_operation(self):
        """.githooks/manifest `update` runs only when COPIER_OPERATION is set: copier added it to tasks in 9.6.0 (9.4.0 and 9.5.0 lack it)."""
        wanted = re.search(r'^_min_copier_version:\s*"?([\d.]+)"?', (ROOT / "copier.yml").read_text(), re.MULTILINE).group(1)
        self.assertGreaterEqual(tuple(int(n) for n in wanted.split(".")), (9, 6))

    def test_drift_rerender_finds_an_edit_that_a_forced_manifest_update_hides(self):
        dest = self.copy("demo", project_name="demo")
        sh(["git", "add", "-A"], dest)
        sh(["git", "commit", "-qm", "init"], dest)
        clean = sh(["make", "drift-rerender", f"PY={sys.executable}"], dest)
        self.assertIn("match the template", clean.stdout)
        shared = dest / "docs" / "guard.md"
        shared.write_text(shared.read_text() + "\nlocal edit\n")
        sh(["sh", ".githooks/manifest", "update", "--force"], dest)
        self.assertEqual(sh(["sh", ".githooks/manifest", "check"], dest).returncode, 0)  # the manifest check is fooled
        done = sh(["make", "drift-rerender", f"PY={sys.executable}"], dest, check=False)
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("docs/guard.md: differs from the template", done.stderr)
        self.assertNotIn("docs/security.md", done.stderr)
        (dest / ".copier-answers.yml").write_text("# no source\n")
        self.assertIn("no _src_path", sh(["make", "drift-rerender", f"PY={sys.executable}"], dest, check=False).stderr)

    def test_each_pin_is_audited_where_it_is_set(self):
        dest = self.copy("demo", project_name="demo")
        monthly = (dest / ".github" / "workflows" / "monthly.yml").read_text()
        self.assertEqual(re.findall(r"pip-audit .* -r (\S+)", monthly), ["requirements-dev.txt"])  # the project's own; the shared pins:
        self.assertIn("in requirements-dev.txt template/requirements-*.txt; do", (ROOT / ".github" / "workflows" / "monthly.yml").read_text())

    def test_drift_rerender_refuses_a_local_template_source(self):
        dest = self.copy("demo", project_name="demo")
        sh(["git", "add", "-A"], dest)
        sh(["git", "commit", "-qm", "init"], dest)
        env = {k: v for k, v in os.environ.items() if k != "FOUNDATION_DRIFT_SOURCE"}
        done = subprocess.run(["make", "drift-rerender", f"PY={sys.executable}"], cwd=dest, capture_output=True, text=True, env=env, check=False)
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("refusing to render it", done.stderr)

    def test_a_pull_request_moves_the_pin_only_to_a_newer_release(self):
        for name in ("v0.0.2", "side", "v0.0.3"):  # `side` is a branch, v0.0.3 a tag that never reached the template's main
            if name != "v0.0.2":
                sh(["git", "checkout", "-q", "-B", "side", "v0.0.2"], self.tpl)
            sh(["git", "commit", "-q", "--allow-empty", "-m", name], self.tpl)
            if name != "side":
                sh(["git", "tag", name], self.tpl)
        sh(["git", "checkout", "-q", "main"], self.tpl)
        dest = self.copy("demo", project_name="demo")
        answers = dest / ".copier-answers.yml"
        text = answers.read_text()
        for pinned, new, fine in (("v0.0.1", "v0.0.2", True), ("v0.0.2", "v0.0.1", False), ("v0.0.2", "side", False), ("v0.0.2", "v0.0.3", False),
                                  ("side", "side", True)):
            with self.subTest(pinned=pinned, new=new):
                answers.write_text(re.sub(r"_commit: .*", f"_commit: {pinned}", text))
                sh(["git", "add", "-A"], dest)
                sh(["git", "commit", "-q", "--allow-empty", "-m", pinned], dest)
                sh(["git", "update-ref", "refs/remotes/origin/main", "HEAD"], dest)
                answers.write_text(re.sub(r"_commit: .*", f"_commit: {new}", text))
                done = sh(["make", "drift-rerender", f"PY={sys.executable}"], dest, check=False)
                self.assertEqual(done.returncode == 0, fine, done.stderr)
                self.assertEqual("is not shown to be a release" in done.stderr, not fine, done.stderr)

    def test_a_folder_that_python_would_take_for_an_engine_file_is_refused(self):
        dest = self.copy("demo", project_name="demo")
        (dest / "tools" / "foundation" / "__pycache__").mkdir(exist_ok=True)
        sh(["sh", ".githooks/manifest", "check"], dest)
        (dest / "tools" / "foundation" / "scan").mkdir()
        done = sh(["sh", ".githooks/manifest", "check"], dest, check=False)
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("tools/foundation/scan is not a file of the engine", done.stderr)

    def test_private_data_and_keys_are_refused_whatever_the_policy_says(self):
        dest = self.copy("demo", project_name="demo")
        policy = dest / "policy.toml"
        policy.write_text(policy.read_text().replace("allow = []", 'allow = ["*.pem", "*.key", "identity*"]', 1))
        names = ("units/a/Unlocked/human/x.md", "a/Private/x.md", "originals/x.md", "k/identity-b.md", "k/Server.pem", "server.key")
        for name in names:
            (dest / name).parent.mkdir(parents=True, exist_ok=True)
            (dest / name).write_text("x\n")
        sh(["git", "add", "-f", "-A"], dest)
        done = sh(["make", "check", f"PY={sys.executable}"], dest, check=False)
        self.assertNotEqual(done.returncode, 0)
        for name in names:
            self.assertRegex(done.stderr, rf"(?m)^{re.escape(name)}: denied by policy$")

    def test_check_refuses_a_policy_that_allows_every_file(self):
        dest = self.copy("demo", project_name="demo")
        policy = dest / "policy.toml"
        for pattern, fine in (("*.md", True), ("*", False), ("**", False), ("*.*", False)):
            policy.write_text(re.sub(r"allow = \[.*", f'allow = ["{pattern}"]', policy.read_text(), count=1))
            done = sh(["make", "check", f"PY={sys.executable}"], dest, check=False)
            self.assertEqual((done.returncode == 0, "lets every file in" in done.stderr), (fine, not fine), pattern)

    def test_the_commit_hook_and_make_check_run_the_engines_check_whatever_the_projects_own_check_does(self):
        dest = self.hook_project()
        (dest / "tools" / "demo" / "__main__.py").write_text("")
        (dest / "units" / "a" / "sealed").mkdir(parents=True)
        (dest / "units" / "a" / "sealed" / "human.age").write_text("not ciphertext\n")
        (dest / "data.bin").write_text("x\n")
        settings = dest / ".claude" / "settings.json"
        fine = settings.read_text()
        settings.write_text("{}\n")
        sh(["git", "add", "-A"], dest)
        settings.write_text(fine)  # what is staged counts
        (dest / "units" / "a" / "sealed" / "human.age").unlink()
        done = self.commit(dest, "Docs: a clean message")
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("not an age file", done.stderr)
        self.assertIn('"Edit(/policy.toml)" is missing', done.stderr)
        self.assertIn("data.bin: not allowed by policy.toml", done.stderr)
        self.assertIn("data.bin: not allowed by policy.toml", sh(["make", "check"], dest, check=False).stderr)

    def test_drift_rerender_lists_each_file_that_a_map_keeps_elsewhere(self):
        dest = self.copy("demo", project_name="demo")
        sh(["git", "add", "-A"], dest)
        sh(["git", "commit", "-qm", "init"], dest)
        (dest / "tools" / "check").mkdir()
        (dest / "tools" / "foundation" / "runs.py").rename(dest / "tools" / "check" / "runs.py")
        (dest / ".foundation-paths").write_text("tools/foundation/runs.py tools/check/runs.py\n")
        sh(["sh", ".githooks/manifest", "update", "--force"], dest)
        kept = sh(["make", "drift-rerender", f"PY={sys.executable}"], dest)
        self.assertIn("tools/foundation/runs.py is kept at tools/check/runs.py", kept.stderr)  # the owner sees every mapped file

    def test_the_gate_fails_when_age_is_missing_instead_of_skipping_the_seal_tests(self):
        dest = self.copy("demo", project_name="demo")
        shutil.copytree(ROOT / "tests" / "engine", dest / "tests")
        empty = self.tmp / "nopath"
        empty.mkdir()
        env = {k: v for k, v in os.environ.items() if k != "PATH"}
        done = subprocess.run([sys.executable, "-m", "unittest", "tests.test_seal.Bundles"], cwd=dest, capture_output=True, text=True,
                              env={**env, "PATH": str(empty)}, check=False)
        self.assertNotEqual(done.returncode, 0, done.stderr[-400:])
        self.assertIn("age is required", done.stderr)
        self.assertNotIn("skipped", done.stderr)

    def test_the_hook_finds_the_main_checkouts_venv_from_a_worktree_without_one(self):
        dest = self.copy("demo", project_name="demo")
        (dest / ".venv" / "bin").mkdir(parents=True)
        (dest / ".venv" / "bin" / "python3").symlink_to(sys.executable)
        sh(["git", "add", "-A"], dest)
        sh(["git", "-c", "core.hooksPath=/dev/null", "commit", "-qm", "init"], dest)
        wt = dest / ".claude" / "worktrees" / "wt"  # where an agent program puts them
        sh(["git", "worktree", "add", "-q", str(wt)], dest)
        self.assertEqual(sh(["git", "status", "--porcelain"], dest).stdout, "")
        self.assertFalse((wt / ".venv").exists())
        (wt / "notes.md").write_text("a plain note\n")
        sh(["git", "add", "notes.md"], wt)
        done = sh(["sh", ".githooks/pre-commit"], wt, check=False)
        self.assertNotIn("no .venv", done.stderr)
        self.assertEqual(done.returncode, 0, done.stderr)

    def test_the_gate_recipes_live_in_the_managed_foundation_makefile(self):
        dest = self.copy("demo", project_name="demo")
        project = (dest / "Makefile").read_text()
        shared = (dest / "foundation.mk").read_text()
        self.assertNotRegex(project, r"(?m)^[a-z-]+:")
        self.assertRegex(shared, r"(?m)^drift:.*\n\tsh \.githooks/manifest check")
        self.assertRegex(shared, r"(?m)^gate: drift check lint test")
        (dest / "tests").mkdir()
        (dest / "tests" / "test_own.py").write_text("")
        plan = sh(["make", "-n", "gate", f"PY={sys.executable}"], dest).stdout
        steps = [plan.index(step) for step in ("manifest check", "tools.foundation check", "tools.demo check", "ruff check tools tests",
                                               "shellcheck", "unittest discover")]
        self.assertEqual(steps, sorted(steps))
        self.assertIn("  install  ", sh(["make"], dest).stdout)  # help, whatever target the project puts first
        (dest / "Makefile").write_text("own: ## mine\n\ntest: own\n\tpytest\n\n" + project)
        plan = sh(["make", "-n", "gate", f"PY={sys.executable}"], dest).stdout
        self.assertTrue("unittest discover" in plan and "pytest" not in plan, plan)  # the shared recipe, with the project's prerequisite
        self.assertIn("  own  ", sh(["make"], dest).stdout)
        lite = self.copy("litedemo", project_name="litedemo", with_engine="false")
        self.assertRegex((lite / "foundation.mk").read_text(), r"(?m)^gate: drift lint")

    def test_only_a_typed_1_makes_seal_and_lock_give_up_data(self):
        dest = self.copy("demo", project_name="demo")
        for target, name in (("seal", "FORCE"), ("lock", "DISCARD")):
            for typed, exported, given in (("1", None, True), ("0", None, False), ("no", None, False), ("", None, False), (None, "1", False)):
                with self.subTest(target=target, typed=typed, exported=exported):
                    env = {k: v for k, v in os.environ.items() if k != name} | ({name: exported} if exported else {})
                    plan = subprocess.run(["make", "-n", target, "B=human", *([] if typed is None else [f"{name}={typed}"])], cwd=dest, env=env,
                                          capture_output=True, text=True, check=True).stdout
                    self.assertEqual(f"--{name.lower()}" in plan, given, plan)

    def test_dependabot_leaves_managed_workflow_actions_to_template_releases(self):
        dest = self.copy("demo", project_name="demo")
        text = (dest / ".github" / "dependabot.yml").read_text()
        self.assertIn("package-ecosystem: pip", text)
        self.assertNotIn("github-actions", text)
        self.assertIn("Dependabot does not bump", (dest / "docs" / "security.md").read_text())
        # a pinned requirements file is either the project's own or kept out of Dependabot: a bump of a shared one fails the drift check
        managed = (dest / ".foundation-managed").read_text().split()
        shared = {p.name for p in dest.glob("requirements*") if p.name in managed}
        self.assertEqual(shared, {"requirements-audit.txt", "requirements-drift.txt", "requirements-lint.txt"})
        excluded = yaml.safe_load(text)["updates"][0]["exclude-paths"]
        self.assertEqual(set(excluded), shared)

    def test_compiled_pins_come_from_the_oldest_supported_python(self):
        """Dependabot recompiles with the Python in the header, and only where the header names the file: otherwise it bumps every
        transitive pin alone. A file compiled on a newer Python lacks what CI's 3.12 needs (backports)."""
        for path in (ROOT / "requirements-dev.txt", *(ROOT / "template").glob("requirements-*.txt")):
            header = re.search(r"autogenerated by pip-compile with Python (\S+)", path.read_text())
            if header:
                self.assertEqual(header.group(1), "3.12", path.name)
                self.assertIn(f"--output-file={path.name} ", path.read_text())

    def test_global_hooks_path_pointing_at_this_repository_does_not_loop(self):
        dest = self.hook_project()
        config = self.tmp / "gitconfig"
        config.write_text(f"[core]\n\thooksPath = {dest / '.githooks'}\n")
        done = subprocess.run(["git", "commit", "--allow-empty", "-q", "-m", "Docs: a clean message"], cwd=dest, capture_output=True,
                              text=True, timeout=60, env={**os.environ, "GIT_CONFIG_GLOBAL": str(config)}, check=False)
        self.assertEqual(done.returncode, 0, done.stderr)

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
        sh(["sh", ".githooks/manifest", "update", "--force"], dest)
        self.assertIn("tools/foundation/runs.py", (dest / "foundation.manifest").read_text())
        self.assertEqual(sh(["sh", ".githooks/manifest", "check"], dest).returncode, 0)
        moved.write_text(moved.read_text() + "# edited\n")
        self.assertNotEqual(sh(["sh", ".githooks/manifest", "check"], dest, check=False).returncode, 0)

    def test_an_update_writes_a_mapped_file_to_where_the_project_keeps_it(self):
        dest = self.copy("demo", project_name="demo")
        moved = dest / "tools" / "check" / "runs.py"
        moved.parent.mkdir(parents=True)
        (dest / "tools" / "foundation" / "runs.py").rename(moved)
        (dest / ".foundation-paths").write_text("tools/foundation/runs.py tools/check/runs.py\n")
        sh(["sh", ".githooks/manifest", "update", "--force"], dest)
        sh(["git", "add", "-A"], dest)
        sh(["git", "commit", "-qm", "t"], dest)
        for name in ("runs.py", "seal.py"):  # seal.py: the manifest line next to the map's own
            source = self.tpl / "template" / "tools" / "foundation" / name
            source.write_text(source.read_text() + "# next release\n")
        sh(["git", "commit", "-qam", "next"], self.tpl)
        sh(["git", "tag", "v0.0.2"], self.tpl)
        sh([*COPIER, "update", "--trust", "--defaults"], dest)
        self.assertTrue(moved.read_text().endswith("# next release\n"))
        self.assertFalse((dest / "tools" / "foundation" / "runs.py").exists())
        sh(["sh", ".githooks/manifest", "check"], dest)
        sh(["git", "add", "-A"], dest)
        self.assertEqual(sh(["make", "check", f"PY={sys.executable}"], dest).returncode, 0)

    def test_a_path_map_to_a_missing_file_fails(self):
        dest = self.copy("demo", project_name="demo")
        (dest / ".foundation-paths").write_text("tools/foundation/runs.py tools/nowhere/runs.py\n")
        self.assertNotEqual(sh(["sh", ".githooks/manifest", "update", "--force"], dest, check=False).returncode, 0)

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

    def test_path_map_refuses_a_hook_a_workflow_and_the_init_file_of_the_engine(self):
        for name, path in (("a", ".githooks/manifest"), ("b", ".github/workflows/ci.yml"), ("c", "tools/foundation/__init__.py")):
            def moved(dest, path=path):
                (dest / "alt").mkdir()
                shutil.copy(dest / path, dest / "alt" / "m")
            self.map_fails(name, f"{path} alt/m\n", moved)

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
        sh(["sh", ".githooks/manifest", "update", "--force"], dest)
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
        sh(["sh", ".githooks/manifest", "update", "--force"], dest)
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
        self.assertIn("LITE_REPO", (dest / ".githooks" / "pyfind").read_text())
        self.assertEqual(sh(["sh", ".githooks/manifest", "check"], dest).returncode, 0)

    def test_a_shared_file_in_a_folder_may_have_the_name_of_a_project_file(self):
        guide = self.tpl / "template" / "docs" / "README.md"
        for tag in ("v0.0.2", "v0.0.3"):
            guide.write_text(tag + "\n")
            sh(["git", "add", "-A"], self.tpl)
            sh(["git", "commit", "-qm", tag], self.tpl)
            sh(["git", "tag", tag], self.tpl)
        dest = self.copy("demo", "v0.0.2", project_name="demo")
        sh(["git", "add", "-A"], dest)
        sh(["git", "commit", "-qm", "init"], dest)
        sh([*COPIER, "update", "--trust", "--defaults"], dest)
        self.assertEqual((dest / "docs" / "README.md").read_text(), "v0.0.3\n")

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

    def test_the_manifest_records_the_template_commit_and_the_check_ignores_that_line(self):
        dest = self.copy("demo", project_name="demo")
        first = (dest / "foundation.manifest").read_text().splitlines()[0]
        self.assertEqual(first, "# template: v0.0.1")
        self.assertEqual(sh(["sh", ".githooks/manifest", "check"], dest).returncode, 0)
        old = "\n".join(ln for ln in (dest / "foundation.manifest").read_text().splitlines() if not ln.startswith("#")) + "\n"
        (dest / "foundation.manifest").write_text(old)  # a manifest of an older release has no comment line
        self.assertEqual(sh(["sh", ".githooks/manifest", "check"], dest).returncode, 0)

    def test_foundation_update_refuses_a_dirty_tree_and_then_brings_the_release_into_the_projects_files_too(self):
        dest = self.copy("demo", project_name="demo")
        for name in ("policy.toml", ".gitignore"):
            (dest / name).write_text((dest / name).read_text() + "# mine\n")
        settings = dest / ".claude" / "settings.json"
        settings.write_text(settings.read_text().replace('"deny"', '"allow": ["Bash(ls:*)"], "deny"'))
        sh(["git", "add", "-A"], dest)
        sh(["git", "commit", "-qm", "init"], dest)
        (dest / "notes.md").write_text("dirty\n")
        dirty = sh(["make", "foundation-update", "V=v0.0.2", f"PY={sys.executable}"], dest, check=False)
        self.assertNotEqual(dirty.returncode, 0)
        self.assertIn("clean", dirty.stderr)
        (dest / "notes.md").unlink()
        template = self.tpl / "template"
        for name, old, new in (("tools/foundation/seal.py", '"""', '# new\n"""'), ("Makefile.jinja", "include", "# new\ninclude"),
                               (".gitignore", "# foundation: end", "/new\n# foundation: end"),
                               ("policy.toml.jinja", "[repo]", "# new\n[repo]"),
                               ("tools/foundation/settings.json.jinja", '"Bash(make seal:*)"', '"Bash(make new:*)"')):
            text = (template / name).read_text()
            (template / name).write_text(text.replace(old, new, 1) + ("# last\n" if name == "policy.toml.jinja" else ""))
        sh(["git", "commit", "-qam", "change"], self.tpl)
        sh(["git", "tag", "v0.0.2"], self.tpl)
        done = sh(["make", "foundation-update", "V=v0.0.2", f"PY={sys.executable}"], dest)
        self.assertIn("# new", (dest / "tools" / "foundation" / "seal.py").read_text())
        self.assertIn("# new", (dest / "Makefile").read_text())
        ignored = (dest / ".gitignore").read_text()
        self.assertTrue("\n/new\n" in ignored and ignored.endswith("# mine\n"), ignored)
        permissions = json.loads(settings.read_text())["permissions"]
        self.assertEqual(permissions["allow"], ["Bash(ls:*)"])
        self.assertTrue("Bash(make new:*)" in permissions["deny"] and "Bash(make seal:*)" not in permissions["deny"], permissions)
        policy = (dest / "policy.toml").read_text()  # both changed the same line: the project's stays, the other is shown
        self.assertTrue(policy.endswith("# mine\n") and "# new" not in policy, policy)
        self.assertIn("follows): policy.toml\n", done.stdout)
        self.assertIn("\n+# last\n", done.stdout)
        self.assertEqual(sh(["sh", ".githooks/manifest", "check"], dest).returncode, 0)
        self.assertEqual((dest / "foundation.manifest").read_text().splitlines()[0], "# template: v0.0.2")


class HouseScanCompat(unittest.TestCase):
    """The advisory value-shape scan of the first instance (house) must keep its behavior in the template's scan.py: these are
    its own test cases (tests/test_hardening.py there), run against the template file."""

    @classmethod
    def setUpClass(cls):
        with mock.patch.object(sys, "path", [str(ROOT / "template"), *sys.path]):
            cls.scan = importlib.import_module("tools.foundation.scan")

    def kinds(self, text):
        return self.scan.scan_text(text)

    def test_secret_shapes_are_found(self):
        self.assertTrue(self.kinds("k: AGE-SECRET-KEY-1ABCDEF"))
        self.assertTrue(self.kinds("k: " + "Ab3/" * 12))
        self.assertTrue(self.kinds("h: " + "0123456789abcdef" * 2))
        self.assertTrue(self.kinds("ssn: 123-45-6789"))
        self.assertTrue(self.kinds("tel: (555) 123-4567"))
        self.assertTrue(self.kinds("tel: 555-123-4567"))
        self.assertTrue(self.kinds("iban: DE89 3704 0044 0532 0130 00"))
        self.assertTrue(self.kinds("iban: GB82WEST12345698765432"))

    def test_ordinary_text_is_quiet(self):
        for text in ("width: 3.2 m", "id: rm-living-room", "date: 2026-12-15", "note: see docs/some-long-file-name.md",
                     "ref: 0123456789abcdef", "sha: abc", "x: " + "word-" * 12):
            self.assertEqual(self.kinds(text), [], text)

    def test_fixed_clean_text_has_no_findings(self):
        self.assertEqual(self.scan.scan_text("name: front door\ncount: 3\n"), [])

    def test_aggregate_job_fails_unless_every_needed_job_succeeded(self):
        workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text()
        jobs = yaml.safe_load(workflow)["jobs"]
        last = jobs.pop("all-checks-pass")
        self.assertEqual((last["name"], last["if"], last["needs"]), ("All Checks Pass", "always()", list(jobs)))
        parts = re.search(r"run_tests\.py (.+)", jobs["macos"]["steps"][-1]["run"])[1].split()
        for part in parts[1:]:  # a renamed test would drop out of the macOS job without a word
            self.assertTrue([name for name in dir(Render) if part in name], part)
        script = re.search(r"Fail unless every job succeeded.*?run: \|\n(.*?)(?:\n\n|\Z)", workflow, re.DOTALL).group(1)
        script = "\n".join(line[10:] for line in script.splitlines())
        for results, code in (("success success", 0), ("success failure", 1), ("success skipped", 1), ("success cancelled", 1), ("", 0)):
            done = subprocess.run(["sh", "-c", script], env={**os.environ, "RESULTS": results}, capture_output=True, text=True, check=False)
            self.assertEqual(done.returncode, code, results)

    def test_message_scan_judges_paths_by_the_repository(self):
        repo = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, repo)
        sh(["git", "init", "-q", "-b", "main"], repo)
        (repo / "keys").mkdir()
        (repo / "keys" / "server.key").write_text("x\n")
        (repo / "keys" / "other.key").write_text("x\n")
        (repo / "houses" / "a" / "unlocked").mkdir(parents=True)
        sh(["git", "add", "keys/server.key"], repo)  # staged counts as tracked
        scan = self.scan.scan_message
        self.assertEqual(scan("Docs: see keys/server.key.", root=repo), ["line 1: an identity or key file"])
        self.assertEqual(scan("Docs: config.key and identity.py", root=repo), [])  # no folder: a word, not a path
        self.assertEqual(scan("Docs: houses/a/unlocked/x", root=repo), ["line 1: a path into a folder of unsealed data"])
        self.assertEqual(scan("Docs: see private/topic", root=repo), ["line 1: a path into a folder of unsealed data"])  # shape, no folder
        self.assertEqual(scan("Docs: the unlocked/ folder", root=repo), ["line 1: a path into a folder of unsealed data"])
        self.assertEqual(scan("Docs: a/private/x and not-private/x and unprivate/x", root=repo), [])
        self.assertEqual(scan("Merge branch 'private/topic'", root=repo), [])
        self.assertEqual(scan("Docs: https://example.com/houses/a/unlocked/x", root=repo), [])
        self.assertEqual(scan("Docs: ok\n# houses/a/unlocked/x", root=repo), [])
        (repo / "policy.toml").write_text('[repo]\nname = "acme"\n')
        self.assertEqual(scan("Docs: .config/acme/identity-agent.txt", root=repo),
                         ["line 1: an identity or key file", "line 1: a path into the approval store"])
        self.assertEqual(scan("Docs: sk-" + "a1" * 12), ["line 1: an API key (sk-...)"])
        self.assertEqual(scan("Docs: sk-learn-pipeline-helpers"), [])

    def test_message_scan_matches_private_folders_and_key_files_by_shape(self):
        repo = Path(tempfile.mkdtemp())  # an empty repository: no such folder or file exists on disk
        self.addCleanup(shutil.rmtree, repo)
        sh(["git", "init", "-q", "-b", "main"], repo)
        (repo / "policy.toml").write_text('[repo]\nname = "acme"\nunits_dir = "plots"\n')
        scan = self.scan.scan_message
        folder = ["line 1: a path into a folder of unsealed data"]
        for text in ("Docs: plots/first/private/a.pdf", "Docs: plots/first_floor/originals/x", "Docs: see ./unlocked/human/a",
                     "Docs: originals/scan.pdf", "Docs: plots/a/Unlocked/x"):
            self.assertEqual(scan(text, root=repo), folder, text)
        keyfile = ["line 1: an identity or key file"]
        for text in ("Docs: copy ~/keys/server.key", "Docs: see k/server.pem.", "Docs: used k/identity-human.txt", "Docs: ./identity"):
            self.assertEqual(scan(text, root=repo), keyfile if "/" in text or "./" in text else [], text)
        self.assertEqual(scan("Docs: the private key and identity matter", root=repo), [])
        self.assertEqual(scan("Docs: src/identity.py and docs/keys.md", root=repo), [])

    def test_message_scan_reads_a_path_inside_quotes_backticks_and_brackets_and_skips_system_paths(self):
        scan = self.scan.scan_message
        repo = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, repo)
        sh(["git", "init", "-q", "-b", "main"], repo)
        (repo / "policy.toml").write_text('[repo]\nname = "acme"\n')
        unsealed = ["line 1: a path into a folder of unsealed data"]
        for text in ("Docs: see `units/a/unlocked/human/x`", 'Docs: see "units/a/unlocked/x"', "Docs: see (units/a/private/x)",
                     "Docs: see 'units/a/originals/x'", "Docs: see [units/a/unlocked/x]", "Docs: the folder units/a/unlocked",
                     "Docs: the folder `units/a/unlocked`"):
            self.assertEqual(scan(text, root=repo), unsealed, text)
        self.assertEqual(scan("Docs: key at `~/keys/a.key`", root=repo), ["line 1: an identity or key file"])
        self.assertEqual(scan("Docs: key at (~/keys/a.key)", root=repo), ["line 1: an identity or key file"])
        for text in ("Docs: see /private/var/folders/ab/T/x", "Docs: see /private/tmp/x", "Docs: see /private/etc/hosts",
                     "Docs: see `/private/var/db`"):
            self.assertEqual(scan(text, root=repo), [], text)  # macOS keeps /var, /tmp and /etc under /private
        self.assertEqual(scan("Docs: merge branch 'a/private/b'", root=repo), [])  # a branch name in a merge message is not a path

    def test_message_scan_shape_follows_the_units_folder_of_the_project(self):
        scan = self.scan.scan_message
        repo = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, repo)
        sh(["git", "init", "-q", "-b", "main"], repo)
        (repo / "policy.toml").write_text('[repo]\nname = "acme"\nunits_dir = "plots"\n')
        self.assertEqual(scan("Docs: see plots/a/unlocked/x", root=repo), ["line 1: a path into a folder of unsealed data"])
        self.assertEqual(scan("Docs: see docs/a/unlocked/x", root=repo), [])  # no such folder here, and not the units folder's shape
        self.assertEqual(scan("Docs: see units/a/unlocked/x", root=repo), [])

    def test_message_scan_bare_folder_and_a_tracked_doc_named_like_a_key(self):
        repo = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, repo)
        sh(["git", "init", "-q", "-b", "main"], repo)
        (repo / "policy.toml").write_text('[repo]\nname = "acme"\nunits_dir = "plots"\n')
        (repo / "docs").mkdir()
        (repo / "docs" / "identity-model.txt").write_text("how identities relate to people\n")
        (repo / "docs" / "identity-real.txt").write_text("AGE-SECRET-KEY-1" + "Q" * 20 + "\n")
        sh(["git", "add", "-A"], repo)
        scan = self.scan.scan_message
        self.assertEqual(scan("Docs: see docs/identity-model.txt", root=repo), [])  # a tracked file that holds no key
        self.assertEqual(scan("Docs: see docs/identity-real.txt", root=repo), ["line 1: an identity or key file"])
        self.assertEqual(scan("Docs: see docs/identity-gone.txt", root=repo), [])  # a name that is not an identity file and is not there
        for text in ("docs/identity-human.txt", "~/keys/identity-agent.txt", "docs/identity.txt", "x/identity.key"):
            self.assertEqual(scan(f"Docs: see {text}", root=repo), ["line 1: an identity or key file"], text)  # the engine's own names
        for text in ("Docs: see plots/a/unlocked", "Docs: see plots/a/private", "Docs: plots/a/originals."):
            self.assertEqual(scan(text, root=repo), ["line 1: a path into a folder of unsealed data"], text)

    def test_message_scan_refuses_an_inventory_id_only_where_there_is_an_inventory(self):
        repo = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, repo)
        sh(["git", "init", "-q", "-b", "main"], repo)
        (repo / "policy.toml").write_text('[repo]\nname = "acme"\nunits_dir = "plots"\n')
        scan = self.scan.scan_message
        self.assertEqual(scan("Docs: move box-ab12", root=repo), [])  # no unit keeps an inventory: nothing changes
        (repo / "plots" / "a" / "sealed").mkdir(parents=True)
        (repo / "plots" / "a" / "sealed" / "inventory.recipients").write_text("")
        for text in ("Docs: move box-ab12", "Docs: it-000z is gone", "fix/box-1abc-label", "Docs: (box-ab1c).", "Box-AB12 moved"):
            self.assertEqual(scan(text, root=repo), ["line 1: an inventory id"], text)
        for text in ("Docs: box-abcd", "Docs: the sandbox-ab12", "Docs: box-ab123", "Docs: box-ab1", "Docs: commit-msg", "Docs: x\n# box-ab12"):
            self.assertEqual(scan(text, root=repo), [], text)
        self.assertEqual(scan("Docs: box-ab12"), ["line 1: an inventory id"])  # no repository given: judged by shape
        self.assertEqual(self.scan.scan_text("id: box-ab12\n"), [])  # file contents are not scanned for it

    def test_message_scan_words_are_whole_parts_with_plurals_and_camel_case(self):
        scan = self.scan.scan_message
        for text in ("Docs: the alarm", "Docs: two alarms", "Docs: alarmPanel wiring", "Docs: myAlarm", "Docs: alarm_panel", "Docs: ALARMS",
                     "Docs: the-alarm.md"):
            self.assertEqual(scan(text, ["alarm"]), ["line 1: a project word"], text)
        for text in ("Docs: an alarmist note", "Docs: ALARMIST", "Docs: xalarm", "Docs: alarmed", "Docs: Alarmist", "Docs: cityscapes"):
            self.assertEqual(scan(text, ["alarm", "city"]), [], text)
        self.assertEqual(scan("Docs: x\n\nWe met on Elm\nStreet at noon", ["elm street"]), ["line 3: a project word"])  # a wrapped phrase
        self.assertEqual(scan("Docs: x\n\nSeen by Dr.\nSmith", ["dr smith"]), ["line 3: a project word"])  # a period may end an abbreviation
        for text in ("- elm\n- street sign", "The elm\n\nStreet signs", "Elm\n---\nStreet signs"):
            self.assertEqual(scan(f"Docs: x\n\n{text}", ["elm street"]), [], text)

    def test_message_scan_leaves_the_file_scan_alone(self):
        self.assertEqual(self.scan.scan_message("Docs: fix 0123456789abcdef0123456789abcdef01234567 handling"), [])
        self.assertEqual(self.scan.scan_message("Docs: x\n# unlocked/a in a comment\n"), [])
        self.assertEqual(self.scan.scan_message("Docs: see houses/a/unlocked/b"), ["line 1: a path into a folder of unsealed data"])
        token = "ghp_" + "a1B2c3D4" * 5
        self.assertEqual(self.scan.scan_message(f"Docs: x\n# {token}\n"), ["line 2: a GitHub token"])


if __name__ == "__main__":
    unittest.main()
