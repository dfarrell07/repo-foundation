"""Render the template into scratch repositories and run what a generated project runs."""

import importlib
import itertools
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import timeit
import tomllib
import unittest
from pathlib import Path
from unittest import mock
from urllib.error import HTTPError, URLError

import yaml
from jinja2 import Environment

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


def engine(name):
    """A module of the engine, as it is in the template."""
    with mock.patch.object(sys, "path", [str(ROOT / "template"), *sys.path]), mock.patch.dict(sys.modules):  # not for tests/engine/
        return importlib.import_module(f"tools.foundation.{name}")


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
        """A project with sealed data in a repository that may be public, unless the answers say otherwise."""
        answers = {"sealed": "true", "private_files": "false", **answers}
        dest = self.tmp / name
        dest.mkdir()
        git_init(dest)
        args = [a for k, v in answers.items() for a in ("-d", f"{k}={v}")]
        sh([*COPIER, "copy", "--trust", "--defaults", "--vcs-ref", ref, *args, str(self.tpl), str(dest)], dest)
        return dest

    def test_a_copy_by_hand_says_how_the_project_gets_to_github(self):
        done = sh([*COPIER, "copy", "--trust", "--defaults", "-dproject_name=demo", str(self.tpl), str(self.tmp / "demo")], self.tmp)
        self.assertIn("gh repo create demo --private --source . --push\n", done.stdout + done.stderr)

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

    def test_each_kind_of_project_passes_its_gate_and_its_first_commit_and_has_only_what_it_needs(self):
        for sealed, private_files in itertools.product((True, False), repeat=2):
            with self.subTest(sealed=sealed, private_files=private_files):
                dest = self.hook_project(f"demo-{sealed}-{private_files}", sealed=str(sealed), private_files=str(private_files))
                sh(["make", "gate"], dest)
                self.assertEqual(self.commit(dest, "Chore: start").returncode, 0)
                (dest / "note.md").write_text("AKIA" + "ABCDEFGHIJKLMNOP\n")
                sh(["git", "add", "-A"], dest)
                self.assertIn("an AWS access key id", self.commit(dest, "Docs: a note").stderr)
                said = tomllib.loads((dest / "tools" / "foundation" / "project.toml").read_text())
                self.assertEqual((said["sealed"], said["private_files"], "units_dir" in said), (sealed, private_files, sealed))
                self.assertEqual((dest / "docs" / "keys-runbook.md").exists(), sealed)
                self.assertEqual("  unlock  " in sh(["make"], dest).stdout, sealed)
                self.assertEqual("[keys]" in (dest / "policy.toml").read_text(), sealed)
                self.assertEqual("key-lists" in yaml.safe_load((dest / ".github" / "workflows" / "ci.yml").read_text())["jobs"], sealed)
                for page in ("AGENTS.md", "README.md", "SECURITY.md", "docs/security.md"):
                    text = (dest / page).read_text()
                    self.assertEqual(private_files and page != "README.md", "stay private" in text or "must stay one" in text, page)
                    self.assertFalse(not sealed and re.search(r"YubiKey|recipients|make (?:un)?lock", text), page)
        self.assertEqual(*((self.tmp / f"demo-{sealed}-True" / ".claude" / "settings.json").read_text() for sealed in (True, False)))

    def test_a_bundle_where_no_command_looks_is_refused(self):
        """Nothing would watch over it there: its keys are checked nowhere, nor that a change of them reaches an owner."""
        for sealed, why in (("true", "only units/<unit id>/sealed/ holds such files"), ("false", "denied by policy")):
            dest = self.copy(f"demo-{sealed}", project_name="demo", sealed=sealed)
            strays = ("old.recipients", "docs/a.age", "units/a/human.age", "units/a/sealed/old/human.age", "Units/a/sealed/human.AGE", "x.sealed-to")
            for name in strays:
                (dest / name).parent.mkdir(parents=True, exist_ok=True)
                (dest / name).write_text("")
            sh(["git", "add", "-A"], dest)
            done = sh(["make", "check", f"PY={sys.executable}"], dest, check=False)
            self.assertEqual(done.returncode, 2)
            for name in strays:
                self.assertIn(f"{name}: {why}", done.stderr)

    def test_files_that_must_stay_private_are_pushed_only_to_a_private_repository(self):
        policy, asked = engine("policy"), []

        def github(url, timeout):
            asked.append(url)
            if isinstance(status, OSError):
                raise status
            if status >= 400:
                raise HTTPError(url, status, "", {}, None)
            return mock.MagicMock(**{"__enter__.return_value.status": status})
        address = "https://github.com/me/my.trips.git/info/refs?service=git-upload-pack"
        with mock.patch("urllib.request.urlopen", github):
            for url in ("https://github.com/me/my.trips", "https://x:tok@github.com/me/my.trips.git", "git@github.com:me/my.trips.git",
                        "ssh://git@github.com/me/my.trips.git", "ssh://git@ssh.github.com:443/me/my.trips.git"):
                for status, said in ((401, None), (404, None), (200, "everybody can read me/my.trips"), (500, "answered 500"), (301, "answered 301"),
                                     (URLError("no network"), "no network")):
                    why = policy.why_not_private(url)
                    self.assertTrue(why is None if said is None else said in why and "tok" not in why, f"{url} {status}: {why}")
            self.assertEqual(set(asked), {address})
            for url in ("/backup/trips.git", "https://github.com.example.org/me/trips", "https://example.org/github.com/me/trips",
                        "https://gitlab.com/me/trips", "work:me/trips", "https://github.com/me/trips/../../x/y", "", None):
                self.assertIn("not on github.com", policy.why_not_private(url), url)
            self.assertEqual(set(asked), {address})

    def test_the_push_hook_asks_only_where_files_must_stay_private_and_ci_looks_too(self):
        for private_files, allowed in (("true", False), ("false", True)):
            dest = self.hook_project(f"demo-{private_files}", private_files=private_files)
            sh(["git", "init", "-q", "--bare", str(self.tmp / f"{private_files}.git")], self.tmp)
            sh(["git", "remote", "add", "origin", str(self.tmp / f"{private_files}.git")], dest)
            done = self.push(dest)
            self.assertEqual((done.returncode == 0, "must stay private" in done.stderr), (allowed, not allowed), done.stderr)
            sh(["git", "push", "-q", "--no-verify", "origin", "HEAD:refs/heads/old"], dest)
            sh(["git", "push", "-q", "origin", ":refs/heads/old"], dest)  # it publishes nothing
            steps = yaml.safe_load((dest / ".github" / "workflows" / "ci.yml").read_text())["jobs"]["checks"]["steps"]
            self.assertEqual("private" in steps[0]["name"], not allowed)
            if not allowed:
                for private, code in (("true", 0), ("false", 1), ("", 1)):
                    self.assertEqual(subprocess.run(["bash", "-e", "-c", steps[0]["run"]], env={**os.environ, "PRIVATE": private},
                                                    capture_output=True, check=False).returncode, code)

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

    def test_ruff_format_leaves_the_engine_alone(self):
        dest = self.copy("demo", project_name="demo")
        (dest / "tools" / "demo" / "mine.py").write_text("x = {  'a':1 }\n")
        for words in ((), ("tools",)):
            sh([sys.executable, "-m", "ruff", "format", "--no-cache", *words], dest)
        self.assertEqual((dest / "tools" / "demo" / "mine.py").read_text(), 'x = {"a": 1}\n')
        sh(["make", "drift"], dest)

    def test_the_answers_reach_the_files_that_need_them(self):
        (self.tpl / "copier.yml").write_text((self.tpl / "copier.yml").read_text() + "\nwords:\n  type: str\n")
        sh(["git", "commit", "-qam", "a question"], self.tpl)
        words = " ".join(c * 20 for c in "abcdef")
        dest = self.copy("acme-app", "HEAD", project_name="acme-app", env_prefix="ACME", unit_word="case", units_dir="plots", owners="alpha beta",
                         github="Alpha-1 beta", words=words)
        said = tomllib.loads((dest / "tools" / "foundation" / "project.toml").read_text())
        self.assertEqual(said, {"name": "acme-app", "sealed": True, "private_files": False, "env_prefix": "ACME", "unit_word": "case", "units_dir": "plots"})
        policy = tomllib.loads((dest / "policy.toml").read_text())  # what a person edits is there alone
        self.assertEqual((policy["repo"], policy["keys"]["owners"]), ({"github": ["Alpha-1", "beta"]}, ["alpha", "beta"]))
        self.assertNotIn("alpha", (dest / ".copier-answers.yml").read_text().lower())
        for path, text in ((".copier-answers.yml", f"words: {words}\n"),  # the drift check refuses a wrapped value
                           (".claude/settings.json", "Read(/plots/*/unlocked/**)"), (".claude/settings.json", "~/.config/acme-app/"),
                           ("docs/guard.md", "plots/*/unlocked/**"), ("docs/keys-runbook.md", "plots/first/unlocked/"),
                           ("docs/keys-runbook.md", "CASE=<unit id>"), (".githooks/pre-commit", "launch.py tools.acme_app check"),
                           ("tools/acme_app/__main__.py", 'prog="tools.acme_app"')):
            self.assertIn(text, (dest / path).read_text(), path)
        code = "from tools.foundation import seal, guard\nprint(seal.CONFIG_ENV, seal.IDENTITY_ENV, seal.config_dir().name, guard.CONFIG_ENV)"
        self.assertEqual(sh([sys.executable, "-c", code], dest).stdout, "ACME_CONFIG ACME_IDENTITY acme-app ACME_CONFIG\n")
        self.assertIn('--unit "x" seal ', sh(["make", "-n", "seal", "CASE=x", f"PY={sys.executable}"], dest).stdout)
        for unit in ("first", "second"):
            (dest / "plots" / unit).mkdir(parents=True)
        self.assertIn("which case? UNIT=<first or second>", sh([sys.executable, "-m", "tools.foundation", "lock", "human"], dest, check=False).stderr)
        for path in (dest / line for line in (dest / ".foundation-managed").read_text().splitlines() if line and line[0] != "#"):
            self.assertNotIn("house", path.read_text().lower(), path)  # the project that this template was taken from

    def test_an_answer_that_would_break_the_project_is_refused(self):
        questions = yaml.safe_load((ROOT / "copier.yml").read_text())
        jinja = Environment(extensions=["jinja2_ansible_filters.AnsibleCoreFiltersExtension"], autoescape=False)  # noqa: S701  (as copier has it)
        for question, good, bad in (("project_name", ("car", "first-project"), ("Car", "1car", "a b")), ("package", ("first_project",), ("foundation", "a-b")),
                                    ("unit_word", ("unit", "case"), ("home", "key", "Case")),
                                    ("units_dir", ("units", "my_plots-2"), ("unlocked", "tools", "docs", "sealed", ".github", "Bad"))):
            for answer in (*good, *bad):
                said = jinja.from_string(questions[question]["validator"]).render({question: answer})
                self.assertEqual(bool(said), answer in bad, f"{question}={answer}: {said}")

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
        self.assertNotRegex(said(), "install-git|on this computer|ignores")
        for name in ("2025/originals/w2.pdf", "private/a/b.md", ".venv/lib/private/x.py", "notes/private.md"):
            (dest / name).parent.mkdir(parents=True, exist_ok=True)
            (dest / name).write_text("x")
        self.assertNotIn("ignores", said())  # the place for them while everybody may read the plain files
        project = dest / "tools" / "foundation" / "project.toml"
        project.write_text(project.read_text().replace("private_files = false", "private_files = true"))
        self.assertRegex(said(), r"warning: git ignores 2 file\(s\) ")
        self.assertNotIn("w2", said())
        self.assertNotIn("ignores", said(CI="true"))

    def test_the_docs_name_only_make_targets_and_files_that_exist(self):
        dest = self.copy("demo", project_name="demo", units_dir="plots", unit_word="plot")
        private = self.copy("private", project_name="private", private_files="true")
        for project in (dest, private, *(self.copy(f"open-{answer}", project_name="open", sealed="false", private_files=answer)
                                         for answer in ("true", "false"))):
            rules = "".join(p.read_text() for p in (project / "Makefile", project / "foundation.mk") if p.exists())
            targets = set(re.findall(r"^([a-z][a-z-]*):", rules, re.MULTILINE)) | {"approve-trust"}  # a project's own; the guard knows it
            for doc in (*(project / "docs").glob("*.md"), *project.glob("*.md")):
                text = " ".join(doc.read_text().split())
                for names in re.findall(r"`make ([a-z][a-z|-]*)", text):
                    self.assertLessEqual(set(names.split("|")), targets, f"{doc}: make {names}")
                for path in re.findall(r"\b((?:docs|tools/foundation|tests|\.githooks|\.github)/[\w./-]+\w)", text):
                    self.assertTrue((project / path).exists(), f"{doc}: {path}")
            self.assertEqual("sealed" in (project / "docs" / "guard.md").read_text(), project in (dest, private), project)
        runbook = (dest / "docs" / "keys-runbook.md").read_text()
        self.assertIn("PLOT=<unit id>", runbook)
        # add-yubikey refuses a unit without a folder
        setup = runbook[runbook.index("## First setup"):]
        self.assertLess(setup.index("mkdir -p plots/first`"), setup.index('"A new YubiKey"'))
        self.assertIn("plots/", runbook)

    def test_every_rendered_file_is_shared_or_the_projects(self):
        """A file in neither list would be checked by nothing, and an update would merge it line by line."""
        owned = {f.lstrip("/").replace("{{ package }}", "demo") for f in yaml.safe_load((ROOT / "copier.yml").read_text())["_skip_if_exists"]}
        for sealed in ("true", "false"):
            dest = self.copy(f"demo-{sealed}", project_name="demo", sealed=sealed)
            shared = {line for line in (dest / ".foundation-managed").read_text().splitlines() if line and not line.startswith("#")}
            files = {p.relative_to(dest).as_posix() for p in dest.rglob("*") if p.is_file() and ".git" not in p.relative_to(dest).parts}
            self.assertEqual({f for f in files - shared if f not in owned and not f.startswith("tools/demo/")},
                             {".copier-answers.yml", ".foundation-managed"})

    def test_make_lint_passes_and_lint_extra_skips_missing_tools(self):
        dest = self.copy("demo", project_name="demo")
        sh(["make", "lint", f"PY={sys.executable}"], dest)
        script = dest / "a b.sh"
        for text, fine in (("unused=1\n", not shutil.which("shellcheck")), ("echo ok\n", True)):
            script.write_text("#!/bin/sh\n" + text)
            sh(["git", "add", "-f", script.name], dest)
            self.assertEqual(sh(["make", "lint", f"PY={sys.executable}"], dest, check=False).returncode == 0, fine, text)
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
        for ci, wanted, said in (("", "", [f"{tool} is not installed, skipped" for tool in ("actionlint", "zizmor", "gitleaks")]),
                                 ("true", "", ["actionlint is not installed and CI or"]), ("", "1", ["actionlint is not installed and CI or"])):
            env = {**os.environ, "PATH": "/usr/bin:/bin", "CI": ci, "LINT_EXTRA_REQUIRE": wanted}
            done = subprocess.run(["make", "lint-extra", "PY=x/python"], cwd=dest, capture_output=True, text=True, env=env, check=False)
            self.assertEqual(done.returncode == 0, len(said) == 3, done.stderr)
            for text in said:
                self.assertIn(text, done.stdout + done.stderr)

    def hook_project(self, name="demo", **answers):
        dest = self.copy(name, project_name="demo", **answers)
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

    def remote_for(self, dest):
        bare = self.tmp / "origin.git"
        sh(["git", "init", "-q", "--bare", str(bare)], self.tmp)
        sh(["git", "remote", "add", "origin", str(bare)], dest)
        return bare

    def push(self, dest, env=None):
        return subprocess.run(["git", "push", "-q", "origin", "HEAD:refs/heads/work"], cwd=dest, capture_output=True, text=True,
                              timeout=120, env={**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, **(env or {})}, check=False)

    def test_install_git_sets_what_is_missing_and_leaves_a_fresh_clone_clean(self):
        clone = self.tmp / "clone"
        sh(["git", "clone", "-q", str(self.hook_project()), str(clone)], self.tmp)
        (self.tmp / "ignore").write_text("post-commit\n")
        sh(["git", "config", "core.excludesFile", str(self.tmp / "ignore")], clone)
        own = clone / ".githooks" / "post-commit"  # a hook that the project added
        own.write_text("#!/bin/sh\n")
        own.chmod(0o644)
        lock = clone / ".git" / "config.lock"  # what another agent's git holds while it writes
        lock.write_text("")
        self.assertIn("could not lock", sh(["make", "install-git"], clone, check=False).stderr)
        lock.unlink()
        for _ in range(2):
            sh(["make", "install-git"], clone)
            lock.write_text("")  # the second time nothing is left to write
        self.assertTrue(os.access(own, os.X_OK))
        for key, value in (("core.fsync", "committed"), ("core.hooksPath", ".githooks")):
            self.assertEqual(sh(["git", "config", "--local", "--get-all", key], clone).stdout, f"{value}\n")
        self.assertEqual(sh(["git", "status", "--porcelain"], clone).stdout, "")  # seal and unlock need this

    def test_make_never_rebuilds_its_own_files_from_a_script_next_to_them(self):
        dest = self.copy("demo", project_name="demo")
        for name in ("Makefile", "foundation.mk"):
            before = (dest / name).read_text()
            (dest / f"{name}.sh").write_text("planted:\n")
            os.utime(dest / name, (1, 1))  # as after a pull: the new file is the newer one
            sh(["make", "-f", str(dest / "Makefile"), "-n", "drift"], dest)
            sh(["make", "-n", "drift"], dest)
            self.assertEqual((dest / name).read_text(), before, name)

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
        self.assertIn("github.event_name == 'pull_request' && github.ref || github.sha }}\n",  # a push to main is never cancelled
                      (dest / ".github" / "workflows" / "ci.yml").read_text())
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
        self.remote_for(dest)
        planted = dest / "PLANTED"
        for name in ("argparse", "shlex", "tomllib", "subprocess", "copier", "yaml", "pip"):
            (dest / f"{name}.py").write_text(f"open({str(planted)!r}, 'w').close()\nraise SystemExit(0)\n")
        for path, cmd in (("", ["make", "drift-rerender"]), *((str(dest), cmd) for cmd in (
                ["make", "check"], ["make", "scan-range", "BASE=HEAD", "HEAD=HEAD"], ["git", "add", "."],
                ["git", "commit", "-qm", "Docs: planted modules stay unread"], ["git", "push", "-q", "origin", "HEAD:refs/heads/work"]))):
            with self.subTest(cmd=cmd), mock.patch.dict(os.environ, {"PYTHONPATH": path}):
                done = sh(cmd, dest, check=False)
                self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
                self.assertFalse(planted.exists(), "a file in the repository shadowed a standard module")

    def test_a_worktree_finds_the_python_of_a_main_checkout_whose_path_has_a_space(self):
        dest = self.hook_project("it's my (own) project")
        work = self.tmp / "work"
        sh(["git", "worktree", "add", "-q", "-b", "side", str(work)], dest)
        sh(["make", "check"], work)
        zizmor = dest / ".venv" / "bin" / "zizmor"  # looked for beside that Python
        zizmor.write_text("#!/bin/sh\necho found zizmor\n")
        zizmor.chmod(0o755)
        self.assertIn("found zizmor", sh(["make", "lint-extra", "CI="], work, check=False).stdout)
        said = sh(["make", "seal"], work, check=False).stderr  # only with the .venv of its own checkout
        self.assertIn(f"the key and sealing steps run in the main checkout: {dest}.", said)
        shutil.rmtree(dest / ".venv")
        for target in ("unlock", "gate"):
            self.assertIn("this checkout has no .venv: make install.", sh(["make", target], dest, check=False).stderr)

    def test_copier_does_not_go_into_the_venv_of_the_gate(self):
        dest = self.hook_project()
        python, log = dest / ".venv" / "bin" / "python", self.tmp / "log"
        python.write_text(python.read_text().replace("exec", f'echo "$@" >> "{log}"\nexec'))
        work = self.tmp / "work"
        sh(["git", "worktree", "add", "-q", "-b", "side", str(work)], dest)
        for folder in (dest, work):
            self.assertIn("match the template", sh(["make", "drift-rerender"], folder).stdout)
            self.assertEqual(sh(["git", "status", "--porcelain"], folder).stdout, "")
        self.assertNotIn("pip", log.read_text())
        sh(["make", "check"], work)  # with the main checkout's Python, as before
        self.assertNotIn("requirements-drift.txt", sh(["make", "-n", "install"], dest).stdout)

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

    def test_the_manifest_names_what_differs_and_is_written_only_in_a_copier_task_unless_forced(self):
        dest = self.copy("demo", project_name="demo")
        page, manifest, engine = dest / "docs" / "guard.md", dest / "foundation.manifest", dest / "tools" / "foundation"

        def ran(*args, operation=""):
            with mock.patch.dict(os.environ, {"COPIER_OPERATION": operation}):
                done = sh(["sh", ".githooks/manifest", *args], dest, check=False)
            return done.returncode, done.stderr
        before = manifest.read_text()
        self.assertEqual(before.splitlines()[0], "# template: v0.0.1")
        (engine / "__pycache__").mkdir(exist_ok=True)
        self.assertEqual(ran("check"), (0, ""))
        (engine / "scan").mkdir()  # Python would take it for scan.py
        self.assertEqual(ran("check"), (1, "manifest: tools/foundation/scan is not a file of the engine\n"))
        (engine / "scan").rmdir()
        text = page.read_text()
        page.write_text(f"{text}local edit\n")
        self.assertRegex(ran("check")[1], r"shared files differ .*:\n  docs/guard\.md\n$")
        self.assertIn("copier task", ran("update")[1])
        self.assertEqual(manifest.read_text(), before)
        for args, operation in ((("update", "--force"), ""), (("update",), "update")):
            manifest.write_text(before)
            self.assertEqual((ran(*args, operation=operation)[0], ran("check")[0]), (0, 0))  # it hides the edit
        page.unlink()
        hidden = manifest.read_text()
        for args in (("check",), ("update", "--force")):
            self.assertIn("a shared file is missing or cannot be read", ran(*args)[1])
        self.assertEqual(manifest.read_text(), hidden)

    def test_drift_rerender_finds_an_edit_that_a_forced_manifest_update_hides(self):
        dest = self.copy("demo", project_name="demo")
        sh(["git", "add", "-A"], dest)
        sh(["git", "commit", "-qm", "init"], dest)
        clean = sh(["make", "drift-rerender", f"PY={sys.executable}"], dest)
        self.assertIn("match the template", clean.stdout)
        with mock.patch.dict(os.environ, {"FOUNDATION_DRIFT_SOURCE": ""}):  # a local source runs its code here only for these tests
            self.assertIn("refusing to render it", sh(["make", "drift-rerender", f"PY={sys.executable}"], dest, check=False).stderr)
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

    def test_a_worktree_without_a_venv_uses_the_main_checkouts_but_never_to_open_or_seal_data(self):
        dest = self.hook_project()
        wt = dest / ".claude" / "worktrees" / "wt"
        sh(["git", "worktree", "add", "-q", str(wt)], dest)
        self.assertEqual(sh(["git", "status", "--porcelain"], dest).stdout, "")
        sh(["make", "gate"], wt)
        steps = ("seal", "unlock", "remove-key")
        for target in steps:
            self.assertIn(f"run in the main checkout: {dest}.", sh(["make", target], wt, check=False).stderr)
            self.assertTrue(sh(["make", "-n", target, f"PY={sys.executable}"], wt).stdout.startswith(f"{sys.executable} -I -P -S "), target)
        (wt / ".venv" / "bin").mkdir(parents=True)
        (wt / ".venv" / "bin" / "python").symlink_to(sys.executable)
        for target in steps:
            self.assertTrue(sh(["make", "-n", target], wt).stdout.startswith(".venv/bin/python -I -P -S "), target)
        self.assertTrue(sh(["make", "-n", "check"], wt).stdout.startswith(".venv/bin/python "))
        env = {**os.environ, "PY": "/other/python"}  # as before
        self.assertIn("/other/python", subprocess.run(["make", "-n", "seal"], cwd=wt, env=env, capture_output=True, text=True, check=True).stdout)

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

    def test_only_a_typed_1_gives_up_data_or_reaches_other_projects(self):
        dest = self.copy("demo", project_name="demo")
        (dest / ".venv" / "bin").mkdir(parents=True)
        (dest / ".venv" / "bin" / "python").symlink_to(sys.executable)
        for target, name in (("seal", "FORCE"), ("lock", "DISCARD"), *((step, "ALL") for step in ("seal", "remove-key", "add-keys"))):
            for typed, exported, given in (("1", None, True), ("0", None, False), ("no", None, False), ("", None, False), (None, "1", False)):
                with self.subTest(target=target, typed=typed, exported=exported):
                    env = {k: v for k, v in os.environ.items() if k != name} | ({name: exported} if exported else {})
                    plan = subprocess.run(["make", "-n", target, "B=human", *([] if typed is None else [f"{name}={typed}"])], cwd=dest, env=env,
                                          capture_output=True, text=True, check=True).stdout
                    self.assertEqual(f"--{name.lower()}" in plan, given, plan)

    def test_a_project_pins_what_its_own_list_of_packages_names(self):
        dest = self.copy("demo", project_name="demo")
        names = [line.lower() for line in (dest / "requirements-dev.in").read_text().splitlines() if not line.startswith("#")]
        pins = (dest / "requirements-dev.txt").read_text()
        self.assertEqual(re.findall(r"(?m)^([\w-]+)==", pins), names)
        [command] = sh(["make", "-n", "lock-deps"], dest).stdout.splitlines()
        self.assertIn(command.replace(" --quiet", ""), pins)  # the header, by which Dependabot finds the pair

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

    def take(self, dest, release):
        """Update a checkout as update_projects.py does it; what it prints there."""
        code = "import sys, updating\ndone = updating.update(*sys.argv[1:])\nprint(done.kept, done.diff, *done.dropped, sep='\\n')"
        with mock.patch.dict(os.environ, {"PYTHONPATH": str(ROOT / "scripts")}):
            return sh([sys.executable, "-c", code, str(dest), release], dest).stdout

    def test_an_update_brings_the_release_into_the_projects_files_too(self):
        dest = self.copy("demo", project_name="demo")
        for name in ("policy.toml", ".gitignore"):
            (dest / name).write_text((dest / name).read_text() + "# mine\n")
        settings = dest / ".claude" / "settings.json"
        settings.write_text(settings.read_text().replace('"deny"', '"allow": ["Bash(ls:*)"], "deny"'))
        sh(["git", "add", "-A"], dest)
        sh(["git", "commit", "-qm", "init"], dest)
        template = self.tpl / "template"
        for name, old, new in (("tools/foundation/seal.py", '"""', '# new\n"""'), ("Makefile.jinja", "include", "# new\ninclude"),
                               (".gitignore", "# foundation: end", "/new\n# foundation: end"),
                               ("policy.toml.jinja", "[repo]", "# new\n[repo]"),
                               ("tools/foundation/settings.json.jinja", '"Bash(make seal:*)"', '"Bash(make new:*)"')):
            text = (template / name).read_text()
            (template / name).write_text(text.replace(old, new, 1) + ("# last\n" if name == "policy.toml.jinja" else ""))
        sh(["git", "commit", "-qam", "change"], self.tpl)
        sh(["git", "tag", "v0.0.2"], self.tpl)
        said = self.take(dest, "v0.0.2")
        self.assertIn("# new", (dest / "tools" / "foundation" / "seal.py").read_text())
        self.assertIn("# new", (dest / "Makefile").read_text())
        ignored = (dest / ".gitignore").read_text()
        self.assertTrue("\n/new\n" in ignored and ignored.endswith("# mine\n"), ignored)
        permissions = json.loads(settings.read_text())["permissions"]
        self.assertEqual(permissions["allow"], ["Bash(ls:*)"])
        self.assertTrue("Bash(make new:*)" in permissions["deny"] and "Bash(make seal:*)" not in permissions["deny"], permissions)
        policy = (dest / "policy.toml").read_text()  # both changed the last line: the project's stays there, and the release's is shown
        self.assertTrue(policy.endswith("# mine\n") and "# last" not in policy and "\n# new\n[repo]\n" in policy, policy)
        self.assertIn("['policy.toml']\n", said)
        self.assertIn("\n+# last\n", said)
        self.assertEqual(sh(["sh", ".githooks/manifest", "check"], dest).returncode, 0)
        self.assertEqual((dest / "foundation.manifest").read_text().splitlines()[0], "# template: v0.0.2")

    def test_an_update_puts_an_edited_shared_file_back_also_at_the_same_release(self):
        dest, outside = self.copy("demo", project_name="demo"), self.tmp / "outside"
        fresh = {path: (dest / path).read_bytes() for path in ("docs/runs.md", ".githooks/pre-push", "ruff.toml", "tools/foundation/seal.py")}
        outside.write_text("mine\n")

        def spoil():
            (dest / ".githooks" / "pre-push").unlink()
            (dest / "ruff.toml").unlink()
            (dest / "ruff.toml").symlink_to(outside)
            for path in ("docs/runs.md", "tools/foundation/seal.py"):
                (dest / path).write_text("# mine\n" + (dest / path).read_text())
            sh(["sh", "-c", ".githooks/manifest update --force; git add -A && git commit --allow-empty -qm spoil"], dest)

        def update(release):
            said = self.take(dest, release).splitlines()
            self.assertEqual(sorted(said[-4:]), [".githooks/pre-push", "docs/runs.md", "ruff.toml", "tools/foundation/seal.py"])
            for path, text in fresh.items():
                self.assertEqual((dest / path).read_bytes(), text)
            self.assertEqual(outside.read_text(), "mine\n")
            sh(["sh", ".githooks/manifest", "check"], dest)

        spoil()
        update("v0.0.1")
        spoil()
        for path in ("docs/runs.md", "ruff.toml", "tools/foundation/seal.py"):  # the lines that the project changed as well
            (self.tpl / "template" / path).write_text("# new\n" + (self.tpl / "template" / path).read_text())
            fresh[path] = b"# new\n" + fresh[path]
        sh(["git", "commit", "-qam", "change"], self.tpl)
        sh(["git", "tag", "v0.0.2"], self.tpl)
        update("v0.0.2")


class HouseScanCompat(unittest.TestCase):
    """The advisory value-shape scan of the first instance (house) must keep its behavior in the template's scan.py: these are
    its own test cases (tests/test_hardening.py there), run against the template file."""

    scan = engine("scan")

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

    def test_each_secret_is_found_in_the_bytes_of_a_photo_and_quickly(self):
        shapes = {"an age secret key": ["AGE-SECRET-" + "KEY-1" + "Q" * 20, "AGE-SECRET-" + "KEY-PQ-1" + "Q" * 20],
                  "a private key block": [f"-----BEGIN {name}PRIVATE" + " KEY-----" for name in ("", "RSA ", "OPENSSH ", "EC ", "PGP ")],
                  "an AWS access key id": ["AKIA" + "A1" * 8, "ASIA" + "B2" * 8],
                  "a GitHub token": [*(f"gh{letter}_" + "a1" * 18 for letter in "pousr"), "github_" + "pat_" + "a1" * 30],
                  "a Slack token": [f"xox{letter}-" + "1234567890-ab" for letter in "abeprs"],
                  "an API key (sk-...)": ["sk-" + name + "a1" * 12 for name in ("", "ant-", "proj-")]}
        self.assertEqual(list(shapes), [shape[0] for shape in self.scan.FILE_SHAPES])
        photo = bytes(range(256)) * 80_000  # 20 MB
        with tempfile.TemporaryDirectory() as tmp:
            for kind, values in shapes.items():
                for value in values:
                    Path(tmp, "a.jpg").write_bytes(photo[:300] + value.encode() + photo[:300])
                    self.assertEqual(self.scan.secret_files(tmp, ["a.jpg"]), [("a.jpg", kind)], kind)
            Path(tmp, "a.jpg").write_bytes(photo)
            took = min(timeit.repeat(lambda: self.scan.secret_files(tmp, ["a.jpg"]), number=1, repeat=3))
        text = photo.decode("latin-1")
        plain = min(timeit.repeat(lambda: [shape[-1].search(text) for shape in self.scan.FILE_SHAPES], number=1, repeat=3))
        self.assertLess(took, plain / 2)

    def test_ordinary_text_is_quiet(self):
        for text in ("width: 3.2 m", "id: rm-living-room", "date: 2026-12-15", "note: see docs/some-long-file-name.md",
                     "ref: 0123456789abcdef", "sha: abc", "x: " + "word-" * 12):
            self.assertEqual(self.kinds(text), [], text)

    def test_ci_runs_every_test_on_linux_and_the_engines_on_macos(self):
        jobs = yaml.safe_load((ROOT / ".github" / "workflows" / "ci.yml").read_text())["jobs"]
        self.assertEqual([jobs[job]["name"] for job in jobs], ["All Checks Pass", "macOS"])
        self.assertIn("make test", jobs["linux"]["steps"][-1]["run"])
        parts = re.search(r"run_tests\.py (.+)", jobs["macos"]["steps"][-1]["run"])[1].split()
        for part in parts[1:]:  # a renamed test would drop out of the macOS job without a word
            self.assertTrue([name for name in dir(Render) if part in name], part)


class MessageScan(unittest.TestCase):
    """The words, paths and secrets that a commit message may not hold, in a repository whose units are in plots/."""

    scan = engine("scan")

    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.repo = Path(tmp.name)
        for name, text in (("policy.toml", '[repo]\nname = "acme"\nunits_dir = "plots"\n'), ("houses/a/unlocked/x", ""),
                           ("docs/identity-model.txt", "how identities relate to people\n"),
                           ("docs/identity-real.txt", "AGE-SECRET-KEY-1" + "Q" * 20 + "\n")):
            (cls.repo / name).parent.mkdir(parents=True, exist_ok=True)
            (cls.repo / name).write_text(text)

    def says(self, kind, texts, words=(), line=1):
        for text in texts:
            with self.subTest(text=text):
                self.assertEqual(self.scan.scan_message(text, words, self.repo), [f"line {line}: {kind}"] if kind else [])

    def test_a_path_into_a_folder_of_unsealed_data_is_found_by_its_shape_or_on_the_disk(self):
        self.says("a path into a folder of unsealed data", (
            "Docs: plots/first/private/a.pdf", "Docs: plots/first_floor/originals/x", "Docs: see ./unlocked/human/a", "Docs: originals/scan.pdf",
            "Docs: plots/a/Unlocked/x", "Docs: see private/topic", "Docs: the unlocked/ folder", "Docs: plots/a/originals.",
            "Docs: see `plots/a/unlocked/human/x`", 'Docs: see "plots/a/unlocked/x"', "Docs: see (plots/a/private/x)", "Docs: see 'plots/a/private'",
            "Docs: see [plots/a/unlocked/x]", "Docs: houses/a/unlocked/x"))  # the last is there
        self.says(None, (
            "Docs: units/a/unlocked/x", "Docs: a/private/x and not-private/x and unprivate/x",
            "Merge branch 'private/topic'", "Docs: merge branch 'a/private/b'", "Docs: the private key and identity matter",
            "Docs: ok\n# houses/a/unlocked/x"))  # git may drop the line; the push scan reads what it kept
        with mock.patch.object(Path, "is_dir", return_value=True):  # as on a Mac, which keeps /var, /tmp and /etc in /private
            self.says(None, ("Docs: see /private/var/folders/ab/T/x", "Docs: see /private/tmp/x", "Docs: see `/private/etc/hosts`",
                             "Docs: https://example.com/houses/a/unlocked/x"))

    def test_a_path_to_an_identity_or_key_file_is_found_and_a_document_named_like_one_is_not(self):
        self.says("an identity or key file", (
            "Docs: copy ~/keys/server.key", "Docs: see k/server.pem.", "Docs: key at `~/keys/a.key`", "Docs: key at (~/keys/a.key)",
            "Docs: ./identity", "Docs: see docs/identity-real.txt", "Docs: docs/identity-human.txt", "Docs: ~/keys/identity-agent.txt", "Docs: x/identity.key"))
        self.says(None, ("Docs: config.key and identity.py", "Docs: src/identity.py and docs/keys.md", "Docs: see docs/identity-model.txt",
                         "Docs: see docs/identity-gone.txt"))
        self.assertEqual(self.scan.scan_message("Docs: .config/acme/identity-agent.txt", (), self.repo),
                         ["line 1: an identity or key file", "line 1: a path into the approval store"])

    def test_a_secret_is_found_on_any_line_and_a_commit_id_or_a_name_is_none(self):
        self.says("a GitHub token", ("Docs: x\n# ghp_" + "a1B2c3D4" * 5,), line=2)
        self.says("a credential in a URL", ("Docs: https://me:" + "pass@example.com",))
        self.says("a JSON web token", ("Docs: " + ".".join(["eyJ" + "a" * 9, "eyJ" + "b" * 9, "c" * 9]),))
        self.says("an age plugin identity", ("Docs: AGE-PLUGIN-" + "YUBIKEY-1QQQQQQQQQ",))
        self.says(None, ("Docs: fix 0123456789abcdef0123456789abcdef01234567 handling", "Docs: sk-learn-pipeline-helpers", "Docs: https://example.com:80/@me"))

    def test_an_inventory_id_is_refused_only_where_there_is_an_inventory(self):
        ids = ("Docs: move box-ab12", "Docs: it-000z is gone", "fix/box-1abc-label", "Docs: (box-ab1c).", "Box-AB12 moved")
        self.says(None, ids)
        sealed = self.repo / "plots" / "a" / "sealed"
        sealed.mkdir(parents=True)
        self.addCleanup(shutil.rmtree, sealed)
        (sealed / "inventory.recipients").write_text("")
        self.says("an inventory id", ids)
        self.says(None, ("Docs: box-abcd", "Docs: the sandbox-ab12", "Docs: box-ab123", "Docs: box-ab1", "Docs: commit-msg", "Docs: x\n# box-ab12"))

    def test_words_are_whole_parts_with_plurals_and_camel_case_and_a_phrase_may_wrap(self):
        self.says("a project word", ("Docs: the alarm", "Docs: two alarms", "Docs: alarmPanel wiring", "Docs: myAlarm", "Docs: alarm_panel",
                                     "Docs: ALARMS", "Docs: the-alarm.md"), ["alarm"])
        self.says(None, ("Docs: an alarmist note", "Docs: ALARMIST", "Docs: xalarm", "Docs: alarmed", "Docs: cityscapes"), ["alarm", "city"])
        self.says("a project word", ("Docs: x\n\nWe met on Elm\nStreet at noon", "Docs: x\n\nSeen by Dr.\nSmith"), ["elm street", "dr smith"], line=3)
        self.says(None, ("Docs: x\n\n- elm\n- street sign", "Docs: x\n\nThe elm\n\nStreet signs", "Docs: x\n\nElm\n---\nStreet signs"), ["elm street"])


if __name__ == "__main__":
    unittest.main()
