"""The files that a project owns and the template has a part in: what an update puts there, and what the gate finds missing."""

import importlib.util
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from tests.test_render import COPIER, ROOT, git_init, sh, snapshot_template

sys.path.insert(0, str(ROOT / "scripts"))
import updating  # noqa: E402


class Owned(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        """A project, committed, and the engine module of its own that the tests are about."""
        folder = tempfile.TemporaryDirectory()
        cls.addClassCleanup(folder.cleanup)
        cls.dest = Path(folder.name) / "demo"
        snapshot_template(Path(folder.name) / "tpl")
        cls.dest.mkdir()
        git_init(cls.dest)
        sh([*COPIER, "copy", "--trust", "--defaults", "-d", "project_name=demo", "-d", "sealed=true", str(Path(folder.name) / "tpl"), str(cls.dest)], cls.dest)
        for name in ("owned", "guard"):
            spec = importlib.util.spec_from_file_location(name, cls.dest / "tools" / "foundation" / f"{name}.py")
            setattr(cls, name, importlib.util.module_from_spec(spec))
            spec.loader.exec_module(getattr(cls, name))
        cls.shared = (cls.dest / "tools" / "foundation" / "settings.json").read_text()

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.tmp = Path(folder.name)

    def problems(self, settings):
        (self.tmp / ".claude").mkdir(exist_ok=True)
        (self.tmp / ".claude" / "settings.json").write_text(settings if isinstance(settings, str) else json.dumps(settings))
        return self.owned.settings_problems(self.tmp)

    def test_the_shared_settings_refuse_what_the_guard_refuses(self):
        settings = json.loads(self.shared)
        places = ("/units/*/unlocked/**", "**/unlocked/**", "/private/**", "/originals/**", *(f"**/{name}" for name in self.guard.KEY_NAMES),
                  "~/.config/demo/**", "~/.config/foundation/**")
        rules = {f"{tool}({place})" for tool in ("Read", "Edit") for place in places} | {"Edit(/units/*/sealed/**)"}
        for path in map("/".join, self.guard.SELF_PROTECTED):
            if path != "makefile":  # where case does not count, that is the project's Makefile
                folder = path.startswith(".") and not path.startswith(".git/") or path in ("tools/foundation", ".git/hooks")
                rules.add(f"Edit(/{path}/**)" if folder else f"Edit(/{path})")
        steps = re.search(r"refuses `make ([a-z|-]+)`", " ".join((self.dest / "docs" / "guard.md").read_text().split()))[1].split("|")
        for target in {*steps, *re.findall(r"(?m)^([a-z-]+):", (self.dest / "foundation.mk").read_text())}:
            event = {"tool_name": "Bash", "tool_input": {"command": f"make {target}"}, "cwd": str(self.dest)}
            self.assertEqual(bool(self.guard.decide(event, self.dest)), target in steps, target)
        rules |= {f"Bash(make {step}:*)" for step in steps}
        rules |= {f"Bash({python} -m tools.foundation:*)" for python in ("python3", ".venv/bin/python")}
        self.assertEqual((set(settings), set(settings["permissions"])), ({"permissions", "hooks"}, {"deny"}))  # no permission
        deny = settings["permissions"]["deny"]
        self.assertEqual(set(deny), rules)  # none for reading sealed/: ciphertext stays readable
        [entry] = settings["hooks"]["PreToolUse"]
        self.assertNotIn("matcher", entry)  # every tool, so an unknown or later-added tool is seen
        self.assertIn("${CLAUDE_PROJECT_DIR}/tools/foundation/guard.py", entry["hooks"][0]["command"])
        self.assertTrue(entry["hooks"][0]["command"].endswith("|| exit 2"))  # Claude Code lets a call through on status 1
        self.assertEqual(entry["hooks"][0]["onFailure"], "block")  # and when a hook runs out of time

    def test_the_gate_names_each_shared_entry_that_the_settings_lack(self):
        self.assertEqual(self.problems(self.shared), [])
        for rule in json.loads(self.shared)["permissions"]["deny"]:
            settings = json.loads(self.shared)
            settings["permissions"]["deny"].remove(rule)
            [problem] = self.problems(settings)
            self.assertIn(rule, problem)
        own = json.loads(self.shared)
        own["permissions"] = {"allow": ["Bash(ls:*)"], "deny": ["Read(/mine)", *own["permissions"]["deny"]]}
        own["hooks"]["PreToolUse"].insert(0, {"matcher": "Bash", "hooks": []})
        self.assertEqual(self.problems(own), [])
        for rule in ("*", "Bash", "Bash(*)", "Bash(:*)", "Bash( * )", "PowerShell(**)", "Bash(bash:*)", "Bash(sh -c:*)", "Bash(sudo *)"):
            own["permissions"]["allow"] = ["Bash(ls:*)", rule]
            [problem] = self.problems(own)
            self.assertIn(f'"{rule}" allows every command', problem)
        own["permissions"]["allow"] = ["Bash(make:*)", "Bash(git *)", "Bash(bash scripts/x.sh)", "Bash(shellcheck:*)", "Read", "Edit(docs/**)", "mcp__x__*"]
        self.assertEqual(self.problems(own), [])
        own["hooks"]["PreToolUse"][1]["matcher"] = "Bash"  # the guard no longer sees every tool
        self.assertIn("guard.py", self.problems(own)[0])
        for off in ({"disableAllHooks": True}, {"permissions": {**own["permissions"], "defaultMode": "plan"}}):
            self.assertIn("is not for a project to set", self.problems({**json.loads(self.shared), **off})[0])
        for broken in ("", "[]", "{", '{"permissions": []}', '{"hooks": {"PreToolUse": "x"}}', '{"permissions": {"deny": {}}}', '{"permissions": {"allow": "Bash"}}'):
            self.assertIn("cannot be read", self.problems(broken)[0], broken)
        (self.tmp / ".claude" / "settings.json").unlink()
        self.assertIn("cannot be read", self.owned.settings_problems(self.tmp)[0])

    def test_the_gate_refuses_a_recipe_that_make_would_leave_out(self):
        (self.tmp / "foundation.mk").write_text((self.dest / "foundation.mk").read_text())
        for text, lost in (("test:\n\tpytest\n", ["test"]), ("test: build ## mine\n\n# why\n\tpytest\n", ["test"]), ("test: ; pytest\n", ["test"]),
                           ("check \\\n  test: a \\\n  b\n\tpytest\n", ["check", "test"]), ("lint :\nifndef ODD\n\truff\nendif\n", ["lint"]),
                           ("test: my-test\nmy-test:\n\tpytest\n", []), ("test: my-test ## fast; all\n", []), ("test: my-test\n\nmy-test: ; pytest\ngate: more\n", []),
                           ("test: X = a;b\nlint := x\nA = $(B:.c=.o)\nserve:\n\t@echo test: x\n", []), ("gate: more\n\techo\n", [])):
            with self.subTest(text=text):
                (self.tmp / "Makefile").write_text(f"{text}\ninclude foundation.mk\n")
                found = self.owned.lost_recipes(self.tmp)
                self.assertEqual([re.search("recipe for `(.*?)`", line)[1] for line in found], lost)
                said = sh(["make", "-n", "help"], self.tmp, check=False).stderr  # what make itself says of it
                self.assertEqual(sorted(re.findall(r"overriding (?:recipe|commands) for target ['`](\w+)'", said)), lost)
        self.assertEqual(self.owned.lost_recipes(self.dest), [])
        (self.tmp / "Makefile").write_text("install:\n\tpip install x\n")
        self.assertIn("name its packages in requirements-dev.in", self.owned.lost_recipes(self.tmp)[0])
        makefile = self.dest / "Makefile"
        self.addCleanup(makefile.write_text, makefile.read_text())
        makefile.write_text(f"check:\n\ttrue\n{makefile.read_text()}")
        done = sh([sys.executable, "-m", "tools.foundation", "check"], self.dest, check=False)
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("call it `my-check` and add the line `check: my-check`", done.stderr)

    def test_the_gate_names_deny_rules_that_are_for_another_folder_than_the_sealed_data(self):
        for units, problems in (("units", 0), ("cars", 1)):
            (self.tmp / "policy.toml").write_text((self.dest / "policy.toml").read_text().replace('"units"', f'"{units}"'))
            found = self.problems(self.shared)
            self.assertEqual(len(found), problems, found)
        self.assertIn("units_dir is 'cars', but the deny rules", found[0])
        self.assertIn("put the old name back here, then `make change-answers NAME=demo units_dir=cars`", found[0])  # the hook refuses the rest

    def test_make_check_fails_without_a_shared_deny_rule(self):
        settings = self.dest / ".claude" / "settings.json"
        self.addCleanup(settings.write_text, settings.read_text())
        settings.write_text(settings.read_text().replace('      "Bash(make remove-key:*)",\n', ""))
        for command in (["make", "check", f"PY={sys.executable}"], [sys.executable, "-m", "tools.foundation", "check"]):
            done = sh(command, self.dest, check=False)
            self.assertNotEqual(done.returncode, 0)
            self.assertIn("Bash(make remove-key:*)", done.stdout + done.stderr)

    def test_an_update_changes_only_the_shared_entries_of_the_settings(self):
        def settings(deny, command, **more):
            return {"permissions": {"deny": deny, **more}, "hooks": {"PreToolUse": [{"hooks": [{"command": command}]}]}}
        old, new = settings(["a", "gone"], "guard 1"), settings(["a", "new"], "guard 2", allow=["Bash(*)"])
        mine = settings(["mine", "gone", "a"], "guard 1", allow=["Bash(ls:*)"])
        mine["hooks"]["Stop"] = [{"hooks": [{"command": "mine"}]}]
        text = updating.with_settings(json.dumps(mine), json.dumps(old), json.dumps(new))
        found = json.loads(text)
        self.assertEqual(found["permissions"], {"deny": ["mine", "a", "new"], "allow": ["Bash(ls:*)"]})  # never a permission
        self.assertEqual(found["hooks"], {**new["hooks"], "Stop": mine["hooks"]["Stop"]})
        self.assertEqual(updating.with_settings(text, json.dumps(new), json.dumps(new)), text)
        self.assertEqual(json.loads(updating.with_settings("{}", json.dumps(old), json.dumps(new))),
                         {"permissions": {"deny": ["a", "new"]}, "hooks": new["hooks"]})

    def test_an_update_puts_the_new_hook_in_the_place_of_the_old_one(self):
        old = json.loads(self.shared)
        del old["hooks"]["PreToolUse"][0]["hooks"][0]["onFailure"]  # as it was until v0.5.8
        [problem] = self.problems(old)
        self.assertIn('"onFailure": "block"', problem)
        mine = {**old, "model": "x"}
        mine["hooks"] = {"PreToolUse": [{"matcher": "Bash", "hooks": []}, *old["hooks"]["PreToolUse"]]}
        found = json.loads(updating.with_settings(json.dumps(mine), json.dumps(old), self.shared))
        self.assertEqual(self.problems(found), [])
        self.assertEqual(found["hooks"]["PreToolUse"], [mine["hooks"]["PreToolUse"][0], *json.loads(self.shared)["hooks"]["PreToolUse"]])

    def test_an_update_replaces_the_marked_block_and_keeps_the_rest(self):
        for name in self.owned.BLOCKS:
            now, shared = (self.dest / name).read_text(), self.owned.block(self.dest / name)
            mine = "above\n" + shared.replace("\n", "\nonce in the block\n", 1) + "below\n"
            self.assertEqual(updating.with_block(mine, now, now), f"above\n{shared}below\n")
            self.assertEqual(updating.with_block("mine\n", now, now), f"{now}\nmine\n")  # no block: the project's own lines come last

            first, *_, last = shared.splitlines(keepends=True)
            newer = now.replace(last, "newer\n" + last)
            endless = "above\n" + shared.removesuffix(last) + "below\n"
            self.assertEqual(updating.with_block(endless, now, newer), "above\n" + shared.replace(last, "newer\n" + last) + "below\n")
            for unclear in (endless.replace(first, first + "mine\n"), "above\n" + shared.removeprefix(first)):
                with self.assertRaises(ValueError):  # not the rules a second time
                    updating.with_block(unclear, now, newer)

    def test_a_line_that_both_changed_stays_as_the_project_has_it_and_the_rest_of_the_release_goes_in(self):
        mine, old, new = (self.tmp / name for name in ("mine", "old", "new"))
        for folder in (mine, old, new):
            folder.mkdir()
        same = "\n[a]\nx = 1\n\n# far away\n\n[b]\n"
        for ours, was, now, text, kept in (
                ("k = 2\n", "k = 1\n", "k = 3\n", "k = 2\n" + same + "new = 1\n", ["policy.toml"]),
                ("# mine\nk = 1\n", "k = 1\n", "k = 1\n", "# mine\nk = 1\n" + same + "new = 1\n", []),
                ("[b.c]\nnew = 2\n", "", "[c]\n", None, ["policy.toml"])):  # half of the release would be no TOML
            with self.subTest(ours=ours):
                end = "[b.c]\n" if text is None else ""
                for folder, start, last in ((mine, ours, ""), (old, was, ""), (new, now, f"{end}new = 1\n")):
                    (folder / "policy.toml").write_text(start + same + last)
                self.assertEqual(updating.carry_over(mine, old, new), kept)
                self.assertEqual((mine / "policy.toml").read_text(), text or ours + same)

    def update(self, source, pinned, ref):
        """The copier commands that an update runs, each faked, and why it was refused."""
        ran, real = [], subprocess.run
        (self.tmp / ".copier-answers.yml").write_text(f"_src_path: {source}\n_commit: {pinned}\n")

        def fake(cmd, **kwargs):
            if "copier" not in cmd:
                return real(cmd, **kwargs)
            ran.append(cmd)
            return subprocess.CompletedProcess(cmd, ref in cmd, "", "")  # the render of the pinned release passes, the new one fails

        with mock.patch.dict(os.environ, {"FOUNDATION_DRIFT_SOURCE": str(self.dest.parent / "tpl")}), \
                mock.patch.object(updating.subprocess, "run", fake), self.assertRaises(updating.drift.SealError) as refused:
            updating.update(self.tmp, ref)
        return ran, str(refused.exception)

    def test_an_update_checks_the_source_and_the_release_before_copier_runs_the_template_with_trust(self):
        tpl = self.dest.parent / "tpl"
        for tag in ("v0.0.1", "v0.0.2"):
            sh(["git", "commit", "-q", "--allow-empty", "-m", tag], tpl)
            sh(["git", "tag", "-f", tag], tpl)
        for source, pinned, ref, why in (("/tmp/elsewhere", "v0.0.1", "v0.0.2", "refusing to render"), ("", "v0.0.1", "v0.0.2", "refusing to render"),
                                         (tpl, "", "v0.0.2", "not a plain commit"), (tpl, "v0.0.1", "-x", "not a plain commit"),
                                         (tpl, "v0.0.1", "a b", "not a plain commit"), (tpl, "v0.0.2", "v0.0.1", "is not shown to be newer")):
            with self.subTest(why=why, source=source, ref=ref):
                ran, said = self.update(source, pinned, ref)
                self.assertEqual(ran, [])
                self.assertIn(why, said)
        ran, said = self.update(tpl, "v0.0.1", "v0.0.2")
        self.assertEqual([cmd[cmd.index("--vcs-ref") + 1] for cmd in ran], ["v0.0.1", "v0.0.2"], said)
        self.assertTrue(all("copy" in cmd and "--skip-tasks" in cmd for cmd in ran), ran)  # nothing of the template runs


if __name__ == "__main__":
    unittest.main()
