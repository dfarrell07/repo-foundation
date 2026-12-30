"""The files that a project owns and the template has a part in: what an update puts there, and what the gate finds missing."""

import importlib.util
import json
import re
import sys
import tempfile
import unittest
from pathlib import Path

from tests.test_render import COPIER, git_init, sh, snapshot_template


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
        own["hooks"]["PreToolUse"][1]["matcher"] = "Bash"  # the guard no longer sees every tool
        self.assertIn("guard.py", self.problems(own)[0])
        for off in ({"disableAllHooks": True}, {"permissions": {**own["permissions"], "defaultMode": "plan"}}):
            self.assertIn("is not for a project to set", self.problems({**json.loads(self.shared), **off})[0])
        for broken in ("", "[]", "{", '{"permissions": []}', '{"hooks": {"PreToolUse": "x"}}', '{"permissions": {"deny": {}}}'):
            self.assertIn("cannot be read", self.problems(broken)[0], broken)
        (self.tmp / ".claude" / "settings.json").unlink()
        self.assertIn("cannot be read", self.owned.settings_problems(self.tmp)[0])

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
        text = self.owned.with_settings(json.dumps(mine), json.dumps(old), json.dumps(new))
        found = json.loads(text)
        self.assertEqual(found["permissions"], {"deny": ["mine", "a", "new"], "allow": ["Bash(ls:*)"]})  # never a permission
        self.assertEqual(found["hooks"], {**new["hooks"], "Stop": mine["hooks"]["Stop"]})
        self.assertEqual(self.owned.with_settings(text, json.dumps(new), json.dumps(new)), text)
        self.assertEqual(json.loads(self.owned.with_settings("{}", json.dumps(old), json.dumps(new))),
                         {"permissions": {"deny": ["a", "new"]}, "hooks": new["hooks"]})

    def test_an_update_replaces_the_marked_block_and_keeps_the_rest(self):
        for name in self.owned.BLOCKS:
            now, shared = (self.dest / name).read_text(), self.owned.block(self.dest / name)
            mine = "above\n" + shared.replace("\n", "\nonce in the block\n", 1) + "below\n"
            self.assertEqual(self.owned.with_block(mine, now, now), f"above\n{shared}below\n")
            self.assertEqual(self.owned.with_block("mine\n", now, now), f"{now}\nmine\n")  # no block: the project's own lines come last

            first, *_, last = shared.splitlines(keepends=True)
            newer = now.replace(last, "newer\n" + last)
            endless = "above\n" + shared.removesuffix(last) + "below\n"
            self.assertEqual(self.owned.with_block(endless, now, newer), "above\n" + shared.replace(last, "newer\n" + last) + "below\n")
            for unclear in (endless.replace(first, first + "mine\n"), "above\n" + shared.removeprefix(first)):
                with self.assertRaises(ValueError):  # not the rules a second time
                    self.owned.with_block(unclear, now, newer)


if __name__ == "__main__":
    unittest.main()
