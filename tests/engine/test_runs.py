"""Unattended runs and alert confirmation, against a fake `claude` that records how it was called."""

import json
import os
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools.foundation import runs, seal  # noqa: E402

# The fake: records its argv and environment; as a run it prints a result, as a sender it prints SendMessage's success
# and writes the receiving session's transcript the way FAKE_PUSH says ("ok", "lost" or "none").
FAKE = r"""#!/bin/sh
echo "$*" >> "$FAKE_LOG"
echo "KEY=${ANTHROPIC_API_KEY-unset}" >> "$FAKE_LOG"
echo "ENV:CLAUDECODE=${CLAUDECODE-unset} USE=${CLAUDE_CODE_USE_BEDROCK-unset} BASE=${ANTHROPIC_BASE_URL-unset}" \
  "CFG=${CLAUDE_CONFIG_DIR-unset}" >> "$FAKE_LOG"
case "$*" in
*SendMessage*)
  to=$(echo "$*" | sed -n 's/.*named exactly "\([^"]*\)".*/\1/p'); [ -z "$FAKE_TO" ] || to="$FAKE_TO"
  echo "{\"type\":\"assistant\",\"message\":{\"content\":[{\"type\":\"tool_use\",\"id\":\"s1\",\"name\":\"SendMessage\",\"input\":{\"to\":\"$to\"}}]}}"
  echo '{"type":"user","message":{"content":[{"type":"tool_result","tool_use_id":"s1","content":"{\"success\":true}"}]}}'
  notice=$(echo "$*" | sed -n 's/.*Notice file: \(.*\)\.[ ]*Push.*/\1/p')
  [ -n "$notice" ] || notice=$(echo "$*" | sed -n 's/.*Notice file: \(.*\)$/\1/p')
  dir="$CLAUDE_CONFIG_DIR/projects/p"; mkdir -p "$dir"
  case "$FAKE_PUSH" in
  none) ;;
  *)
    result='Mobile push requested.'; err=false
    [ "$FAKE_PUSH" = lost ] && result='Mobile push not sent (Remote Control inactive).' && err=true
    {
      echo "{\"type\":\"user\",\"message\":{\"content\":\"Notice file: $notice Push: Urgent: look.\"}}"
      echo '{"type":"assistant","message":{"content":[{"type":"tool_use","id":"p1","name":"PushNotification","input":{"message":"Urgent: look."}}]}}'
      echo "{\"type\":\"user\",\"message\":{\"content\":[{\"type\":\"tool_result\",\"tool_use_id\":\"p1\",\"content\":\"$result\",\"is_error\":$err}]}}"
    } >> "$dir/s.jsonl"
  esac ;;
*) echo "$FAKE_RESULT" ;;
esac
"""


def fake_claude(root):
    path = root / "claude"
    path.write_text(FAKE)
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return str(path)


class Base(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)
        self.enterContext(mock.patch.dict(os.environ, {"FAKE_LOG": str(self.root / "log"), "FAKE_RESULT": "{}",
                                                       "FAKE_PUSH": "ok", "ANTHROPIC_API_KEY": "sk-test",
                                                       seal.CONFIG_ENV: str(self.root / "config" / "demo")}))
        os.environ.pop("CLAUDE_CONFIG_DIR", None)
        self.claude = fake_claude(self.root)
        (self.root / "log").write_text("")
        self.config = self.root / "login"
        self.enterContext(mock.patch.object(runs, "CONFIRM_WAIT", 0.05))
        self.enterContext(mock.patch.object(runs, "CONFIRM_POLL", 0.01))

    def log(self):
        return (self.root / "log").read_text()


class Runs(Base):
    def test_a_run_is_told_its_limits_and_gets_no_api_key(self):
        out = self.root / "out.json"
        limits = runs.limits_text("`make todo`")
        status = runs.run_claude(self.claude, "/go", ("Read", "Bash(make todo:*)"), limits, self.root, out)
        self.assertEqual(status, 0)
        said = self.log()
        self.assertIn("--permission-mode dontAsk", said)
        self.assertIn("--allowedTools Read Bash(make todo:*)", said)
        self.assertIn("--append-system-prompt " + limits, said)
        self.assertIn("KEY=unset", said)
        self.assertIn("--setting-sources project --strict-mcp-config", said)
        self.assertEqual(stat.S_IMODE(out.stat().st_mode), 0o600)
        self.assertIn("no for or while loop, pipe", limits)
        (self.root / "log").write_text("")
        runs.run_claude(self.claude, "/go", (), "x", self.root, out, strict_mcp=False,
                        setting_sources="user,project,local", mcp_config="/m.json")
        self.assertIn("--setting-sources user,project,local --mcp-config", self.log())
        self.assertNotIn("--strict-mcp-config", self.log())
        self.assertIn("--mcp-config /m.json", self.log())

    def test_a_run_over_its_time_limit_is_124(self):
        slow = self.root / "slow"
        slow.write_text("#!/bin/sh\nsleep 5\n")
        slow.chmod(0o755)
        self.assertEqual(runs.run_claude(str(slow), "/go", (), "x", self.root, self.root / "o", timeout=0.2), 124)

    def test_no_agent_starts_while_a_bundle_is_unlocked_in_any_project_of_this_computer(self):
        plain, out, store = self.root / "other" / "units" / "a" / "unlocked" / "human", self.root / "o", self.root / "config" / "other"
        plain.mkdir(parents=True)
        store.mkdir(parents=True)
        (store / "approved.json").write_text(json.dumps({f"{plain.parents[1]}/human": {"sha256": "", "keys": []}}))
        self.assertEqual(runs.run_claude(self.claude, "/go", (), "x", self.root, out), 75)
        self.assertEqual((runs.failed(out), runs.permission_denials(out)), ("a bundle is unlocked on this computer", []))
        self.assertIn(str(plain), runs.run_result(out)["result"])
        self.assertEqual(stat.S_IMODE(out.stat().st_mode), 0o600)
        sent = runs.send(self.config, "main", "Look. Push: Urgent: look.", self.claude, self.root)
        self.assertEqual(sent, runs.Sent(False, False, "a bundle is unlocked on this computer"))
        self.assertEqual(self.log(), "")
        shutil.rmtree(plain)  # what a crash or a hand leaves in the store holds nothing up
        self.assertEqual(runs.run_claude(self.claude, "/go", (), "x", self.root, out), 0)

    def test_no_agent_starts_while_a_damaged_list_of_approvals_may_hide_an_unlocked_bundle(self):
        out, store = self.root / "o", self.root / "config" / "other"
        store.mkdir(parents=True)
        for text in ('{"a/human": {"sha', "[]", b"\xff"):
            with self.subTest(text=text):
                (store / "approved.json").write_bytes(text if isinstance(text, bytes) else text.encode())
                self.assertEqual(runs.run_claude(self.claude, "/go", (), "x", self.root, out), 75)
                self.assertEqual(runs.failed(out), "nobody can tell whether a bundle is unlocked on this computer")
                self.assertIn(f"{store}/approved.json is damaged", runs.run_result(out)["result"])
                sent = runs.send(self.config, "main", "Look. Push: Urgent: look.", self.claude, self.root)
                self.assertEqual(sent, runs.Sent(False, False, runs.UNKNOWN))
        self.assertEqual(self.log(), "")

    def test_a_profile_is_passed_as_config_not_inherited(self):
        os.environ["CLAUDE_CONFIG_DIR"] = "/inherited"
        runs.run_claude(self.claude, "/go", (), "x", self.root, self.root / "o", config=self.config)
        self.assertIn(f"CFG={self.config}", self.log())
        self.assertNotIn("/inherited", self.log())
        (self.root / "log").write_text("")
        runs.run_claude(self.claude, "/go", (), "x", self.root, self.root / "o")
        self.assertIn("CFG=unset", self.log())

    def test_a_prompt_that_looks_like_a_flag_is_refused(self):
        with self.assertRaises(ValueError):
            runs.run_claude(self.claude, "--help", (), "x", self.root, self.root / "o")

    def test_ctrl_c_ends_the_run(self):
        with mock.patch.object(runs.subprocess.Popen, "communicate", side_effect=[KeyboardInterrupt, (b"", b""), (b"", b"")]), \
                mock.patch.object(runs.os, "killpg", wraps=os.killpg) as killed, self.assertRaises(KeyboardInterrupt):
            runs._run(["sleep", "30"], 60)
        self.assertEqual(killed.call_args_list[0].args[1], signal.SIGTERM)

    def test_a_stop_signal_ends_the_run_and_the_old_handlers_come_back(self):
        code = ("import signal, sys\nfrom tools.foundation import runs\nsignal.signal(signal.SIGHUP, getattr(signal, sys.argv[1]))\n"
                "before = [signal.getsignal(s) for s in (signal.SIGTERM, signal.SIGHUP)]\nruns._run(['true'], 60)\n"
                "assert before == [signal.getsignal(s) for s in (signal.SIGTERM, signal.SIGHUP)]\n"
                "runs._run(['sh', '-c', 'echo $$; exec sleep 30'], 60)\n")
        for hup, sent, status in (("SIG_DFL", [signal.SIGTERM], 143), ("SIG_DFL", [signal.SIGHUP], 129),
                                  ("SIG_IGN", [signal.SIGHUP, signal.SIGTERM], 143)):  # nohup: a closed terminal does not stop the run
            with self.subTest(hup=hup, sent=sent), subprocess.Popen([sys.executable, "-c", code, hup], stdout=subprocess.PIPE,
                                                                    cwd=Path(__file__).parents[1]) as runner:
                child = int(runner.stdout.readline())
                for signum in sent:
                    runner.send_signal(signum)
                    time.sleep(0.2)
                self.assertEqual(runner.wait(15), status)
                with self.assertRaises(ProcessLookupError):
                    os.kill(child, 0)

    def test_a_second_stop_signal_does_not_cut_the_clean_up_short(self):
        real, sent, waits = os.killpg, [], [subprocess.TimeoutExpired("sleep", 60)]  # the limit, without a clock: CI may be slow
        communicate = subprocess.Popen.communicate

        def wait(proc, timeout=None):
            if waits:
                raise waits.pop()
            return communicate(proc, timeout=timeout)

        def killpg(pid, signum):
            sent.append((pid, signum))
            if len(sent) == 1:  # HUP arrives before the first signal of the clean-up is out
                signal.raise_signal(signal.SIGHUP)
            real(pid, signum)
        with mock.patch.object(runs.os, "killpg", killpg), mock.patch.object(runs.subprocess.Popen, "communicate", wait), \
                self.assertRaises(SystemExit) as stopped:  # not only the time limit
            runs._run(["sleep", "30"], 60)
        self.assertEqual(([signum for _, signum in sent], stopped.exception.code), ([signal.SIGTERM, signal.SIGKILL], 129))
        with self.assertRaises(ProcessLookupError):
            os.kill(sent[0][0], 0)

    def test_a_child_that_left_the_group_and_holds_the_pipe_does_not_stall_the_return(self):
        began = time.monotonic()
        with mock.patch.object(runs, "GRACE", 0.5), self.assertRaises(subprocess.TimeoutExpired):
            runs._run([sys.executable, "-c", "import subprocess; subprocess.Popen(['sleep', '12'], start_new_session=True)\nimport time; time.sleep(30)"],
                      1, stdout=subprocess.PIPE)
        self.assertLess(time.monotonic() - began, 8)

    def test_the_time_limit_ends_the_childrens_process_group_too(self):
        slow = self.root / "slow"
        slow.write_text(f"#!/bin/sh\nsleep 30 &\necho $! > '{self.root}/child'\nwait\n")
        slow.chmod(0o755)
        began = time.monotonic()
        self.assertEqual(runs.run_claude(str(slow), "/go", (), "x", self.root, self.root / "o", timeout=0.5), 124)
        self.assertLess(time.monotonic() - began, 15)  # the child cannot stall the return
        pid = int((self.root / "child").read_text())
        for _ in range(50):
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                break
            time.sleep(0.1)
        else:
            self.fail("the child of the run was left running")

    def test_failed_reads_the_result_not_the_exit_status(self):
        def write(text):
            (self.root / "r.json").write_text(text)
            return runs.failed(self.root / "r.json")

        self.assertEqual(write('{"is_error": false, "subtype": "success", "result": "done"}'), "")
        self.assertEqual(write('{"is_error": true, "subtype": "error_max_turns"}'), "error_max_turns")
        self.assertEqual(write('{"subtype": "error_max_budget_usd"}'), "error_max_budget_usd")
        self.assertEqual(write('{"is_error": true, "subtype": "success", "result": "API Error: 401"}'), "error")
        self.assertEqual(write('{"result": "write failed: No space left on device"}'), "disk full")
        self.assertEqual(write("not json"), "no result")
        self.assertEqual(write("[1]"), "no result")
        self.assertEqual(runs.failed(self.root / "missing.json"), "no result")

    def test_denials_are_listed_and_odd_shapes_are_empty(self):
        def write(text):
            (self.root / "r.json").write_text(text)
            return runs.permission_denials(self.root / "r.json")

        got = write(json.dumps({"permission_denials": [
            {"tool_name": "Bash", "tool_input": {"command": "for p in a b; do sh x $p; done"}},
            {"tool_name": "Read", "tool_input": {"file_path": "/etc/hosts"}}, {"tool_name": "Read", "tool_input": "odd"}, "odd"]}))
        self.assertEqual(got, [("Bash", "for p in a b; do sh x $p; done"), ("Read", "/etc/hosts"), ("Read", "")])
        self.assertEqual(write('{"permission_denials": "x"}'), [])
        self.assertEqual(write("nope"), [])


def row(rtype, content):
    return json.dumps({"type": rtype, "message": {"content": content}})


def push(i, message, result, **extra):
    use = {"type": "tool_use", "id": i, "name": "PushNotification", "input": {"message": message}}
    got = {"type": "tool_result", "tool_use_id": i, "content": result, **extra}
    return [row("assistant", [use]), row("user", [got])]


class Transcript(Base):
    NOTICE = "/tmp/notices/n1.txt"
    SENT, LOST = "Mobile push requested.", "Mobile push not sent (Remote Control inactive)."

    def verdict(self, *rows):
        t = self.root / "session.jsonl"
        t.write_text("\n".join(rows) + "\n")
        return runs.transcript_push(t, self.NOTICE, "Urgent: look.")[0]

    def test_only_the_first_push_of_these_words_after_the_notice_decides(self):
        got = row("user", f"Notice file: {self.NOTICE} Push: Urgent: look.")
        # before the notice, or about something else, says nothing about it
        self.assertEqual(self.verdict(*push("t0", "Urgent: look.", self.SENT), got,
                                      *push("t1", "Build done.", self.SENT)), "pending")
        self.assertEqual(self.verdict(got, *push("t2", "Urgent: look.", self.SENT)), "confirmed")
        self.assertEqual(self.verdict(got, *push("t3", "Urgent: look.", self.SENT, is_error=True)), "failed")
        # a later success must not rescue an earlier failure
        self.assertEqual(self.verdict(got, *push("t4", "Urgent: look.", self.LOST),
                                      *push("t5", "Urgent: look.", self.SENT)), "failed")
        self.assertEqual(self.verdict("no notice here"), "absent")

    def test_interleaved_calls_are_decided_by_the_first_calls_own_result(self):
        got = row("user", f"Notice file: {self.NOTICE} Push: Urgent: look.")
        first_call, first_result = push("t1", "Urgent: look.", self.LOST, is_error=True)
        later_call, later_result = push("t2", "Urgent: look.", self.SENT)
        self.assertEqual(self.verdict(got, first_call, later_call, later_result, first_result), "failed")
        self.assertEqual(self.verdict(got, first_call, later_call, later_result), "pending")

    def test_a_changed_message_is_not_the_push(self):
        got = row("user", f"Notice file: {self.NOTICE} Push: Urgent: look.")
        for changed in ("Urgent: look. All is well.", "Not true: Urgent: look.", "Urgent: look"):
            self.assertEqual(self.verdict(got, *push("t1", changed, self.SENT)), "pending", changed)
        self.assertEqual(self.verdict(got, *push("t1", " Urgent: look.\n", self.SENT)), "confirmed")  # space around is no change
        # nor does it take the place of the exact one that follows
        self.assertEqual(self.verdict(got, *push("t1", "Urgent: look. Or not.", self.LOST),
                                      *push("t2", "Urgent: look.", self.SENT)), "confirmed")

    def test_a_session_that_pushed_other_words_is_said_to_have(self):
        got = row("user", f"Notice file: {self.NOTICE} Push: Urgent: look.")
        cfg = self.root / "cfg"
        (cfg / "projects" / "p").mkdir(parents=True)
        t = cfg / "projects" / "p" / "a.jsonl"

        def why(*rows):
            t.write_text("\n".join([got, *rows]) + "\n")
            sent = runs.wait_push(cfg, self.NOTICE, "Urgent: look.", since=0, wait=0)
            self.assertEqual((bool(sent), sent.reached), (False, True))
            return sent.why

        other = push("t1", "Something urgent.", self.SENT)
        self.assertEqual(why(*other), runs.OTHER_WORDS)
        self.assertNotIn("/remote-control", runs.unconfirmed_note(runs.OTHER_WORDS))
        self.assertIn(runs.OTHER_WORDS, runs.unconfirmed_note(runs.OTHER_WORDS))
        self.assertEqual(why(*other, push("t2", "Urgent: look.", self.SENT)[0]), runs.SILENT)  # the right one has no result yet

    def test_odd_records_never_confirm(self):
        got = row("user", f"Notice file: {self.NOTICE} Push: Urgent: look.")
        odd = {"type": "tool_use", "id": ["x"], "name": "PushNotification", "input": "Urgent: look."}
        unhashable = {"type": "tool_result", "tool_use_id": ["x"], "content": self.SENT}
        self.assertEqual(self.verdict(got, row("assistant", [odd]), row("user", [unhashable]), "{bad", "[1]"),
                         "pending")
        t = self.root / "unreadable.jsonl"
        t.write_text(got)
        if os.geteuid() == 0:  # root reads a mode 0 file
            return
        t.chmod(0)
        try:
            self.assertEqual(runs.transcript_push(t, self.NOTICE, "Urgent: look.")[0], "absent")
        finally:
            t.chmod(0o600)

    def test_took_needs_the_named_session_and_the_same_calls_result(self):
        def call(i, to):
            use = {"type": "tool_use", "id": i, "name": "SendMessage", "input": {"to": to}}
            return row("assistant", [use])

        def result(i, text='{"success":true}'):
            return json.dumps({"type": "user", "message": {"content": [
                {"type": "tool_result", "tool_use_id": i, "content": text}]}})

        self.assertTrue(runs.took([call("a", "Sam"), result("a")], "Sam"))
        self.assertFalse(runs.took([call("a", "Sam"), result("a").replace('"content": "', '"is_error": true, "content": "')], "Sam"))
        self.assertFalse(runs.took([call("a", "Other"), result("a")], "Sam"))  # another session's call
        self.assertFalse(runs.took([call("a", "Sam"), result("b")], "Sam"))  # another call's success
        self.assertFalse(runs.took([call("a", "Sam"), result("a", "no")], "Sam"))
        for swapped in ([call("a", "Sam").replace("assistant", "user"), result("a")], [call("a", "Sam"), result("a").replace("user", "assistant")]):
            self.assertFalse(runs.took(swapped, "Sam"))  # a call is the assistant's, its result is not
        self.assertFalse(runs.took(["not json", "[]", '{"type":"user","message":{"content":[5]}}'], "Sam"))
        odd = json.dumps({"type": "user", "message": {"content": [{"type": "tool_result", "tool_use_id": ["x"]}]}})
        self.assertFalse(runs.took([call("a", "Sam"), odd], "Sam"))

    def test_an_empty_push_confirms_nothing(self):
        got = row("user", f"Notice file: {self.NOTICE} Push:")
        t = self.root / "e.jsonl"
        t.write_text("\n".join([got, *push("t1", "Anything.", self.SENT)]) + "\n")
        self.assertEqual(runs.transcript_push(t, self.NOTICE, ""), ("absent", ""))

    def test_the_first_matching_push_across_two_transcripts_decides_per_file(self):
        got = row("user", f"Notice file: {self.NOTICE} Push: Urgent: look.")
        a, b = self.root / "a.jsonl", self.root / "b.jsonl"
        a.write_text("\n".join([got, *push("t1", "Urgent: look.", self.LOST)]) + "\n")
        b.write_text("\n".join(["x", *push("t2", "Urgent: look.", self.SENT)]) + "\n")  # another session's push
        self.assertEqual(runs.transcript_push(a, self.NOTICE, "Urgent: look.")[0], "failed")
        self.assertEqual(runs.transcript_push(b, self.NOTICE, "Urgent: look.")[0], "absent")
        # wait_push looks at every changed transcript: a failure in one is not hidden by a push in another
        cfg = self.root / "cfg"
        (cfg / "projects" / "p").mkdir(parents=True)
        shutil.copy(a, cfg / "projects" / "p" / "a.jsonl")
        shutil.copy(b, cfg / "projects" / "p" / "b.jsonl")
        got = runs.wait_push(cfg, self.NOTICE, "Urgent: look.", since=0, wait=0)
        self.assertEqual((bool(got), got.why), (False, runs.RC_INACTIVE))


class Send(Base):
    def send(self, **kw):
        return runs.send(self.config, "Sam's Project", "ALERT head. Push: Urgent: look.", self.claude, self.root / "st",
                         **kw)

    def test_a_confirmed_push_is_delivered_and_the_notice_kept(self):
        sent = self.send()
        self.assertTrue(sent)
        self.assertEqual(sent, runs.Sent(True, True))
        self.assertEqual(len(list((self.root / "st" / "notices").glob("*-Sam_s_Project.txt"))), 1)
        self.assertIn('to the session named exactly "Sam\'s Project"', self.log())
        self.assertIn("KEY=unset", self.log())

    def test_a_push_the_session_could_not_make_is_reached_but_not_delivered(self):
        os.environ["FAKE_PUSH"] = "lost"
        sent = self.send()
        self.assertEqual((bool(sent), sent.reached, sent.why), (False, True, runs.RC_INACTIVE))
        self.assertIn("/remote-control", runs.unconfirmed_note(sent.why))

    def test_a_silent_session_is_reached_but_unconfirmed_within_the_wait(self):
        os.environ["FAKE_PUSH"] = "none"
        sent = self.send()
        self.assertEqual((bool(sent), sent.reached, sent.why), (False, True, runs.SILENT))
        self.assertEqual(self.send(wait=0).why, runs.SILENT)  # a wait of 0 still looks once

    def test_a_wrong_session_name_or_an_empty_push_is_refused(self):
        with self.assertRaises(ValueError):
            runs.send(self.config, 'x"; rm', "t Push: y", self.claude, self.root / "st")
        empty = runs.send(self.config, "Sam", "t Push: ", self.claude, self.root / "st")
        self.assertEqual((bool(empty), empty.reached), (False, False))
        self.assertIn("Push:", empty.why)
        self.assertFalse(runs.send(self.config, "Sam", "no marker", self.claude, self.root / "st"))
        # the receiving session would push only the words after the second marker
        self.assertFalse(runs.send(self.config, "Sam", "t Push: a\nPush: b", self.claude, self.root / "st"))
        self.assertEqual(self.log(), "")  # nothing was run

    def test_the_words_the_sender_is_told_are_the_words_compared(self):
        sent = runs.send(self.config, "Sam", "ALERT head. Push:  Urgent: look. \n", self.claude, self.root / "st")
        self.assertTrue(sent)
        self.assertIn(". Push: Urgent: look. --permission-mode", self.log())
        # the receiving session is told, before the marker, to push those words and no others
        self.assertIn(f"ALERT head. {runs.PUSH_ASK} Notice file: ", self.log())

    def test_a_success_for_another_session_is_not_delivery(self):
        os.environ["FAKE_TO"] = "Someone Else"
        self.assertEqual(self.send(), runs.Sent(False))
        os.environ["FAKE_TO"] = "Sam's Project [ab12]"  # a name with a ref is not the session
        self.assertEqual(self.send(), runs.Sent(False))

    def test_the_notice_folder_and_file_are_private(self):
        old = os.umask(0o022)
        self.addCleanup(os.umask, old)
        (self.root / "st" / "notices").mkdir(parents=True, mode=0o755)
        (self.root / "st" / "notices").chmod(0o755)
        self.send()
        folder = self.root / "st" / "notices"
        self.assertEqual(stat.S_IMODE(folder.stat().st_mode), 0o700)
        self.assertEqual({stat.S_IMODE(p.stat().st_mode) for p in folder.iterdir()}, {0o600})

    def test_the_sender_loads_no_settings_or_mcp_and_inherits_no_identity(self):
        os.environ.update({"CLAUDECODE": "1", "CLAUDE_CODE_USE_BEDROCK": "1", "ANTHROPIC_BASE_URL": "x"})
        self.send()
        said = self.log()
        self.assertIn("--setting-sources  --strict-mcp-config", said)
        self.assertIn("KEY=unset", said)
        self.assertEqual(runs.clean_env({"CLAUDECODE": "1", "CLAUDE_CODE_USE_VERTEX": "1", "ANTHROPIC_X": "1",
                                         "HOME": "h", "CLAUDE_CONFIG_DIR": "c"}), {"HOME": "h"})
        self.assertIn("ENV:CLAUDECODE=unset USE=unset BASE=unset", self.log())

    def test_the_connector_switch_is_not_inherited(self):
        self.assertEqual(runs.clean_env({"ENABLE_CLAUDEAI_MCP_SERVERS": "true", "HOME": "h"}), {"HOME": "h"})
        os.environ["ENABLE_CLAUDEAI_MCP_SERVERS"] = "false"
        self.assertNotIn("ENABLE_CLAUDEAI_MCP_SERVERS", runs.clean_env())

    def test_a_session_that_is_not_there_is_not_reached(self):
        gone = self.root / "gone"
        gone.write_text("#!/bin/sh\necho '{\"type\":\"user\",\"message\":{\"content\":[]}}'\n")
        gone.chmod(0o755)
        sent = runs.send(self.config, "Sam", "x Push: y", str(gone), self.root / "st")
        self.assertEqual(sent, runs.Sent(False))
        self.assertEqual(runs.send(self.config, "Sam", "x Push: y", str(self.root / "nope"), self.root / "st"),
                         runs.Sent(False))


if __name__ == "__main__":
    unittest.main()
