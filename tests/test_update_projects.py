"""The scripts that look after the projects, run from a snapshot of this template on made-up projects, with a stand-in for `gh`."""

import json
import os
import subprocess
import sys
import tempfile
import tomllib
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest import mock

from tests.test_render import COPIER, ROOT, engine, git_init, sh, snapshot_template

sys.path.insert(0, str(ROOT / "scripts"))
import first_move  # noqa: E402

GH = '''#!{python}
import base64, datetime, json, subprocess, sys
from pathlib import Path
state = Path({state!r})
args = sys.argv[1:]
assert args.pop(0) == "api"
path = args.pop(0)
body = json.load(sys.stdin) if "--input" in args else None
pulls = json.loads((state / "pulls.json").read_text())
for pull in pulls:
    if pull["merged_at"]:
        continue  # it keeps the commit that was merged
    tip = subprocess.run(["git", "-C", str(state / pull["repo"]), "rev-parse", pull["head"]["ref"]], capture_output=True, text=True)
    pull["head"]["sha"] = tip.stdout.strip()
with open(state / "calls", "a") as calls:
    calls.write(path + "\\n")
def done(value):
    (state / "pulls.json").write_text(json.dumps(pulls))
    print(json.dumps(value))
    sys.exit()
repos = json.loads((state / "repos.json").read_text())
if path == "user":
    done({{"login": "me"}})
if path == "user/repos":
    name = "me/" + body["name"]
    subprocess.run(["git", "init", "-q", "--bare", "-b", "main", str(state / name)], check=True)
    new = {{**body, "full_name": name, "clone_url": str(state / name), "default_branch": "main"}}
    (state / "repos.json").write_text(json.dumps([*repos, new]))
    if (state / "lose").exists():
        sys.exit("gh: Bad Gateway (HTTP 502)")
    done(new)
if path.startswith("user/repos"):  # one repository on a page
    page = int(path.rsplit("=", 1)[1])
    done(repos[page - 1:page])
if path.count("/") == 2:
    found = [repo for repo in repos if "repos/" + repo["full_name"] == path]
    done(found[0]) if found else sys.exit("gh: Not Found (HTTP 404)")
name, rest = "/".join(path.split("/")[1:3]), path.split("/", 3)[3]
mine = [p for p in pulls if p["repo"] == name]
if rest == "vulnerability-alerts":
    known = json.loads((state / "settings.json").read_text())
    if body is None and name + "/alerts" not in known:
        sys.exit("gh: Vulnerability alerts are disabled. (HTTP 404)")
    if body is not None:
        assert args[args.index("--method") + 1] == "PUT"
        (state / "settings.json").write_text(json.dumps({{**known, name + "/alerts": True}}))
    sys.exit()  # HTTP 204: nothing to print
if rest.startswith(("rulesets", "actions/")):
    if name == "me/private":
        sys.exit("gh: Upgrade to GitHub Pro or make this repository public to enable this feature. (HTTP 403)")
    known, key = json.loads((state / "settings.json").read_text()), name + "/" + rest.split("?")[0]
    if body and args[args.index("--method") + 1] == "POST":
        key += "/" + str(len(known) + 1)
    if not body:
        done([{{"id": int(k.rsplit("/", 1)[1]), "name": v["name"]}} for k, v in known.items() if k.startswith(key + "/")]
             if rest.startswith("rulesets?") else known.get(key, {{"approval_policy": "first_time_contributors"}}))
    known[key] = body
    (state / "settings.json").write_text(json.dumps(known))
    sys.exit()  # nothing to print, as for HTTP 204
if rest.startswith("rules/branches/main"):
    known = json.loads((state / "settings.json").read_text())
    done([rule for key, value in known.items() if key.startswith(name + "/rulesets/") for rule in value["rules"]])
if rest == "branches/main/protection":
    known = json.loads((state / "settings.json").read_text())
    done(known[name + "/protection"]) if name + "/protection" in known else sys.exit("gh: Branch not protected (HTTP 404)")
if rest.startswith("contents/.github/workflows"):
    path, ref = rest.removeprefix("contents/").split("?ref=")
    git = ["git", "-C", str(state / name)]
    if path.endswith("workflows"):
        there = subprocess.run([*git, "ls-tree", "--name-only", ref, path + "/"], capture_output=True, text=True).stdout.split()
        done([{{"name": Path(file).name, "path": file}} for file in there])
    shown = subprocess.run([*git, "show", ref + ":" + path], capture_output=True)
    done({{"content": base64.encodebytes(shown.stdout).decode()}})
if rest == "contents/.copier-answers.yml":
    if name == "me/forbidden":
        sys.exit("gh: Forbidden (HTTP 403)")
    shown = subprocess.run(["git", "-C", str(state / name), "show", "main:.copier-answers.yml"], capture_output=True)
    if shown.returncode:
        sys.exit("gh: Not Found (HTTP 404)")
    done({{"content": base64.encodebytes(shown.stdout).decode()}})
if rest.startswith("pulls?state=all&head="):
    done([p for p in reversed(mine) if p["owner"] + ":" + p["head"]["ref"] == rest.split("head=")[1]])
if rest.startswith("pulls?state=open"):
    done([p for p in mine if p["state"] == "open"])
if rest == "pulls":
    if (state / "refuse").exists():
        sys.exit("gh: Validation Failed (HTTP 422)")
    new = {{**body, "repo": name, "owner": name.split("/")[0], "number": len(pulls) + 1, "state": "open", "merged_at": None,
           "created_at": datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ"), "head": {{"ref": body["head"], "repo": {{"full_name": name}}}},
           "html_url": f"https://example.invalid/{{name}}/pull/{{len(pulls) + 1}}"}}
    pulls.append(new)
    if (state / "lose").exists():
        (state / "pulls.json").write_text(json.dumps(pulls))
        sys.exit("gh: Bad Gateway (HTTP 502)")
    done(new)
number = int(rest.split("/")[1])
one = next(p for p in mine if p["number"] == number)
if not body:
    if (state / "thinking").exists():
        (state / "thinking").unlink()
        done({{**one, "mergeable": None}})
    merge = ["git", "-C", str(state / name), "merge-tree", "--write-tree", one["base"], one["head"]["ref"]]
    done({{**one, "mergeable": subprocess.run(merge, capture_output=True).returncode == 0}})
one.update(body)
done(one)
'''


class UpdateProjects(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.tmp = Path(folder.name)
        self.tpl, self.state = self.tmp / "tpl", self.tmp / "state"
        snapshot_template(self.tpl)
        self.state.mkdir()
        self.repos = []
        (self.state / "repos.json").write_text("[]")
        (self.state / "pulls.json").write_text("[]")
        (self.tmp / "bin").mkdir()
        gh = self.tmp / "bin" / "gh"
        gh.write_text(GH.format(python=sys.executable, state=str(self.state)))
        gh.chmod(0o755)
        (self.tmp / "config").write_text("[user]\n\tname = t\n\temail = t@example.invalid\n")
        self.env = {"GIT_CONFIG_GLOBAL": str(self.tmp / "config"), "PATH": f"{self.tmp / 'bin'}{os.pathsep}{os.environ['PATH']}",
                    "FOUNDATION_DRIFT_SOURCE": str(self.tpl), "COPIER_CACHE_DIR": str(self.tmp / "cache"), "CI": ""}
        self.release("v0.0.1", {})

    def project(self, name, edit=None, ref="v0.0.1", answers=(), **flags):
        """A bare repository `me/<name>` rendered from this release of the template, on the stand-in's list."""
        work, bare = self.tmp / name, self.state / "me" / name
        work.mkdir()
        git_init(work)
        data = [f"-d{answer}" for answer in (f"project_name={name}", *answers)]
        sh([*COPIER, "copy", "--trust", "--defaults", "--vcs-ref", ref, *data, str(self.tpl), str(work)], work)
        if edit:
            edit(work)
        self.listed(name, work, bare, **flags)
        return bare

    def other(self, name, answers, jobs="", **flags):
        """A repository `me/<name>` with nothing but an answers file, and a workflow with these jobs."""
        work = self.tmp / name
        work.mkdir()
        git_init(work)
        (work / ".copier-answers.yml").write_text(answers)
        if jobs:
            (work / ".github" / "workflows").mkdir(parents=True)
            (work / ".github" / "workflows" / "ci.yml").write_text(f"jobs:\n{jobs}")
        self.listed(name, work, self.state / "me" / name, **flags)

    def listed(self, name, work, bare, **flags):
        sh(["git", "add", "-A"], work)
        long_ago = datetime.now(UTC) - timedelta(days=30)
        sh(["env", f"GIT_COMMITTER_DATE={long_ago.isoformat()}", "git", "commit", "-qm", "init"], work)
        sh(["git", "clone", "-q", "--bare", str(work), str(bare)], self.tmp)
        self.repos.append({"full_name": f"me/{name}", "owner": {"login": "me"}, "archived": False, "fork": False, "clone_url": str(bare),
                           "default_branch": "main", "topics": [], "private": False, **flags})
        (self.state / "repos.json").write_text(json.dumps(self.repos))

    def release(self, tag, appended, brings=""):
        """Tag a release that appends a line to the named files, or adds them."""
        for name, line in appended.items():
            path = self.tpl / "template" / name
            path.write_text((path.read_text() if path.exists() else "") + line + "\n")
        log = self.tpl / "CHANGELOG.md"
        log.write_text(log.read_text().replace("## v0.5.8", f"## {tag} (test)\n\nWhat {tag} brings.\n{brings}\n## v0.5.8", 1))
        sh(["git", "add", "-A"], self.tpl)
        sh(["git", "commit", "-qm", tag], self.tpl)
        sh(["git", "tag", "--force", tag], self.tpl)

    def run_script(self, *args, code=0, script="update_projects.py"):
        done = subprocess.run([sys.executable, str(self.tpl / "scripts" / script), *args], cwd=self.tmp, capture_output=True,
                              text=True, env={**os.environ, "GIT_CONFIG_NOSYSTEM": "1", **self.env}, check=False)
        self.assertEqual(done.returncode, code, done.stdout[-1500:] + done.stderr[-1500:])
        return done.stdout + done.stderr

    def pulls(self):
        return json.loads((self.state / "pulls.json").read_text())

    def edit_pulls(self, **fields):
        """GitHub's answer about every pull request has these fields now."""
        (self.state / "pulls.json").write_text(json.dumps([{**pull, **fields} for pull in self.pulls()]))

    def opened(self, days):
        self.edit_pulls(created_at=(datetime.now(UTC) - timedelta(days=days)).isoformat())

    def merge(self, bare, branch):
        """As a person does it on GitHub: a merge commit of today."""
        work = Path(tempfile.mkdtemp(dir=self.tmp))
        sh(["git", "clone", "-q", str(bare), str(work / "w")], self.tmp)
        subprocess.run(["git", "merge", "-q", "--no-ff", "-m", "Merge", f"origin/{branch}"], cwd=work / "w", env={**os.environ, **self.env},
                       check=True)
        sh(["git", "push", "-q", "origin", "main"], work / "w")

    def show(self, bare, ref, path):
        return sh(["git", "show", f"{ref}:{path}"], bare).stdout

    def change_by_hand(self, bare, branch, *options, path="by-hand.md", text="# mine\n"):
        """Somebody's commit on a branch."""
        work = Path(tempfile.mkdtemp(dir=self.tmp))
        sh(["git", "clone", "-q", "-b", branch, str(bare), str(work / "w")], self.tmp)
        with open(work / "w" / path, "a") as f:
            f.write(text)
        sh(["git", "add", "-A"], work / "w")
        subprocess.run(["git", "commit", "-qm", "By hand", *options], cwd=work / "w", env={**os.environ, **self.env}, check=True)
        sh(["git", "push", "-q", "--force", "origin", branch], work / "w")

    def test_an_engine_that_is_not_its_release_is_named_every_day_and_one_pull_request_puts_it_back(self):
        def edit(work):
            seal = work / "tools" / "foundation" / "seal.py"
            seal.write_text(seal.read_text() + "# looser\n")
        demo = self.project("demo", edit)
        differs = "me/demo: tools/foundation/seal.py: differs from the template at the pinned commit\n"
        said = self.run_script(code=1)
        self.assertTrue("me/demo: opened https://" in said and said.endswith(differs), said)
        self.assertEqual(self.run_script(code=1), differs)
        [pull] = self.pulls()
        self.assertEqual(sh(["git", "diff", "--name-only", "main", pull["head"]["ref"]], demo).stdout, "tools/foundation/seal.py\n")
        self.assertIn("- the project's edit of tools/foundation/seal.py was dropped\n", pull["body"])
        self.assertIn("\nLoosens: no, ", pull["body"])
        self.assertNotIn("changelog", pull["body"])
        self.release("v0.0.2", {"docs/runs.md": "two"})
        self.assertIn("opened", self.run_script(code=1))
        self.assertEqual([p["state"] for p in self.pulls()], ["closed", "open"])  # the next release puts it back as well
        self.assertNotIn("looser", self.show(demo, "foundation-v0.0.2", "tools/foundation/seal.py"))
        sh(["git", "update-ref", "refs/heads/main", "foundation-v0.0.2"], demo)
        self.assertEqual(self.run_script(), "")

    def test_a_shared_file_that_is_edited_again_after_the_repair_was_merged_is_put_back_again(self):
        demo = self.project("demo")
        for n, branch_is_deleted in ((1, False), (2, True), (3, False)):
            self.change_by_hand(demo, "main", path="docs/runs.md")
            self.assertIn("me/demo: opened https://", self.run_script(code=1))
            self.assertEqual(len(self.pulls()), n)
            self.assertNotIn("mine", self.show(demo, "foundation-v0.0.1-repair", "docs/runs.md"))
            self.merge(demo, "foundation-v0.0.1-repair")
            self.edit_pulls(state="closed", merged_at="2026-01-01T00:00:00Z")
            self.assertEqual(self.run_script(), "")
            if branch_is_deleted:
                sh(["git", "branch", "-D", "foundation-v0.0.1-repair"], demo)
        self.change_by_hand(demo, "main", path="docs/runs.md")
        (self.state / "refuse").touch()
        self.assertIn("HTTP 422", self.run_script(code=1))  # pushed, but not opened
        (self.state / "refuse").unlink()
        self.assertIn("opened", self.run_script(code=1))
        self.edit_pulls(state="closed")  # by a person who wants the edit
        self.assertNotIn("opened", self.run_script(code=1))

    def test_one_project_can_be_named(self):
        for name in ("one", "two"):
            self.project(name)
        self.release("v0.0.2", {"docs/runs.md": "two"})
        self.assertIn("me/two: opened", self.run_script("--repo", "me/two"))
        self.assertEqual([p["repo"] for p in self.pulls()], ["me/two"])
        self.assertIn("there is no repository me/three", self.run_script("--repo", "me/three", code=1))

    def test_a_named_project_waits_for_the_first_ones_too(self):
        first = self.project("first", topics=["foundation-first"])
        self.project("demo")
        self.other("plain", "")
        self.release("v0.0.2", {"docs/runs.md": "two"})
        self.assertEqual(self.run_script("--repo", "me/demo"), "me/demo: v0.0.2 comes once merged in me/first\n")
        self.assertEqual(self.pulls(), [])  # nor one in a project that was not named
        self.assertIn("no repository of this account", self.run_script("--repo", "me/plain", code=1))
        self.assertIn("me/first: opened", self.run_script("--repo", "me/first"))
        self.edit_pulls(state="closed")  # the release is stopped
        self.assertIn("comes once merged in me/first", self.run_script("--repo", "me/demo"))
        sh(["git", "update-ref", "refs/heads/main", "foundation-v0.0.2"], first)
        self.assertIn("me/demo: opened", self.run_script("--repo", "me/demo"))

    def test_a_release_that_a_newer_one_mends_goes_no_further_than_the_first_projects(self):
        self.project("demo")
        one = self.project("one", topics=["foundation-first"])
        for release in ("v0.0.2", "v0.0.3"):
            self.release(release, {"docs/runs.md": release})
            self.run_script()
            self.assertEqual({p["repo"] for p in self.pulls()}, {"me/one"})
            self.merge(one, f"foundation-{release}")
        self.run_script()
        self.assertEqual((self.pulls()[-1]["repo"], self.pulls()[-1]["head"]["ref"]), ("me/demo", "foundation-v0.0.3"))

    def test_a_project_behind_gets_one_pull_request_with_the_release_and_its_own_changes(self):
        def edit(work):
            (work / "policy.toml").write_text((work / "policy.toml").read_text().replace("\n", "\n# mine\n", 1))
            (work / "Makefile").write_text((work / "Makefile").read_text() + "# mine\n")
            (work / "requirements-dev.txt").write_text("# mine\n" + (work / "requirements-dev.txt").read_text())
            (work / ".gitattributes").unlink()
            (work / "README.md").unlink()
            (work / "AGENTS.md").unlink()
            (work / "AGENTS.md").symlink_to(self.tmp / "only-on-the-owners-machine.md")
            (work / ".gitignore").write_text((work / ".gitignore").read_text() + "*.added\n")
            (work / ".github" / "dependabot.yml").rename(outside)
            (work / ".github" / "dependabot.yml").symlink_to(outside)
        outside = self.tmp / "outside"
        demo = self.project("demo", edit)
        self.project("shelved", archived=True)
        self.project("forked", fork=True)
        self.other("other", "_src_path: gh:someone/else\n_commit: v1.0.0\nnested:\n  - a\n")
        before = sh(["git", "rev-parse", "main"], demo).stdout
        side = sh(["git", "commit-tree", "-m", "side", "HEAD^{tree}"], self.tpl).stdout.strip()
        sh(["git", "tag", "v9.0.0", side], self.tpl)  # not on the main branch: not a release
        damaged = "".join(f"me/demo: {name}: its shared block differs from the template at the pinned commit\n"
                          for name in ("AGENTS.md", ".gitattributes"))
        self.assertTrue(self.run_script("--dry-run", code=1).endswith(damaged))
        self.release("v0.0.2", {"tools/foundation/seal.py": "# new", "policy.toml.jinja": "# new", "Makefile.jinja": "# new",
                                "requirements-dev.txt": "# new", ".github/dependabot.yml": "# new", "docs/new.added": "new"})

        self.assertIn("would open a pull request for v0.0.2", self.run_script("--dry-run", code=1))
        self.assertEqual((self.pulls(), sh(["git", "branch", "--list", "foundation-*"], demo).stdout), ([], ""))

        self.assertIn("me/demo: opened https://", self.run_script(code=1))
        [pull] = self.pulls()
        self.assertEqual((pull["repo"], pull["head"]["ref"], pull["base"]), ("me/demo", "foundation-v0.0.2", "main"))
        self.assertIn("What v0.0.2 brings.", pull["body"])
        self.assertIn("\n\nLoosens: no, since what a release loosens was settled in repo-foundation\n\n", pull["body"])
        self.assertNotIn("## v0.5.8", pull["body"])
        self.assertIn("# new", self.show(demo, "foundation-v0.0.2", "tools/foundation/seal.py"))
        policy = self.show(demo, "foundation-v0.0.2", "policy.toml")
        self.assertTrue("# mine" in policy and "# new" in policy, "both changes to a file of the project's own merge")
        taken, kept = pull["body"].split("took the template's change:")[1].split("changed the same lines")
        # a lock file is taken whole or not at all, and nothing is written through a symlink out of the clone
        self.assertIn("- Makefile\n- .github/dependabot.yml\n- requirements-dev.txt\n", kept)
        self.assertIn("- AGENTS.md: its shared block differs", pull["body"].split("To fix before merging")[1].split("\n\n")[0])
        self.assertNotIn("# new", outside.read_text())
        self.assertIn("- policy.toml\n", taken)
        self.assertEqual(self.show(demo, "foundation-v0.0.2", "docs/new.added"), "new\n")  # also what the project's .gitignore covers
        diff = pull["body"].split("````diff")[1]
        self.assertTrue("\n+# new\n" in diff and "requirements" not in diff and "mine" not in pull["body"], diff)
        self.assertEqual(self.show(demo, "foundation-v0.0.2", "Makefile"), self.show(demo, "main", "Makefile"))
        files = sh(["git", "ls-tree", "--name-only", "foundation-v0.0.2"], demo).stdout.split()
        self.assertTrue(".gitattributes" in files and "README.md" not in files)  # the template has a part in the first
        self.assertIn("AGENTS.md", files)  # a link to nowhere here
        self.assertEqual(sh(["git", "rev-parse", "main"], demo).stdout, before)
        clone = self.tmp / "clone"
        sh(["git", "clone", "-q", "-b", "foundation-v0.0.2", str(demo), str(clone)], self.tmp)
        subprocess.run(["make", "drift", f"PY={sys.executable}"], cwd=clone, env={**os.environ, **self.env}, check=True,
                       capture_output=True)

        self.assertEqual(self.run_script(code=1), damaged)
        self.assertEqual(len(self.pulls()), 1)

    def test_the_next_release_replaces_an_untouched_pull_request_only(self):
        demo = self.project("demo")
        self.release("v0.0.2", {"tools/foundation/seal.py": "# two"})
        self.run_script()
        self.release("v0.0.10", {"tools/foundation/seal.py": "# ten"})
        (self.state / "lose").touch()
        self.opened(8)
        self.assertIn("HTTP 502", self.run_script(code=1))  # it was opened, but the answer was lost
        (self.state / "lose").unlink()
        self.opened(0)
        self.assertEqual(self.run_script("--dry-run"), "")
        self.assertEqual([p["state"] for p in self.pulls()], ["open", "open"])
        self.assertEqual(self.run_script(), "")
        self.assertEqual([(p["state"], p["head"]["ref"]) for p in self.pulls()],
                         [("closed", "foundation-v0.0.2"), ("open", "foundation-v0.0.10")])
        self.assertIn("What v0.0.2 brings.", self.pulls()[1]["body"])
        self.change_by_hand(demo, "foundation-v0.0.10", "--amend")  # still one commit, as the script made it
        pulls = self.pulls()
        pulls[1]["body"] += "\nBy hand: " + sh(["git", "rev-parse", "foundation-v0.0.10"], demo).stdout
        stranger = {"number": 3, "head": {"ref": "foundation-v0.0.10", "repo": {"full_name": "stranger/demo"}}, "owner": "stranger"}
        (self.state / "pulls.json").write_text(json.dumps([*pulls, {**pulls[1], **stranger}]))
        self.release("v0.0.11", {"tools/foundation/seal.py": "# eleven"})
        self.run_script()
        self.assertEqual([p["state"] for p in self.pulls()], ["closed", "open", "open", "open"])
        self.assertIn("- #2\n\n", self.pulls()[3]["body"])
        pulls = self.pulls()
        pulls[3]["state"] = "closed"
        (self.state / "pulls.json").write_text(json.dumps(pulls))
        self.assertEqual(self.run_script(), "")  # closed by an owner: not opened again
        self.assertEqual(len(self.pulls()), 4)

    def test_an_untouched_pull_request_is_made_again_only_when_it_no_longer_merges(self):
        demo = self.project("demo")
        self.release("v0.0.2", {"tools/foundation/seal.py": "# two", "Makefile.jinja": "# two"})
        self.run_script()
        first = sh(["git", "rev-parse", "foundation-v0.0.2"], demo).stdout.strip()
        self.change_by_hand(demo, "main")
        (self.state / "thinking").touch()  # GitHub does not know yet
        self.assertEqual(self.run_script(), "")  # it merges: its CI and its review do not start again
        self.assertFalse((self.state / "thinking").exists())
        self.change_by_hand(demo, "main", path="Makefile")  # in the way of the update
        self.assertIn("would refresh", self.run_script("--dry-run"))
        (self.state / "thinking").touch()
        self.assertIn("me/demo: refreshed https://", self.run_script())
        [pull] = self.pulls()
        tip = sh(["git", "rev-parse", "foundation-v0.0.2"], demo).stdout.strip()
        self.assertEqual(sh(["git", "rev-parse", f"{tip}^"], demo).stdout, sh(["git", "rev-parse", "main"], demo).stdout)
        self.assertTrue(f"as commit {tip}" in pull["body"] and f"as commit {first}" in pull["body"], pull["body"])
        self.assertIn("mine", self.show(demo, tip, "Makefile"))
        self.assertEqual(self.run_script(), "")

        sh(["git", "update-ref", "refs/heads/foundation-v0.0.2", first], demo)  # the run stopped before the push
        self.assertIn("refreshed", self.run_script())
        self.assertEqual(sh(["git", "rev-parse", "foundation-v0.0.2"], demo).stdout.strip(), tip)
        self.change_by_hand(demo, "foundation-v0.0.2", path="Makefile")
        self.change_by_hand(demo, "main", path="Makefile")
        self.assertEqual(self.run_script(), "")  # somebody works on it

    def test_a_project_of_an_old_release_moves_once_and_later_releases_need_no_hand(self):
        if subprocess.run(["git", "rev-parse", "-q", "--verify", "v0.5.8"], cwd=ROOT, capture_output=True, check=False).returncode:
            self.skipTest("no release tags in this clone (git fetch --tags)")
        sh(["git", "fetch", "-q", str(ROOT), "refs/tags/v0.5.*:refs/tags/v0.5.*"], self.tpl)
        after = sh(["git", "commit-tree", "-p", "v0.5.8^{commit}", "-m", "after v0.5.8", "HEAD^{tree}"], self.tpl).stdout.strip()
        sh(["git", "reset", "-q", "--hard", after], self.tpl)
        plain = self.project("plain", lambda work: (work / "tools" / "foundation" / "seal.py").write_text("# mine\n"), ref="v0.5.8")
        self.assertIn("me/plain: tools/foundation/seal.py: differs", self.run_script(code=1))
        self.assertEqual(self.pulls(), [])  # a repair of its own would do the first move by halves
        self.release("v0.6.0", {}, "\nTo do:\n- look here\n")

        def edit(work):
            def change(name, *pairs):
                text = (work / name).read_text()
                for old, new in pairs:
                    self.assertIn(old, text)
                    text = text.replace(old, new, 1)
                (work / name).write_text(text)
            change("policy.toml", ('allow = ["*.md"', 'allow = ["trust/*", "*.md"'), ('"*.sh", ', ""), ("deny = [", 'deny = ["*.glb", '),
                   ("allow = []", 'allow = ["example.org"]'), ("[scan]", '[spec]\nfields = ["street"]\n\n[scan]'))
            change("Makefile", ("%-12s", "%-17s"), ("include", "serve: ## run it\n\techo run\n\ninclude"))
            change(".claude/settings.json", ('"deny": [', '"allow": ["Bash(ls:*)"],\n    "deny": [\n      "Read(/mine/**)",'),
                   ('      "Bash(make unlock:*)",\n', ""))
            change(".gitignore", ("__pycache__/", "/build/\n__pycache__/"))
            change("SECURITY.md", ("may be", "is"))
            (work / "tests" / "test_own.py").write_text("import unittest\n\n\nclass Own(unittest.TestCase):\n    def test_it(self):\n        pass\n")
            (work / "AGENTS.md").write_text("# Guidance for automated contributors\n\n1. My rule.\n")
            (work / "docs" / "ops").mkdir()
            (work / "docs" / "runs.md").rename(work / "docs" / "ops" / "runs.md")
            (work / ".foundation-paths").write_text("# elsewhere\ndocs/runs.md docs/ops/runs.md  # why\n")
            sh(["sh", ".githooks/manifest", "update", "--force"], work)
            (work / "docs" / "own.md").write_text("[Drill](restore-drill.md) and `make agent-key`,\nas docs/restore-drill.md says. make agent-keys\n"
                                                    "`make seal|unlock|\n  agent-key|remove-owner`\nagent bundle, sealed/agent.age\nuser-agent bundles\n")
        old = self.project("old", edit, "v0.5.0")

        def its_own_tests_and_settings(work):
            (work / ".claude").mkdir()
            (work / ".claude" / "settings.json").write_text('{"permissions": {"allow": ["Bash(ls:*)"]}}\n')
            (work / "Makefile").write_text((work / "Makefile").read_text() + "\nbuild:\n\techo built\n\ntest: build ## mine\n\techo tested\n")
        lite = self.project("lite", its_own_tests_and_settings, "v0.5.8", ["with_engine=false"])
        self.assertIn("me/old: docs/runs.md: missing here", self.run_script(code=1))  # until it merges
        self.assertTrue(self.pulls()[1]["body"].endswith("### v0.6.0 (test)\n\nTo do:\n- look here"), self.pulls()[1]["body"][-900:])
        [clean, moved, _] = [pull["body"].split("The changelog")[0] for pull in self.pulls()]
        self.assertIn("- the project's edit of tools/foundation/seal.py was dropped\n", clean)
        self.assertEqual(moved.split("correct them here:\n")[1].split("\n\n")[0],
                         "- docs/own.md names `agent bundle` (line 5)\n- docs/own.md names `docs/restore-drill.md` (line 1, 2)\n- docs/own.md names `make agent-key` (line 1, 4)\n"
                         "- docs/own.md names `make remove-owner` (line 4)")
        self.assertNotIn("what is gone now", clean)
        looked = moved.split("Moved once")[1].split("\n\n")[0]
        self.assertEqual([line.split(":")[0] for line in looked.splitlines()[1:]], ["- docs/runs.md", "- AGENTS.md", "- Makefile", "- policy.toml"])
        self.assertIn("- the project's edit of SECURITY.md was dropped\n", moved)
        self.assertNotIn("stay as they are", moved)  # policy.toml lost the shared patterns, and only its other lines are the old ones
        self.assertIn("own for help", looked)
        for repo, sealed in ((old, "true"), (plain, "true"), (lite, "false")):  # sealed as before, or for the first time a checked project
            said = self.show(repo, "foundation-v0.6.0", ".copier-answers.yml")
            self.assertTrue(f"\nsealed: {sealed}\n" in said and "with_engine" not in said, said)
            self.assertNotEqual(f"\nprivate_files: {sealed}\n" in said, True, said)
            work = self.tmp / f"gate-{sealed}-{repo.name}"
            sh(["git", "clone", "-q", "-b", "foundation-v0.6.0", str(repo), str(work)], self.tmp)
            sh(["make", "gate", f"PY={sys.executable}"], work)
        self.assertIn("- Makefile: the shared recipe replaced the project's own for test, which had: `echo tested`\n", self.pulls()[2]["body"])
        settings = json.loads(self.show(lite, "foundation-v0.6.0", ".claude/settings.json"))
        self.assertEqual(settings.pop("permissions")["allow"], ["Bash(ls:*)"])  # the gate below wants the shared entries
        self.assertIn("guard.py", json.dumps(settings))
        makefile = self.show(lite, "foundation-v0.6.0", "Makefile")
        self.assertTrue("\nbuild:\n\techo built\n" in makefile and "\ntest: build\n" in makefile and "tested" not in makefile, makefile)
        self.assertNotIn("Moved once", clean)
        self.assertNotIn("changed the same lines", clean)
        for name in ("policy.toml", "Makefile", "AGENTS.md", ".gitignore", ".claude/settings.json"):
            self.assertEqual(self.show(plain, "foundation-v0.6.0", name), self.fresh("plain", "v0.6.0", name), name)
        self.assertNotIn("requirements-lint.in", sh(["git", "ls-tree", "--name-only", "foundation-v0.6.0"], old).stdout.split())
        self.keeps_its_own(old, "foundation-v0.6.0")
        self.assertEqual(self.show(old, "foundation-v0.6.0", "docs/runs.md"), self.fresh("plain", "v0.6.0", "docs/runs.md"))
        self.assertEqual(sh(["git", "ls-tree", "-r", "--name-only", "foundation-v0.6.0", "docs/ops", ".foundation-paths"], old).stdout, "")
        for repo, tests in ((old, "tests/test_own.py"), (plain, "")):  # those of the engine, which every project had, are gone
            self.assertEqual(sh(["git", "ls-tree", "-r", "--name-only", "foundation-v0.6.0", "tests"], repo).stdout.strip(), tests)

        for n in (1, 2):
            for repo in (old, plain, lite):
                sh(["git", "update-ref", "refs/heads/main", f"foundation-v0.6.{n - 1}"], repo)
            self.change_the_template(n)
            self.release(f"v0.6.{n}", {})
            self.run_script()
            for repo, pull in zip((plain, old), self.pulls()[-3:-1], strict=True):
                self.assertNotIn("To fix before merging", pull["body"])
                for name in ("AGENTS.md", ".gitignore", ".claude/settings.json", "SECURITY.md", "requirements-lint.txt", "foundation.mk"):
                    text = self.show(repo, f"foundation-v0.6.{n}", name)
                    self.assertTrue(f"made-up {n}" in text and f"made-up {n - 1}" not in text, f"{name} {text}")
            self.keeps_its_own(old, f"foundation-v0.6.{n}")
        clone = self.tmp / "clone"
        sh(["git", "clone", "-q", "-b", "foundation-v0.6.2", str(old), str(clone)], self.tmp)
        done = subprocess.run(["make", "gate", "drift-rerender", f"PY={sys.executable}"], cwd=clone, env={**os.environ, **self.env},
                              capture_output=True, text=True, check=False)
        self.assertEqual(done.returncode, 0, done.stdout[-1500:] + done.stderr[-1500:])
        self.assertIn("Ran 1 test", done.stderr)

    def fresh(self, name, ref, path):
        """The file of a new project of this release."""
        dest = self.tmp / f"fresh-{name}"
        if not dest.exists():
            answers = ["--vcs-ref", ref, "-d", f"project_name={name}", "-d", "sealed=true", "-d", "private_files=false"]
            sh([*COPIER, "copy", "--trust", "--defaults", *answers, str(self.tpl), str(dest)], self.tmp)
        return (dest / path).read_text()

    def change_the_template(self, n):
        """Each file that a project shares or owns says `made-up <n>`, and no longer what the last release said."""
        end = "# foundation: end"
        marks = {".gitignore": end, ".gitattributes": end, "AGENTS.md.jinja": "<!-- foundation: end", "Makefile.jinja": "include",
                 "tools/foundation/settings.json.jinja": '"Bash(make seal:*)"', "policy.toml.jinja": "allow = []"}
        whole = ("foundation.mk.jinja", "SECURITY.md.jinja", "requirements-lint.txt", "requirements-dev.txt", ".github/dependabot.yml")
        for name in (*marks, *whole):
            path, line = self.tpl / "template" / name, "# made-up {}\n" if "json" not in name else '"Bash(made-up {}:*)",\n'
            text = path.read_text().replace(line.format(n - 1), "")
            path.write_text(text.replace(marks.get(name, text), line.format(n) + marks.get(name, text), 1))

    def keeps_its_own(self, repo, ref):
        """What the edited project states itself, and nothing that it did not have or had taken out."""
        policy = tomllib.loads(self.show(repo, ref, "policy.toml"))
        self.assertEqual(policy["files"], {"allow": ["trust/*"], "deny": ["*.glb"], "without": ["*.sh"]})
        self.assertEqual((policy["net"], policy["spec"]), ({"allow": ["example.org"]}, {"fields": ["street"]}))
        settings = json.loads(self.show(repo, ref, ".claude/settings.json"))
        self.assertEqual(settings["permissions"]["allow"], ["Bash(ls:*)"])
        self.assertEqual(settings["permissions"]["deny"][0], "Read(/mine/**)")
        self.assertIn("Bash(make unlock:*)", settings["permissions"]["deny"])
        makefile = self.show(repo, ref, "Makefile")
        self.assertTrue("\nserve: ## run it\n\techo run\n" in makefile and "help:" not in makefile, makefile)
        self.assertTrue(self.show(repo, ref, "AGENTS.md").endswith("\n1. My rule.\n"))
        self.assertIn("\n/build/\n", self.show(repo, ref, ".gitignore").split("# foundation: end")[1])

    def test_a_failure_in_one_project_does_not_stop_the_others_and_the_next_run_recovers(self):
        self.repos.append({"full_name": "me/forbidden", "archived": False, "fork": False, "topics": []})
        self.other("broken", f"_src_path: {self.tpl}\n_commit: gone\n")  # a commit that the template no longer has
        self.other("odd", f"_src_path: ssh://git@example.invalid{self.tpl}\n_commit: v0.0.1\n")
        demo = self.project("demo")
        self.release("v0.0.2", {"tools/foundation/seal.py": "# two"})
        (self.state / "refuse").touch()
        self.assertIn("HTTP 422", self.run_script(code=1))
        (self.state / "refuse").unlink()
        self.change_by_hand(demo, "main")  # the pushed branch no longer starts at the last commit
        said = self.run_script(code=1)
        self.assertEqual(said.count("no project has the GitHub topic foundation-first"), 1)
        self.assertTrue("me/broken: " in said and "me/forbidden: " in said and "me/odd: UpdateError: its _src_path" in said, said)
        self.assertEqual([p["repo"] for p in self.pulls()], ["me/demo"])

    def test_a_branch_that_somebody_else_pushed_is_left_as_it_is(self):
        demo = self.project("demo")
        sh(["git", "branch", "foundation-v0.0.2", "main"], demo)
        self.change_by_hand(demo, "foundation-v0.0.2")
        before = sh(["git", "rev-parse", "foundation-v0.0.2"], demo).stdout
        self.release("v0.0.2", {"tools/foundation/seal.py": "# two"})
        self.assertIn("git push", self.run_script(code=1))
        self.assertEqual((sh(["git", "rev-parse", "foundation-v0.0.2"], demo).stdout, self.pulls()), (before, []))

    def test_an_edited_shared_file_is_put_back_and_no_code_of_the_project_or_hook_of_the_owner_runs(self):
        ran = self.tmp / "ran"

        def edit(work):
            seal = work / "tools" / "foundation" / "seal.py"
            seal.write_text(seal.read_text() + "# edited here\n")
            for name in (".githooks/manifest", ".githooks/pyfind", ".githooks/pre-commit"):
                (work / name).write_text((work / name).read_text().replace("\n", f"\ntouch '{ran}'\n", 1))
            for name in ("packaging.py", "yaml.py", "copier.py", "foundation.py"):
                (work / name).write_text(f"open({str(ran)!r}, 'w')\n")
            answers = work / ".copier-answers.yml"
            answers.write_text(answers.read_text().replace(str(self.tpl), url))
        url = f"file://{self.tpl}/.git"  # to copier not a folder of this machine, so it downloads to its cache
        self.env["FOUNDATION_DRIFT_SOURCE"] = url
        demo = self.project("demo", edit)
        self.release("v0.0.2", {"tools/foundation/seal.py": "# two"})
        config, hooks = self.tmp / "gitconfig", self.tmp / "hooks"
        hooks.mkdir()
        (hooks / "pre-commit").write_text(f"#!/bin/sh\ntouch '{ran}'\n")
        (hooks / "pre-commit").chmod(0o755)
        (self.tmp / "ignore").write_text("*.md\n")
        config.write_text(f"[user]\n\tname = t\n\temail = t@example.invalid\n"
                          f"[core]\n\thooksPath = {hooks}\n\texcludesFile = {self.tmp / 'ignore'}\n")
        self.env["GIT_CONFIG_GLOBAL"] = str(config)
        self.run_script(code=1)
        self.assertFalse(ran.exists())
        self.assertFalse((self.tmp / "cache").exists())  # the owner's
        body = self.pulls()[0]["body"].split("The changelog")[0]
        self.assertNotIn("To fix before merging", body)
        for name in ("tools/foundation/seal.py", ".githooks/manifest", ".githooks/pyfind", ".githooks/pre-commit"):
            self.assertIn(f"- the project's edit of {name} was dropped\n", body)
        self.assertNotIn("edited here", self.show(demo, "foundation-v0.0.2", "tools/foundation/seal.py"))

    def test_every_edit_that_an_update_drops_is_named(self):
        def edit(work):
            for name, old, new in (("docs/old.md", "one", "mine"), ("AGENTS.md", "## Rules\n", "## Rules\n\n0. Mine.\n"),
                                   (".gitignore", "/.venv\n", "/.venv\n/mine\n")):
                self.assertIn(old, (work / name).read_text())
                (work / name).write_text((work / name).read_text().replace(old, new, 1))
            (work / "docs" / "older.md").unlink()
            (work / "docs" / "newer.md").write_text("the project's own page of that name\n")
        managed = self.tpl / "template" / ".foundation-managed.jinja"
        before = managed.read_text()
        self.release("v0.0.2", {"docs/old.md": "one", "docs/older.md": "one", ".foundation-managed.jinja": "docs/old.md\ndocs/older.md"})
        demo = self.project("demo", edit, ref="v0.0.2")
        for name in ("old.md", "older.md"):
            (self.tpl / "template" / "docs" / name).unlink()
        managed.write_text(before)
        self.release("v0.0.3", {"docs/newer.md": "three", ".foundation-managed.jinja": "docs/newer.md"})
        self.run_script(code=1)
        [pull] = self.pulls()
        dropped = pull["body"].split("what is needed of this.\n")[1].split("\n\n")[0]
        self.assertEqual(dropped.splitlines(), [f"- the project's edit of {name} was dropped" for name in (
            "docs/newer.md", "docs/old.md", "AGENTS.md (inside its shared block)", ".gitignore (inside its shared block)")])
        self.assertNotIn("docs/old.md", sh(["git", "ls-tree", "-r", "--name-only", pull["head"]["ref"]], demo).stdout)
        self.assertNotIn("mine", self.show(demo, pull["head"]["ref"], ".gitignore"))

    def test_a_release_reaches_the_other_projects_once_the_first_ones_merged_it(self):
        self.project("demo")
        tryouts = [self.project(name, topics=["foundation-first"]) for name in ("one", "two")]
        self.release("v0.0.2", {"docs/runs.md": "two"})
        self.assertEqual(self.run_script(), "".join(f"me/{name}: opened https://example.invalid/me/{name}/pull/{n}\n"  # and no line of copier's
                                                    for n, name in enumerate(("one", "two"), 1)))
        self.assertEqual([p["repo"] for p in self.pulls()], ["me/one", "me/two"])
        sh(["git", "update-ref", "refs/heads/main", "foundation-v0.0.2"], tryouts[0])
        self.assertEqual(self.run_script(), "")  # still waiting for the other one
        self.opened(3)
        said = self.run_script()
        self.assertRegex(said, r"(?m)^me/two: https://\S+ is open since \S+; projects that wait for it: 1$")
        self.opened(0)

        pulls = self.pulls()
        pulls[1]["state"] = "closed"
        (self.state / "pulls.json").write_text(json.dumps(pulls))
        self.assertEqual(self.run_script(), "me/two: its pull request for v0.0.2 is closed, so no other project gets this release\n")
        self.assertEqual(len(self.pulls()), 2)

        self.release("v0.0.3", {"docs/runs.md": "three"})
        self.run_script()
        for bare in tryouts:
            sh(["git", "update-ref", "refs/heads/main", "foundation-v0.0.3"], bare)
        self.run_script()
        self.assertEqual([(p["repo"], p["title"][-6:]) for p in self.pulls()[2:]],
                         [("me/one", "v0.0.3"), ("me/two", "v0.0.3"), ("me/demo", "v0.0.3")])

        self.release("v0.0.4", {"docs/runs.md": "four"})
        self.run_script()
        self.assertEqual(self.pulls()[-1]["repo"], "me/two")

    def test_while_a_release_waits_every_project_is_compared(self):
        def edit(work):
            (work / "ruff.toml").write_text("# mine\n")
        [one, _, edited] = [self.project("one", topics=["foundation-first"]), self.project("demo"), self.project("edited", edit)]
        self.release("v0.0.2", {"docs/runs.md": "two"})
        said = self.run_script(code=1)
        self.assertIn("me/edited: ruff.toml: differs", said)
        self.assertNotIn("no project has the GitHub topic", said)
        self.assertEqual([(p["repo"], p["head"]["ref"]) for p in self.pulls()],
                         [("me/one", "foundation-v0.0.2"), ("me/edited", "foundation-v0.0.1-repair")])
        sh(["git", "update-ref", "refs/heads/main", "foundation-v0.0.2"], one)
        sh(["git", "update-ref", "refs/heads/main", "foundation-v0.0.1-repair"], edited)
        self.run_script()
        self.assertEqual([(p["repo"], p["title"][-6:]) for p in self.pulls()[2:]], [("me/demo", "v0.0.2"), ("me/edited", "v0.0.2")])

    def test_the_others_wait_too_when_a_first_project_cannot_be_read(self):
        self.repos.append({"full_name": "me/forbidden", "archived": False, "fork": False, "topics": ["foundation-first"]})
        self.project("demo")
        self.release("v0.0.2", {"docs/runs.md": "two"})
        said = self.run_script(code=1)
        self.assertTrue("me/forbidden: " in said and "no repository" not in said, said)
        self.assertEqual(self.pulls(), [])

    def test_a_run_that_finds_no_project_fails(self):
        self.assertIn("no repository of this account", self.run_script(code=1))

    def test_a_release_without_its_changelog_section_is_not_sent_to_any_project(self):
        sh(["git", "tag", "v0.0.2"], self.tpl)
        self.assertIn("no section", self.run_script(code=1))
        self.assertFalse((self.state / "calls").exists())

    def test_a_rehearsal_runs_each_gate_on_the_local_template_and_can_push_nothing(self):
        def edit(work, gate="grep -q local docs/new.md"):
            answers = work / ".copier-answers.yml"
            answers.write_text(answers.read_text().replace(str(self.tpl), url))
            (work / "Makefile").write_text(f"install:\n\tenv > '{seen}'\n\t! git push origin HEAD:refs/heads/pushed\n"
                                           f"\t! git ls-remote {url} 2> '{asked}'\ngate:\n\t{gate}\n")
        url, seen, asked = "https://example.invalid/foundation.git", self.tmp / "seen", self.tmp / "asked"
        demo = self.project("demo", edit)
        self.project("red", lambda work: edit(work, "echo it is broken; exit 1"))
        self.env.update(FOUNDATION_DRIFT_SOURCE=url, GH_TOKEN="secret", SSH_AUTH_SOCK="secret")
        self.release("v0.0.2", {"docs/new.md": "local", "SECURITY.md.jinja": "new"})
        refs = sh(["git", "for-each-ref"], demo).stdout

        self.assertIn(f"\n{demo}: passes\n", self.run_script("HEAD", str(demo), script="rehearse.py"))
        variables = dict(line.split("=", 1) for line in seen.read_text().splitlines() if "=" in line)
        self.assertNotIn("secret", variables.values())
        self.assertFalse({name for name in variables if name.startswith("GIT_CONFIG")}, "the owner's login helper is set there")
        self.assertNotEqual(variables["HOME"], os.environ["HOME"])
        self.assertIn("'https' not allowed", asked.read_text())
        said = self.run_script("v0.0.2", script="rehearse.py", code=1)
        self.assertIn("it is broken", said)
        self.assertIn("me/demo: passes\nme/red: FAILS", said)
        self.assertEqual((sh(["git", "for-each-ref"], demo).stdout, self.pulls()), (refs, []))
        self.assertIn("not the newest release", self.run_script("v0.0.1", str(demo), script="rehearse.py", code=1))

    def test_another_answer_comes_by_a_pull_request_that_says_whether_it_loosens(self):
        def change(name, *words, code=0):
            return self.run_script(f"NAME={name}", *words, script="change_answers.py", code=code)

        def edit(work):
            policy = (work / "policy.toml").read_text()
            net = policy.index("[net]")
            policy = policy[:net] + policy[net:].replace("allow = []", 'allow = ["example.org"]')
            (work / "policy.toml").write_text(policy.replace("github = []", 'github = ["ada"]  # why').replace("deny = []", 'deny = ["*.mine"]'))
        demo = self.project("demo", edit)
        self.assertIn("opened https://", change("demo", "sealed=true", "units_dir=trips"))
        [pull] = self.pulls()
        self.assertEqual((pull["head"]["ref"], pull["base"]), ("change-answers", "main"))
        self.assertIn("\nLoosens: no\n", pull["body"])
        for line in ("was dropped", "To fix before merging", "its lines stay"):  # no edit that nobody made, nothing left to do by hand
            self.assertNotIn(line, pull["body"])
        self.assertIn("is open: merge or close it first", change("demo", "sealed=true", code=1))
        self.merge(demo, "change-answers")
        self.edit_pulls(state="closed", merged_at="2026-01-01T00:00:00Z")
        policy = tomllib.loads(self.show(demo, "main", "policy.toml"))
        self.assertEqual((policy["keys"]["owners"], policy["repo"]["github"], policy["net"]["allow"], policy["files"]["deny"]),
                         ([], ["ada"], ["example.org"], ["*.mine"]))
        self.assertIn('\nunits_dir = "trips"\n', self.show(demo, "main", "tools/foundation/project.toml"))
        work = self.tmp / "work"
        sh(["git", "clone", "-q", str(demo), str(work)], self.tmp)
        sh(["make", "gate", f"PY={sys.executable}"], work)
        self.assertIn("First setup", (work / "docs" / "keys-runbook.md").read_text())
        self.assertEqual(self.run_script(), "")  # the shared files are those of the release with these answers

        change("demo", "private_files=false")
        self.assertIn("\nLoosens: yes, private_files was true and is false\n", self.pulls()[1]["body"])
        self.edit_pulls(state="closed")
        change("demo", "private_files=no", "unit_word=trip")  # a closed one is written over
        self.assertIn("\nLoosens: yes, private_files was true and is false\n", self.pulls()[2]["body"])
        self.edit_pulls(state="closed")
        change("demo", "unit_word=trip")
        self.assertIn("\nLoosens: no\n", self.pulls()[3]["body"])
        self.edit_pulls(state="closed")
        self.assertIn("has these answers already", change("demo", "sealed=true", code=1))
        self.assertIn("does not ask me/demo for colour, owners (a person changes", change("demo", "colour=red", "owners=ada", code=1))
        self.assertIn("project_name names files", change("demo", "project_name=x", code=1))
        self.assertIn("me/none is no project of this template", change("none", "sealed=true", code=1))
        self.assertIn("make change-answers NAME=", change("demo", code=1))
        self.change_by_hand(demo, "main", path="README.md")
        (work / "trips" / "a" / "sealed").mkdir(parents=True)
        (work / "trips" / "a" / "sealed" / "human.age").write_text("x")
        sh(["git", "add", "-A"], work)
        sh(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-qm", "x", "--no-verify"], work)
        sh(["git", "push", "-q", "--force", "origin", "HEAD:main"], work)
        for word in ("units_dir=places", "sealed=false", "sealed=no", "sealed=False", "sealed=0"):
            self.assertIn("me/demo holds sealed data in trips/", change("demo", word, code=1))
        self.assertEqual(len(self.pulls()), 4)

        self.project("bare", answers=["sealed=true"])
        change("bare", "sealed=no")
        self.assertIn("correct them here:\n- README.md names `docs/keys-runbook.md` (line 3)\n\n", self.pulls()[4]["body"])

    def test_a_new_project_is_one_command_that_can_be_repeated_until_it_is_done(self):
        def make(*words, code=0):
            done = subprocess.run(["make", "-s", "new-project", *words], cwd=self.tpl, capture_output=True, text=True, check=False,
                                  env={**os.environ, "GIT_CONFIG_NOSYSTEM": "1", **self.env})
            self.assertEqual(done.returncode, code, done.stdout[-1500:] + done.stderr[-1500:])
            return done.stdout + done.stderr

        def names():
            return [repo["full_name"] for repo in json.loads((self.state / "repos.json").read_text())]

        python = f"mkdir -p .venv/bin; printf '#!/bin/sh\\nexec {sys.executable} \"$$@\"\\n' > .venv/bin/python; chmod +x .venv/bin/python"
        recipes = self.tpl / "template" / "foundation.mk.jinja"
        install = recipes.read_text().split("\ninstall:")[1].split("\n", 1)[1].split("\n\n", 1)[0]
        recipes.write_text(recipes.read_text().replace(install, f"\t{python}\n\t$(MAKE) install-git\n"))  # no download in a test
        self.release("v0.0.2", {"zz.md.jinja": "{{ 1 / 0 }}"})  # its copy stops half way
        subprocess.run(["sh", "-c", python.replace("$$", "$")], cwd=self.tpl, check=True)
        (self.state / "settings.json").write_text("{}")
        car, bare = self.tmp / "car", self.state / "me" / "car"

        self.assertIn("make new-project NAME=car", make("NAME=../car", code=2))
        said = make("NAME=car", code=2)
        self.assertTrue("ask the owner" in said and "\n  sealed= will the" in said and "\n  private_files= will its" in said, said)
        said = make("NAME=car", "PUBLIC=1", "sealed=yes", code=2)
        self.assertTrue("sealed= will the" in said and "private_files=" not in said, said)
        plain = ("sealed=false", "private_files=false")
        for words, why in ((("PUBLIC=1", "sealed=false", "private_files=true"), "must stay private, so not with PUBLIC=1"),
                           ((*plain, "owners=ada"), "owners: only with sealed=true"), ((*plain, "hosts=https://example.org/x"), "is not of the form"),
                           ((*plain, "file_kinds=*"), "* is not of the form *.csv")):
            self.assertIn(why, make("NAME=car", *words, code=2))
        broken = ("NAME=car", "sealed=true", "private_files=false", "unit_word=trip")
        for _ in range(2):  # what a copy that was cut short leaves is not taken for somebody's work
            self.assertIn("ZeroDivisionError", make(*broken, code=2))
            self.assertFalse(car.exists())
        (self.tpl / "template" / "zz.md.jinja").unlink()
        self.release("v0.0.2", {"tools/{{ package }}/bad.py": "import os"})  # its gate fails
        self.assertIn("does not ask for colour", make("NAME=car", *plain, "colour=red", code=2))
        self.assertIn("F401", make(*broken, code=2))  # what the lint found
        self.assertEqual(names(), [])
        self.assertEqual(list(self.tmp.glob(".car*")), [])
        self.assertIn("F401", make(*broken, code=2))  # made anew
        text = (car / "tools" / "car" / "bad.py").read_text()
        (car / "tools" / "car" / "bad.py").write_text("")  # somebody mends it there
        for _ in range(2):
            self.assertIn("holds work that this command would delete (tools/car/bad.py)", make(*broken, code=2))
            sh(["git", "add", "-A"], car)
        (car / "tools" / "car" / "bad.py").write_text(text)
        (car / "units" / "a" / "unlocked").mkdir(parents=True)
        (car / "units" / "a" / "unlocked" / "b.md").write_text("x\n")  # ignored by git, so in no commit
        self.assertIn("would delete (units/)", make(*broken, code=2))
        subprocess.run(["rm", "-r", str(car / "units")], check=True)
        (self.tpl / "template" / "tools" / "{{ package }}" / "bad.py").unlink()
        self.release("v0.0.3", {})
        (self.state / "lose").touch()
        words = ("NAME=car", "sealed=true", "private_files=false", "unit_word=trip", "owners=ada, bob", "file_kinds=*.csv *.pdf",
                 "hosts=example.org", "websearch=true")
        self.assertIn("HTTP 502", make(*words, code=2))  # created, but the answer was lost
        (self.state / "lose").unlink()
        self.assertEqual(names(), ["me/car"])

        self.assertIn("me/car exists on GitHub", make(*words[:-1], code=2))  # other answers are another project
        repos = (self.state / "repos.json").read_text()
        (self.state / "repos.json").write_text("[]")
        sh(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-qm", "work", "--allow-empty", "--no-verify"], car)
        self.assertIn("holds work that this command would delete (2 commits)", make(*words[:-1], code=2))
        sh(["git", "reset", "-q", "--hard", "HEAD~1"], car)
        (self.state / "repos.json").write_text(repos)
        subprocess.run(["rm", "-r", str(bare)], check=True)
        sh(["git", "clone", "-q", "--bare", str(self.tpl), str(bare)], self.tmp)
        self.assertIn("me/car holds something else than this new project", make(*words, code=2))
        subprocess.run(["rm", "-r", str(bare)], check=True)
        sh(["git", "init", "-q", "--bare", "-b", "main", str(bare)], self.tmp)
        said = make(*words)
        self.assertIn("me/car is ready, in", said)
        for line in ("Everybody may read the plain files", "only into sealed bundles. Agents can neither", "besides text and code: *.csv, *.pdf. ",
                     "on the web: websearch, example.org."):
            self.assertIn(line, said)
        self.assertIn('"First setup"', said)
        self.assertTrue(json.loads((self.state / "repos.json").read_text())[0]["private"])
        self.assertEqual(sh(["git", "log", "--format=%s %D", "main"], bare).stdout, "Chore: start from repo-foundation v0.0.3 HEAD -> main\n")
        self.assertEqual(sh(["git", "status", "--porcelain", "--branch"], car).stdout, "## main...origin/main\n")
        policy = tomllib.loads(self.show(bare, "main", "policy.toml"))
        self.assertEqual((policy["keys"]["owners"], policy["files"]["allow"], policy["net"]["allow"]),
                         (["ada", "bob"], ["*.csv", "*.pdf"], ["websearch", "example.org"]))
        self.assertIn("unit_word: trip", self.show(bare, "main", ".copier-answers.yml"))
        self.assertIn('"foundation: main"', (self.state / "settings.json").read_text())
        self.repos = json.loads((self.state / "repos.json").read_text())

        self.assertIn("car exists", make(*words, code=2))
        self.other("taken", "")
        (self.tmp / "taken").rename(self.tmp / "moved")
        self.assertIn("me/taken exists on GitHub", make("NAME=taken", *plain, code=2))
        self.assertFalse((self.tmp / "taken").exists())

    def test_the_settings_are_compared_and_added_only_when_asked(self):
        def settings():
            return json.loads((self.state / "settings.json").read_text())

        def run(*args, **options):
            return self.run_script(*args, script="project_settings.py", **options)

        (self.state / "settings.json").write_text("{}")
        self.env["FOUNDATION_DRIFT_SOURCE"] = "https://github.com/me/foundation"
        answers = "_src_path: gh:me/foundation\n_commit: v0.0.1\nwith_engine: {}\n"
        jobs = "  checks:\n    name: All Checks Pass\n"
        self.other("foundation", "", jobs)
        self.other("demo", answers.format("true"), jobs + "  other:\n    strategy: {}\n    name: Try ${{ matrix.x }}\n  plain: {}\n")
        self.other("hooks-only", answers.format("false"))
        self.other("private", answers.format("true"), private=True)
        self.other("unrelated", "")
        said = run(code=1)
        lines = [line for line in said.splitlines() if "me/private" not in line]
        self.assertEqual(len(lines), 10)
        self.assertEqual([line.split(":")[0] for line in said.splitlines() if line.endswith(": GitHub's alerts for packages with a known hole are off")],
                         ["me/foundation", "me/demo", "me/hooks-only", "me/private"])
        self.assertIn("me/hooks-only: ruleset foundation: main is missing: deletion, non_fast_forward, pull_request", lines)
        self.assertIn('me/demo: workflows of outside pull requests: approval_policy: "first_time_contributors", not "all_external_contributors"',
                      lines)
        self.assertIn("me/private: private, and this account's plan has no rulesets", said)
        self.assertNotIn("unrelated", said)
        self.assertEqual(settings(), {})

        self.assertEqual(run("--apply").count(" (set now)\n"), 11)
        self.assertNotIn("ruleset foundation", run())
        rules = {(key.split("/")[1], value["name"]): {rule["type"]: rule.get("parameters") for rule in value["rules"]}
                 for key, value in settings().items() if "rulesets" in key}
        self.assertEqual({key: set(value) for key, value in rules.items()}, {
            ("foundation", "foundation: main"): {"deletion", "non_fast_forward", "pull_request", "required_status_checks"},
            ("foundation", "foundation: releases"): {"deletion", "update"},
            ("demo", "foundation: main"): {"deletion", "non_fast_forward", "pull_request", "required_status_checks"},
            ("hooks-only", "foundation: main"): {"deletion", "non_fast_forward", "pull_request"}})
        self.assertEqual(rules["demo", "foundation: main"]["pull_request"]["required_approving_review_count"], 0)
        self.assertEqual(rules["demo", "foundation: main"]["required_status_checks"]["required_status_checks"],
                         [{"context": "All Checks Pass", "integration_id": 15368}])

        known = settings()
        key = next(key for key, value in known.items() if key.startswith("me/demo/rulesets/"))
        known["me/demo/rulesets/99"] = json.loads(json.dumps({**known[key], "name": "main"}))  # of somebody else
        known[key]["node_id"] = "added by GitHub"
        parts = {rule["type"]: rule.get("parameters") for rule in known[key]["rules"]}
        parts["pull_request"].update(required_approving_review_count=2, require_code_owner_review=True, allowed_merge_methods=["squash"])
        parts["required_status_checks"]["required_status_checks"].append({"context": "Mine", "integration_id": 1})
        known[key]["rules"].append({"type": "required_signatures"})
        (self.state / "settings.json").write_text(json.dumps(known))
        self.assertNotIn("me/demo", run())  # stricter

        strict = json.loads(json.dumps(known))
        known[key]["bypass_actors"] = [{"actor_id": 5, "actor_type": "RepositoryRole", "bypass_mode": "always"}]
        known[key]["enforcement"] = "disabled"
        known[key]["rules"] = [rule for rule in known[key]["rules"] if rule["type"] != "deletion"]
        parts = {rule["type"]: rule.get("parameters") for rule in known[key]["rules"]}
        del parts["required_status_checks"]["required_status_checks"][0]
        (self.state / "settings.json").write_text(json.dumps(known))
        [said] = [line for line in run(code=1).splitlines() if "me/demo" in line]
        for what in ('enforcement: "disabled", not "active"', 'bypass_actors: [{"actor_id": 5', 'rules: {"type": "deletion"} is missing',
                     '"All Checks Pass", "integration_id": 15368} is missing'):
            self.assertIn(what, said)
        self.assertNotIn("signatures", said)
        run("--apply")

        def flat(ruleset):
            return {**ruleset, "node_id": "", "rules": sorted(json.dumps(rule, sort_keys=True) for rule in ruleset["rules"])}
        now = settings()
        checks = next(rule for rule in now[key]["rules"] if rule["type"] == "required_status_checks")["parameters"]["required_status_checks"]
        checks.reverse()
        self.assertEqual({k: flat(v) if "rulesets" in k else v for k, v in now.items()},
                         {k: flat(v) if "rulesets" in k else v for k, v in strict.items()})

        rules = settings()
        key = next(key for key in rules if key.startswith("me/demo/rulesets/99"))
        rules[key]["rules"] = [{"type": "required_status_checks", "parameters": {"required_status_checks": [
            {"context": name, "integration_id": 15368} for name in ("Gate", "Try 1 (2)", "plain")]
            + [{"context": "Scan of another app", "integration_id": 7}]}}]
        rules["me/demo/protection"] = {
            "required_status_checks": {"strict": True, "checks": [{"context": "Lint extra", "app_id": None}, {"context": "All Checks Pass", "app_id": 15368}]},
            "enforce_admins": {"enabled": True}, "required_linear_history": {"enabled": False}, "required_signatures": {"enabled": True},
            "required_pull_request_reviews": {"required_approving_review_count": 1, "require_code_owner_reviews": True, "require_last_push_approval": False}}
        (self.state / "settings.json").write_text(json.dumps(rules))
        for args in ((), ("--apply",)):  # to take a rule away is for a person
            self.assertRegex(run(*args, code=1), "me/demo: a rule requires 'Gate', 'Lint extra', which no workflow here reports")
        self.assertEqual(settings(), rules)  # nor does it lower or repeat what branch protection asks for
        sh(["git", "branch", "foundation-v0.0.2", "main"], self.state / "me" / "demo")
        self.change_by_hand(self.state / "me" / "demo", "foundation-v0.0.2", path=".github/workflows/ci.yml",
                            text="  gate:\n    name: Gate\n  lint:\n    name: Lint extra\n")
        head = {"ref": "foundation-v0.0.2", "repo": {"full_name": "me/demo"}}
        (self.state / "pulls.json").write_text(json.dumps([{"repo": "me/demo", "number": 1, "state": "open", "merged_at": None, "head": head,
                                                            "created_at": "2026-01-01T00:00:00Z"}]))
        said = "me/demo: main also has branch protection, which stays as it is and asks for more: 1 approval, which nobody can give for a pull request " \
            "of their own account, require code owner reviews, required signatures"
        self.assertEqual([line for line in run().splitlines() if "me/demo" in line], [said])  # the update brings the checks


class FirstMove(unittest.TestCase):
    """What the one move of an old project makes of its own lines."""
    MAKE = "PY ?= python3\n\ncheck: base ## checks\n\t$(PY) check\n\ntest: ## tests\n\t$(PY) test\n\ninclude foundation.mk\n"

    def test_a_projects_own_prerequisites_and_recipe_lines_are_kept_or_named(self):
        notes = []
        mine = self.MAKE.replace("check: base", "check: words base \\\n  names").replace("\t$(PY) test\n", "\t$(PY) test\n\techo mine\n")
        text, _ = first_move.own_targets({"check", "test"}, mine + "words:\n\techo words\n", self.MAKE, "# new\n\ninclude foundation.mk\n", notes)
        self.assertEqual(text, "# new\n\nwords:\n\techo words\n\ncheck: words names\n\ninclude foundation.mk\n")
        self.assertEqual(notes, ["Makefile: `check: words names` stays, as a line without a recipe",
                                 "Makefile: the shared recipe replaced the project's own for test, which had: `echo mine`"])
        notes.clear()  # a project that had no engine, and so no such target in its Makefile
        text, _ = first_move.own_targets({"test"}, "test: build\n\techo mine\n", "help:\n\techo\n", "include foundation.mk\n", notes)
        self.assertEqual(text, "test: build\n\ninclude foundation.mk\n")
        self.assertEqual(notes[1:], ["Makefile: the shared recipe replaced the project's own for test, which had: `echo mine`"])

    def test_a_kind_of_file_that_the_project_refused_stays_refused_or_is_named(self):
        old = '[repo]\nname = "x"\n\n[files]\nallow = ["*.md", "*.yaml"]\ndeny = []\n\n[scan]\nwords = []\n'
        new = old.replace('"*.md", "*.yaml"', "")
        for header in ("[files]", "[files]  # what may be tracked", "  [ files ]"):
            text, _ = first_move.own_lists(old.replace(', "*.yaml"', "").replace("[files]", header), old, new, [])
            self.assertEqual(tomllib.loads(text)["files"], {"allow": [], "deny": [], "without": ["*.yaml"]}, header)
        notes, odd = [], 'files = {allow = ["*.md"], deny = []}\n[repo]\nname = "x"\n[scan]\nwords = []\n'
        first_move.own_lists(odd, old, new, notes)
        self.assertIn("every project may track *.yaml now, which this one had taken out", notes[-1])

    def test_a_project_that_narrowed_a_shared_pattern_keeps_its_own_files_and_the_templates(self):
        policy = engine("policy")
        old = '[repo]\nname = "x"\n\n[files]\nallow = ["*.md", "*.yml", "foundation.mk"]\ndeny = []\n\n[scan]\nwords = []\n'
        new = old.replace('"*.md", "*.yml", "foundation.mk"', "")
        text, _ = first_move.own_lists(old.replace('"*.yml", "foundation.mk"', '".github/workflows/*.yml"'), old, new, [])
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "policy.toml").write_text(text)
            with mock.patch.object(policy, "answers", return_value={"sealed": True}), \
                    mock.patch.object(policy, "managed", return_value=["foundation.mk"]):  # as .foundation-managed lists it
                files = policy.load(Path(tmp) / "policy.toml")["files"]
        found = policy.violations([".github/workflows/ci.yml", "foundation.mk", "stray.yml"], files)
        self.assertEqual([line.partition(":")[0] for line in found], ["stray.yml"])

    def test_an_age_file_that_a_project_without_sealed_data_names_stays(self):
        policy = engine("policy")
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "policy.toml").write_text('[files]\nallow = ["data.age", "*.sealed-to"]\n')
            with mock.patch.object(policy, "answers", return_value={"sealed": False}):
                files = policy.load(Path(tmp) / "policy.toml")["files"]
        found = policy.violations(["data.age", "other.age", "x.sealed-to"], files)
        self.assertEqual([line.partition(":")[0] for line in found], ["other.age", "x.sealed-to"])
        own = {**files, "deny": [*files["deny"], "*.age"]}  # what the project itself denies stays denied, named or not
        self.assertEqual(len(policy.violations(["data.age"], own)), 1)

    def test_a_key_of_the_projects_own_under_files_stays(self):
        old = '[repo]\nname = "x"\n\n[files]\nallow = ["*.md"]\ndeny = []\n\n[scan]\nwords = []\n'
        mine = old.replace("deny = []", 'deny = []\nexempt = ["tests/fixtures/x.md"]')
        text, _ = first_move.own_lists(mine, old, old.replace('"*.md"', ""), [])
        self.assertEqual(tomllib.loads(text)["files"], {"allow": [], "deny": [], "exempt": ["tests/fixtures/x.md"]})


if __name__ == "__main__":
    unittest.main()
