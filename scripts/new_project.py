"""Make a project from the newest release of this template: a folder next to this checkout, and its repository on GitHub.

    make new-project NAME=car sealed=true|false private_files=true|false [PUBLIC=1] [OWNER=<account>] [<question>=<answer> ...]
                     [file_kinds="*.csv *.pdf"] [hosts="example.org"] [websearch=true] [owners="ada bob"] [github="ada-l bob"]

An agent passes only what the owner said, and asks for what is missing: an answer decides who may read what.
- sealed: whether the project will hold data that would do harm if it were published. true: it is sealed to the owners' YubiKeys, and no
  agent can open it. false: such data may go into no file.
- private_files: whether its plain files hold private data that agents may read. true: the repository must stay private. false: it may be
  public, so nothing private goes into a plain file. With PUBLIC=1 it is false.
The rest is what the owner named for the start. It goes into policy.toml, which only a person changes later: kinds of files that may be
tracked besides the shared ones, where agents may read on the web, who may open the sealed data, each with a YubiKey (`owners`, lowercase
names), and with a second person the GitHub names of all owners, since agents merge nobody else's pull requests (`github`; everybody who
reads the repository sees them, so only with that person's consent).

It copies the release (into .car.part, which then becomes car), installs, runs the gate, commits, creates the repository (private without
PUBLIC=1; without OWNER in the account that `gh` is signed in to), pushes `main` and adds the GitHub settings. It writes nowhere else, and
refuses when the folder or the repository exists. The same command finishes a run that stopped: until the end, the file .git/new-project
marks the folder as unfinished and holds its answers; with other answers, or when it stopped before its commit, the folder is made anew,
unless somebody worked in it.
"""

import json
import os
import re
import shutil
import sys
import tempfile
import tomllib
from pathlib import Path

from project_settings import settle
from update_projects import TEMPLATE, UpdateError, api, drift, releases, run, sealed_off

FOLDER = Path(__file__).resolve().parents[2]
ONLY_SEALED = ("owners", "unit_word", "units_dir", "env_prefix")
ONCE = {  # for policy.toml: the form of each word, and an example
    "file_kinds": (r"\*\.[A-Za-z0-9.]+", "*.csv"), "hosts": (r"[a-z0-9-]+(\.[a-z0-9-]+)+", "example.org"),
    "owners": (r"[a-z]+", "ada"), "github": (r"[A-Za-z0-9-]+", "ada-l")}
UNSAID = {
    "sealed": "will the project hold data that would do harm if it were published, which only the owners open with their YubiKeys and no "
              "agent can read?",
    "private_files": "will its plain files hold private data that agents may read, so that the repository must stay private for good?"}


def given(words, usage):
    """The words of the command as {name: value}. Without a NAME it ends with the usage."""
    found = dict(word.split("=", 1) for word in words if "=" in word)
    if len(found) != len(words) or not re.fullmatch(r"[a-z][a-z0-9-]*", found.get("NAME", "")):
        sys.exit(usage)
    return found


def checked(answers, public):
    """The answers for the template. It ends when one is missing or contradicts another."""
    if public and answers.setdefault("private_files", "false") != "false":
        sys.exit("new-project: private_files says that the repository must stay private, so not with PUBLIC=1")
    unsaid = [key for key in UNSAID if answers.get(key) not in ("true", "false")]
    if unsaid:
        sys.exit("\n  ".join(["new-project: ask the owner, and say with true or false:", *(f"{key}= {UNSAID[key]}" for key in unsaid)]))
    early = [key for key in ONLY_SEALED if key in answers]
    if early and answers["sealed"] == "false":
        sys.exit(f"new-project: {', '.join(early)}: only with sealed=true")
    for key, (shape, example) in ONCE.items():
        words = answers.get(key, "").replace(",", " ").split()
        if odd := [word for word in words if not re.fullmatch(shape, word)]:
            sys.exit(f"new-project: {key}: {' '.join(odd)} is not of the form {example}")
        if words:
            answers[key] = " ".join(words)
    if answers.pop("websearch", "false") == "true":
        answers["hosts"] = f"websearch {answers.get('hosts', '')}".strip()
    return answers


def in_words(root):
    """What the finished project lets go where, for the owner to read once more."""
    answers, policy = drift.read_answers(root), tomllib.loads((root / "policy.toml").read_text())
    sealed, private = answers["sealed"] == "true", answers["private_files"] == "true"
    yield ("Plain files may hold private data that agents may read, and the repository must stay private." if private else
           "Everybody may read the plain files: nothing private goes into them.")
    yield ("What would do harm if it were published goes only into sealed bundles. Agents can neither open nor seal them: a person does."
           if sealed else "What would do harm if it were published, as a copy of a passport, goes into no file: nothing here can seal it.")
    kinds, hosts = (", ".join(policy[part]["allow"]) for part in ("files", "net"))
    yield f"Files besides text and code: {kinds or 'none'}. Agents may read on the web: {hosts or 'nothing'}."
    yield f"A person changes these lists in policy.toml; `make change-answers NAME={answers['project_name']} ...` changes the rest."


def build(root, answers, release, marker):
    """The project as one commit in the folder `root`. Only a whole copy gets that name, so nobody's work is ever in half a one."""
    part = root.with_name(f".{root.name}.part")
    shutil.rmtree(part, ignore_errors=True)
    run("git", "init", "--quiet", "-b", "main", str(part))
    data = [word for key, value in answers.items() for word in ("-d", f"{key}={value}")]
    run(*drift.COPIER, "copy", "--trust", "--defaults", "--quiet", "--vcs-ref", release, *data, TEMPLATE, str(part))
    run("git", "add", "--all", cwd=part)  # `own_work` compares with this
    (part / ".git" / "new-project").write_text(marker + "\n" + run("git", "write-tree", cwd=part).stdout)
    part.rename(root)
    unknown = answers.keys() - drift.read_answers(root).keys() - ONCE.keys()
    if unknown:
        raise UpdateError(f"the template does not ask for {', '.join(sorted(unknown))} (copier.yml has the questions)")
    run("make", "install", f"PYTHON={sys.executable}", cwd=root)
    run("make", "gate", cwd=root)
    run("git", "commit", "--quiet", "--signoff", "-m", f"Chore: start from repo-foundation {release}", cwd=root)


def own_work(root, tree):
    """What somebody added to an unfinished folder: more than the commit of `build`, or files that differ from its `tree`. Those that git
    ignores count too, since the data to be sealed would be among them."""
    commits = run("git", "rev-list", "--all", "--count", cwd=root).stdout.strip()
    changed = run("git", "diff", "--name-only", tree, "--", cwd=root).stdout.splitlines()
    new = run("git", "ls-files", "--others", "--directory", "--no-empty-directory", cwd=root).stdout.splitlines()
    made = re.compile(r"(?:.*/)?(?:\.venv|\.ruff_cache|__pycache__)/")
    return [f"{commits} commits"] * (int(commits) > 1) + changed + [name for name in new if not made.fullmatch(name)]


def publish(root, found, name, owner, public):
    """The repository on GitHub, with the commit of `root` as its main."""
    repo = found or api("user/repos" if owner is None else f"orgs/{owner}/repos", fields={"name": name, "private": not public})
    commit = run("git", "rev-parse", "HEAD", cwd=root).stdout.strip()
    there = run("git", "ls-remote", repo["clone_url"]).stdout
    if there and commit not in there:
        raise UpdateError(f"{repo['full_name']} holds something else than this new project")
    run("git", "remote", "add", "origin", repo["clone_url"], cwd=root, check=False)  # there already after a run that stopped
    run("git", "push", "--quiet", "--set-upstream", "origin", "main", cwd=root)
    settle(repo, False, (root / ".github" / "workflows" / "ci.yml").exists(), True)
    return repo


def main(words):
    answers = given(words, __doc__)
    name, public, owner = answers.pop("NAME"), answers.pop("PUBLIC", "") == "1", answers.pop("OWNER", None)
    answers = checked(answers, public)
    marker = json.dumps([public, owner, answers], sort_keys=True)
    for variable in ("MAKEFLAGS", "MAKEOVERRIDES", "MFLAGS"):  # the answers are no variables of the project's make
        os.environ.pop(variable, None)
    root = FOLDER / name
    with tempfile.TemporaryDirectory() as tmp:
        try:
            os.environ.update(sealed_off(tmp))
            login = api("user")["login"]
            owner = None if owner in (None, login) else owner
            found = api(f"repos/{owner or login}/{name}")
            unfinished = (root / ".git" / "new-project").exists()
            was, tree = (root / ".git" / "new-project").read_text().splitlines() if unfinished else ("", "")
            same = was == marker
            committed = same and not run("git", "rev-parse", "--quiet", "--verify", "HEAD", cwd=root, check=False).returncode
            if root.exists() and not unfinished:
                raise UpdateError(f"{root} exists")
            if found and not committed:
                raise UpdateError(f"{found['full_name']} exists on GitHub")
            if not committed:
                if unfinished and (work := own_work(root, tree)):
                    raise UpdateError(f"{root} is unfinished and holds work that this command would delete ({', '.join(work[:5])}): move "
                                      "that elsewhere and delete the folder, then repeat the command")
                if unfinished:
                    shutil.rmtree(root)
                template = Path(tmp) / "template"
                run("git", "clone", "--quiet", "--bare", TEMPLATE, str(template))
                build(root, {"project_name": name, **answers}, releases(template)[0], marker)
            repo = publish(root, found, name, owner, public)
        except UpdateError as e:
            sys.exit(f"new-project: {e}")
    (root / ".git" / "new-project").unlink()
    print(f"{repo['full_name']} is ready, in {root}.", *in_words(root), sep="\n")
    if owner:
        print(f"make update-projects looks only through the repositories of {login}: for this one add REPO={repo['full_name']}.")
    if (root / "docs" / "keys-runbook.md").exists():
        print('Before the first sealed file, a person at the computer: docs/keys-runbook.md, "First setup".')


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
