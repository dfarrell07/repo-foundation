"""Make a project from the newest release of this template: a folder next to this checkout, and its repository on GitHub.

    make new-project NAME=car [PUBLIC=1] [OWNER=<account>] [<question of copier.yml>=<answer> ...]

It copies the release, installs, runs the gate, commits, creates the repository (private without PUBLIC=1; without OWNER in the account that
`gh` is signed in to), pushes `main` and adds the GitHub settings. It writes nowhere else, and refuses when the folder or the repository
exists. The same command finishes a run that stopped: until the end, the file .git/new-project marks the folder as unfinished.
"""

import os
import re
import shutil
import sys
import tempfile
from pathlib import Path

from project_settings import settle
from update_projects import TEMPLATE, UpdateError, api, drift, releases, run, sealed_off

FOLDER = Path(__file__).resolve().parents[2]


def build(root, answers, release):
    """The project as one commit in the folder `root`."""
    root.mkdir()
    run("git", "init", "--quiet", "-b", "main", cwd=root)
    (root / ".git" / "new-project").touch()
    given = [part for key, value in answers.items() for part in ("-d", f"{key}={value}")]
    run(*drift.COPIER, "copy", "--trust", "--defaults", "--quiet", "--vcs-ref", release, *given, TEMPLATE, str(root))
    unknown = answers.keys() - drift.read_answers(root).keys()
    if unknown:
        raise UpdateError(f"the template does not ask for {', '.join(sorted(unknown))} (copier.yml has the questions)")
    run("make", "install", f"PYTHON={sys.executable}", cwd=root)
    run("git", "add", "--all", cwd=root)
    run("make", "gate", cwd=root)
    run("git", "commit", "--quiet", "--signoff", "-m", f"Chore: start from repo-foundation {release}", cwd=root)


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
    if not all("=" in word for word in words):
        sys.exit(__doc__)
    answers = dict(word.split("=", 1) for word in words)
    name, public, owner = answers.pop("NAME", ""), answers.pop("PUBLIC", "") == "1", answers.pop("OWNER", None)
    if not re.fullmatch(r"[a-z][a-z0-9-]*", name):
        sys.exit(__doc__)
    if public and answers.setdefault("private_files", "false") != "false":
        sys.exit("new-project: private_files says that the repository must stay private, so not with PUBLIC=1")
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
            committed = unfinished and not run("git", "rev-parse", "--quiet", "--verify", "HEAD", cwd=root, check=False).returncode
            if root.exists() and not unfinished:
                raise UpdateError(f"{root} exists")
            if found and not committed:
                raise UpdateError(f"{found['full_name']} exists on GitHub")
            if not committed:
                if unfinished:
                    shutil.rmtree(root)
                template = Path(tmp) / "template"
                run("git", "clone", "--quiet", "--bare", TEMPLATE, str(template))
                build(root, {"project_name": name, **answers}, releases(template)[0])
            repo = publish(root, found, name, owner, public)
        except UpdateError as e:
            sys.exit(f"new-project: {e}")
    (root / ".git" / "new-project").unlink()
    print(f"{repo['full_name']} is ready, in {root}.")
    if owner:
        print(f"make update-projects looks only through the repositories of {login}: updates of this one are taken by hand.")
    if (root / "docs" / "keys-runbook.md").exists():
        print('For a person, and only if it will hold private data: docs/keys-runbook.md, "First setup".')


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
