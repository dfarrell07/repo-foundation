"""Change what a project answered to the template's questions (copier.yml), by a pull request in it.

    make change-answers NAME=<project> [OWNER=<account>] <question>=<answer> ...

It renders the release that the project has with the old and with the new answers, and brings the difference into a fresh clone, as an
update does (update_projects.py). It runs no code of the project. The pull request says whether the change loosens anything; an owner merges
it then. Once there is sealed data, its folder and `sealed` stay as they are.
"""

import os
import sys
import tempfile
from pathlib import Path

import first_move
from new_project import given
from update_projects import AS_COMMIT, LONGEST, UpdateError, answers_of, api, bullets, drift, newest_pull, run, sealed_off, updating

BRANCH = "change-answers"
LOOSENS = {  # question: whether going from one answer to another lets somebody do or read more (docs/security.md, Limits)
    "sealed": ("true", "false"), "private_files": ("true", "false"), "owners": None, "github": None}


def loosens(old, new):
    """The changed answers that an owner decides about: who may open or merge, and a protection that goes. Where nothing was sealed, nobody
    could open anything yet."""
    old = {**old, "owners": old.get("owners", "") if old["sealed"] == "true" else new.get("owners", "")}
    return [f"{key} was {old.get(key) or 'empty'} and is {new.get(key) or 'empty'}" for key, step in LOOSENS.items()
            if old.get(key, "") != new.get(key, "") and step in (None, (old.get(key), new.get(key)))]


def change(root, repo, old, wanted):
    """Open the pull request that gives the clone at `root` these answers; its address."""
    name, units = repo["full_name"], old.get("units_dir", "units")
    if first_move.is_due(old):
        raise UpdateError(f"{name} is at {old['_commit']}: it takes a newer release first (make update-projects)")
    holds = any(root.glob(f"{units}/*/sealed/*.age"))
    done = updating.update(root, old["_commit"], [f"{key}={value}" for key, value in wanted.items()])
    new = drift.read_answers(root)
    if unknown := wanted.keys() - new.keys():
        raise UpdateError(f"the template does not ask {name} for {', '.join(sorted(unknown))}")
    if holds and (new["sealed"] == "false" or new["units_dir"] != units):  # as the template reads the answer: `no` is false too
        raise UpdateError(f"{name} holds sealed data in {units}/, which CI lets nobody move or leave behind")
    run("git", "add", "--all", "--force", cwd=root)
    if not run("git", "status", "--porcelain", cwd=root).stdout:
        raise UpdateError(f"{name} has these answers already")
    said = ", ".join(f"{key}: {new[key] or 'empty'}" for key in wanted)
    run("git", "commit", "--quiet", "--signoff", "-m", f"Chore: answer the template anew ({said})", cwd=root)
    commit, why = run("git", "rev-parse", "HEAD", cwd=root).stdout.strip(), loosens(old, new)
    body = (f"New answers to the questions of repo-foundation, at the release that this project has ({old['_commit']}): {said}. Opened by "
            f"`make change-answers` there, {AS_COMMIT.format(commit)}.\n\nLoosens: {'yes, ' + '; '.join(why) if why else 'no'}\n\n"
            + bullets("To fix before merging, by taking the release's version:", done.problems)
            + bullets("Shared files change in repo-foundation: propose there what is needed of this.",
                      [f"the project's edit of {rel} was dropped" for rel in done.dropped])
            + bullets("Correct these files, they name what goes:", done.names)
            + bullets("Changed only where the project has no lines of its own. Put in by hand what is missing of what follows "
                      "(policy.toml: a person does):",
                      done.kept)
            + (f"````diff\n{done.diff}````" if done.diff else ""))[:LONGEST]
    run("git", "push", "--quiet", "--force", "origin", f"HEAD:refs/heads/{BRANCH}", cwd=root)  # nothing open is on that branch
    fields = {"title": f"Chore: {said}", "head": BRANCH, "base": repo["default_branch"], "body": body}
    return api(f"repos/{name}/pulls", fields=fields)["html_url"]


def main(words):
    wanted = given(words, __doc__)
    name, owner = wanted.pop("NAME"), wanted.pop("OWNER", None)
    if not wanted:
        sys.exit(__doc__)
    if fixed := {"project_name", "package"} & wanted.keys():
        sys.exit(f"change-answers: {', '.join(sorted(fixed))} names files and folders on every computer and stays")
    with tempfile.TemporaryDirectory() as tmp:
        try:
            os.environ.update(sealed_off(tmp))
            path = f"repos/{owner or api('user')['login']}/{name}"
            repo = api(path)
            answers = repo and answers_of(repo)
            if not answers:
                raise UpdateError(f"{path.removeprefix('repos/')} is no project of this template")
            last = newest_pull(repo, BRANCH)
            if last and last["state"] == "open":
                raise UpdateError(f"{last['html_url']} is open: merge or close it first")
            root = Path(tmp) / "project"
            run("git", "clone", "--quiet", repo["clone_url"], str(root))
            print(f"opened {change(root, repo, answers, wanted)}")
        except (UpdateError, drift.SealError) as e:
            sys.exit(f"change-answers: {e}")


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
