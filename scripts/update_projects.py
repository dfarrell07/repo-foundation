"""Open an update pull request in every project that was made from this template and lacks its newest release.

    make update-projects [DRY_RUN=1]

A timer or a person runs it, signed in to `gh`. It looks through the account's own repositories for a .copier-answers.yml that names this
template, so a new project needs no entry anywhere. For each one behind the newest release tag it makes a fresh clone in a temporary
folder, updates it there as `make foundation-update` would, and pushes a branch foundation-vX.Y.Z with a pull request. Projects with the
GitHub topic foundation-first come first: the others get the release once all of those have merged it, so a pull request closed there
stops it everywhere. It merges nothing, touches no checkout on this machine and runs no code of the project. While nobody changed the
branch, it is made again when it no longer merges, and the next release's pull request replaces it. A pull request that was closed is not
opened again. It prints only what it did or could not do. The same update always gives the same commit, so a run that stopped anywhere is
finished by the next one.
"""

import argparse
import base64
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "template" / "tools"))

import first_move  # noqa: E402
from foundation import drift  # noqa: E402

TEMPLATE = drift.template()
RELEASE = re.compile(r"v(\d+)\.(\d+)\.(\d+)")
BRANCH = "foundation-"
FIRST = "foundation-first"  # the GitHub topic of a project that tries each release before the others get it
AS_COMMIT = "as commit {}"  # in the text of a pull request: while its branch is still there, nobody changed it
WAS_COMMIT = "It replaced the one " + AS_COMMIT + ", which no longer merged."


class UpdateError(Exception):
    pass


def run(*cmd, cwd=None, stdin=None, check=True):
    try:
        done = subprocess.run(cmd, cwd=cwd, input=stdin, capture_output=True, text=True, errors="replace", check=False, timeout=600)
    except subprocess.TimeoutExpired:  # a timer starts no second run while this one hangs
        raise UpdateError(f"{' '.join(cmd[:4])} did not finish within 600 seconds") from None
    if check and done.returncode:
        raise UpdateError(f"{' '.join(cmd[:4])} failed: {(done.stderr or done.stdout).strip()[-600:]}")
    return done


def api(path, *args, fields=None):
    """A GitHub REST call through `gh`; `fields` are sent as JSON. None when there is no such thing."""
    done = run("gh", "api", path, *args, *(["--input", "-"] if fields else []), stdin=json.dumps(fields) if fields else None, check=False)
    if done.returncode:
        if "HTTP 404" in done.stderr and not fields:
            return None
        raise UpdateError(f"gh api {path} failed: {done.stderr.strip()[-600:]}")
    return json.loads(done.stdout or "null")


def sealed_off(tmp):
    """The environment of every command: git signs in through gh and takes nothing from the owner's git settings but the name (no hooks,
    signing, ignore rules or ssh rewrites); Python imports nothing from a clone; copier's download cache is this run's own."""
    settings = {"credential.helper": ["", "!gh auth git-credential"],
                **{key: [run("git", "config", key).stdout.strip()] for key in ("user.name", "user.email")}}
    pairs = [(key, value) for key, values in settings.items() for value in values]
    return {"GIT_CONFIG_GLOBAL": os.devnull, "GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_COUNT": str(len(pairs)),
            **{f"GIT_CONFIG_{part}_{n}": pair[i] for n, pair in enumerate(pairs) for i, part in enumerate(("KEY", "VALUE"))},
            "PYTHONSAFEPATH": "1", "COPIER_CACHE_DIR": str(Path(tmp) / "cache")}


def version(tag):
    match = RELEASE.fullmatch(tag)
    return tuple(map(int, match.groups())) if match else None


def newest_release(template):
    tags = [t for t in run("git", "tag", "--list", "--merged", "HEAD", cwd=template).stdout.split() if version(t)]
    if not tags:
        raise UpdateError(f"{TEMPLATE} has no release tag vX.Y.Z on its main branch")
    release = max(tags, key=version)
    if not re.search(rf"^## {re.escape(release)}\b", run("git", "show", f"{release}:CHANGELOG.md", cwd=template).stdout, re.MULTILINE):
        raise UpdateError(f"the CHANGELOG.md of {release} has no section for it, so its pull requests would not say what to look at")
    return release


def repositories():
    page = 1
    while repos := api(f"user/repos?affiliation=owner&per_page=100&page={page}"):
        yield from (r for r in repos if not r["archived"] and not r["fork"])
        page += 1


def answers_of(repo):
    """The project's answers, or None for a repository that was not made from this template."""
    def name(source):
        return re.sub(r"^(gh:|https://github\.com/)|(\.git)?/?$", "", source).lower()

    found = api(f"repos/{repo['full_name']}/contents/.copier-answers.yml")
    text = base64.b64decode(found["content"]).decode() if found else ""
    if name(TEMPLATE) not in text.lower():
        return None
    answers = drift.parse_answers(text, "its .copier-answers.yml")
    source = answers.get("_src_path", "")
    if name(source) == name(TEMPLATE):
        return answers
    if name(TEMPLATE) in name(source):  # not passed over in silence: the project would never hear of a release
        raise UpdateError(f"its _src_path {source} is not written as {TEMPLATE}")
    return None


def notes(template, pinned, release):
    """The changelog sections after the pinned release, up to the new one."""
    old, out = version(re.sub(r"-\d+-g[0-9a-f]+$", "", pinned)) or (0, 0, 0), []
    for section in re.split(r"^(?=## )", run("git", "show", f"{release}:CHANGELOG.md", cwd=template).stdout, flags=re.MULTILINE):
        named = re.match(r"## (v\d+\.\d+\.\d+)\b", section)
        if named and old < version(named[1]) <= version(release):
            out.append("#" + section.strip())
    return "\n\n".join(out)


def bullets(title, items):
    return "\n".join([title, *(f"- {i}" for i in items), "", ""]) if items else ""


def description(answers, release, commit, touched, changelog, done, moved):
    text = (f"From {answers['_commit']} to {release} of the shared template, opened by `make update-projects` in repo-foundation "
            f"{AS_COMMIT.format(commit)}. While that is the branch's last commit, the next release's pull request replaces this one.")
    if answers.get("with_engine") != "false":
        text += " CI compares every shared file with the release."
    return (text + "\n\n"
            + bullets("To fix before merging, by taking the release's version:", done.problems)
            + bullets("Shared files change in repo-foundation: propose there what is needed of this.",
                      [f"the project's edit of {rel} was dropped" for rel in done.dropped])
            + bullets("Older updates that somebody changed (take over what is not here, then close it):", [f"#{n}" for n in touched])
            + bullets("Moved once, since this release shares more; look it over and trim it here or later:", moved)
            + bullets("Files of the project that took the release's change:", done.taken)
            + bullets("Files of the project that changed the same lines: its lines stay, which works (the release's are at the end):",
                      done.kept)
            + "The changelog (what older sections say to merge by hand is done):\n\n" + changelog
            + (f"\n\n````diff\n{done.diff}````" if done.diff else ""))[:60000]


def untouched(pull):
    """Whether the branch of a pull request is still at the commit that this script pushed."""
    return AS_COMMIT.format(pull["head"]["sha"]) in (pull["body"] or "")


def older_pulls(name, release):
    """The number of each open pull request of an older release, and whether its branch is still at the commit that this script pushed."""
    for pull in api(f"repos/{name}/pulls?state=open&per_page=100"):
        tag = version(pull["head"]["ref"].removeprefix(BRANCH))
        if tag and tag < version(release) and (pull["head"]["repo"] or {}).get("full_name") == name:  # not of somebody's fork
            yield pull["number"], untouched(pull)


def close_older(name, release):
    for number, unchanged in older_pulls(name, release):
        if unchanged:
            api(f"repos/{name}/pulls/{number}", "--method", "PATCH", fields={"state": "closed"})


def conflicts(name, number):
    """Whether a pull request no longer merges. After a push to main GitHub works that out anew, and says null until it knows."""
    for _ in range(5):
        merges = api(f"repos/{name}/pulls/{number}")["mergeable"]
        if merges is not None:
            return not merges
        time.sleep(3)
    return False


def lacks(answers, template, release):
    done = run("git", "merge-base", "--is-ancestor", release, answers.get("_commit", ""), cwd=template, check=False)
    return done.returncode != 0


def take(root, release):
    """Update the clone at `root`: what drift.update says, and what the one move of an old project leaves to look over."""
    moved = []
    return drift.update(root, release, lambda *folders: first_move.carry_over(*folders, moved)), moved


def tampered(repo):
    """What differs in the shared files on a project's main from the release that it names. The project's own CI looks for that with the
    engine and the workflow of the change itself; this looks from outside, with neither."""
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp) / "project"
        run("git", "clone", "--quiet", repo["clone_url"], str(root))
        return drift.rerender(root)


def update(repo, answers, template, release, dry_run):
    """One project that lacks the release: what was done, in a line, or None."""
    name, branch, pinned = repo["full_name"], BRANCH + release, answers.get("_commit", "")
    pull = next(iter(api(f"repos/{name}/pulls?state=all&head={repo['owner']['login']}:{branch}")), None)
    if pull:
        if pull["state"] != "open":
            return f"its pull request for {release} is closed, so no other project gets this release" if FIRST in repo["topics"] else None
        if not dry_run:
            close_older(name, release)  # in case the run that opened it did not get this far
        # one that merges stays as it is: a new commit would start its CI and its review again
        if not untouched(pull) or not conflicts(name, pull["number"]):
            return None
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp) / "project"
        run("git", "clone", "--quiet", repo["clone_url"], str(root))
        # A branch without a pull request is left from a run that stopped: the same update of the same commit makes the push below a no-op.
        base = "" if pull else run("git", "merge-base", "HEAD", f"origin/{branch}", cwd=root, check=False).stdout.strip()
        run("git", "reset", "--quiet", "--hard", base or "HEAD", cwd=root)
        done, moved = take(root, release)
        if dry_run:
            would = "refresh the" if pull else "open a"
            return f"would {would} pull request for {release}; to fix by hand: {', '.join(done.problems) or 'nothing'}"
        title = f"Chore: take repo-foundation {release}"
        when = run("git", "log", "-1", "--format=%cI", cwd=root).stdout.strip()  # a clock would make another commit each time
        os.environ.update(GIT_AUTHOR_DATE=when, GIT_COMMITTER_DATE=when)
        run("git", "add", "--all", "--force", cwd=root)
        run("git", "commit", "--quiet", "--signoff", "-m", title, cwd=root)
        commit = run("git", "rev-parse", "HEAD", cwd=root).stdout.strip()
        touched = [number for number, unchanged in older_pulls(name, release) if not unchanged]
        body = description(answers, release, commit, touched, notes(template, pinned, release), done, moved)
        push = ["git", "push", "--quiet", "origin", f"HEAD:refs/heads/{branch}"]  # refused if the branch holds somebody's work
        if pull:  # the text first, naming both commits: a run that stops in between leaves a pull request that the next one still knows
            was = pull["head"]["sha"]
            api(f"repos/{name}/pulls/{pull['number']}", "--method", "PATCH", fields={"body": f"{body}\n\n{WAS_COMMIT.format(was)}"})
            run(*push, f"--force-with-lease=refs/heads/{branch}:{was}", cwd=root)
            return f"refreshed {pull['html_url']}"
        run(*push, cwd=root)
        made = api(f"repos/{name}/pulls", fields={"title": title, "head": branch, "base": repo["default_branch"], "body": body})
    close_older(name, release)
    return f"opened {made['html_url']}"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--dry-run", action="store_true", help="do everything but the push and the pull request")
    args = parser.parse_args(argv)
    found = failed = 0
    waiting = False  # for a project that takes the release first
    with tempfile.TemporaryDirectory() as tmp:
        try:
            os.environ.update(sealed_off(tmp))
            template = Path(tmp) / "template"
            run("git", "clone", "--quiet", "--bare", TEMPLATE, str(template))
            release = newest_release(template)
            for repo in sorted(repositories(), key=lambda repo: FIRST not in repo["topics"]):
                first = FIRST in repo["topics"]
                if waiting and not first:
                    break
                try:
                    answers = answers_of(repo)
                    if answers:
                        found += 1
                        for problem in tampered(repo):
                            failed += 1
                            print(f"{repo['full_name']}: {problem}", file=sys.stderr)
                        if lacks(answers, template, release):
                            waiting = first
                            done = update(repo, answers, template, release, args.dry_run)
                            if done:
                                print(f"{repo['full_name']}: {done}")
                except Exception as e:  # the others still get their update, unless this one takes the release first
                    waiting = first
                    failed += 1
                    print(f"{repo['full_name']}: {type(e).__name__}: {e}", file=sys.stderr)
            if not found and not waiting:
                raise UpdateError(f"no repository of this account was made from {TEMPLATE}")
        except UpdateError as e:
            sys.exit(f"update-projects: {e}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
