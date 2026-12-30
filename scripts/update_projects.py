"""Open an update pull request in every project that was made from this template and lacks its newest release.

    make update-projects [DRY_RUN=1] [REPO=<owner/name>]

A timer or a person runs it, signed in to `gh`. It looks through the account's own repositories for a .copier-answers.yml that names this
template, so a new project needs no entry anywhere; REPO= names one, also of another account, which waits like the others. It works in a
fresh clone of each in a temporary folder, touches no checkout on this machine, runs no code of the project and merges nothing. In each it
- compares the shared files with the release that the project names, and opens a pull request that puts back what somebody edited;
- opens a pull request foundation-vX.Y.Z with it. The projects with the GitHub topic foundation-first
  get it first, the others once all of those have merged it: a release that a newer one mends goes no further than the first ones;
- makes that pull request again when it no longer merges, and closes it for the next release's, both only while nobody changed its branch.
  One that a person closed without a merge is not opened again, and one that is open for more than two days is named.
It prints only what it did, could not do or waits for. The same update always gives the same commit, so a run that stopped anywhere is
finished by the next one.

It is no workflow in each project: GitHub's token there may not change workflow files, and its pull requests start no CI.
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
from datetime import UTC, datetime, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "template" / "tools"))

import first_move  # noqa: E402
import updating  # noqa: E402
from foundation import drift, owned  # noqa: E402

TEMPLATE = drift.template()
RELEASE = re.compile(r"v(\d+)\.(\d+)\.(\d+)")
BRANCH = "foundation-"
REPAIR = "-repair"  # after the release, in the branch that puts edited shared files back
FIRST = "foundation-first"  # the GitHub topic of a project that tries each release before the others get it
LONGEST = 65000  # characters of a pull request's text: GitHub takes 65,536, and a refresh adds a line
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
        raise UpdateError(f"{' '.join(cmd[:4])} failed: {(done.stdout + done.stderr).strip()[-2000:]}")  # make's checks print to either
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


def releases(template):
    """The release tags on the template's main branch, the newest first."""
    tags = [t for t in run("git", "tag", "--list", "--merged", "HEAD", cwd=template).stdout.split() if version(t)]
    if not tags:
        raise UpdateError(f"{TEMPLATE} has no release tag vX.Y.Z on its main branch")
    tags.sort(key=version, reverse=True)
    release = tags[0]
    if not re.search(rf"^## {re.escape(release)}\b", run("git", "show", f"{release}:CHANGELOG.md", cwd=template).stdout, re.MULTILINE):
        raise UpdateError(f"the CHANGELOG.md of {release} has no section for it, so its pull requests would not say what to look at")
    return tags


def repositories(only=None):
    if only:
        yield api(f"repos/{only}") or sys.exit(f"update-projects: there is no repository {only}")
        return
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


def gone(root, old, new, more):
    """Where the project's own files name a file or a make target that the release no longer has, or a thing of `more` ({pattern: name}).
    `old`, `new`: the template rendered at the pinned and at the new release."""
    def files(base):
        return {str(path.relative_to(base)) for path in base.rglob("*") if path.is_file()}

    def targets(*bases):
        texts = [path.read_text() for base in bases for path in (base / "Makefile", base / "foundation.mk") if path.is_file()]
        return {name for text in texts for name in re.findall(r"^([a-z][a-z-]*):(?!=)", text, re.MULTILINE)}

    lost = {rel: rel for rel in files(old) - files(new) if not (root / rel).exists()}
    tracked = run("git", "ls-files", "-z", cwd=root).stdout.split("\0")
    names = {Path(rel).name for rel in tracked if (root / rel).is_file()}
    lost |= {Path(rel).name: rel for rel in lost if rel.endswith(".md") and Path(rel).name not in names}  # a link inside the same folder
    wanted = {re.escape(name): rel for name, rel in lost.items()} | more
    wanted |= {rf"(?:make |[a-z-]+\|){name}|{name}(?=\|[a-z])": f"make {name}"  # also in `make seal|unlock`, which may be wrapped
               for name in targets(old) - targets(new, root)}
    wanted = [(re.compile(rf"(?<![\w-])(?:{pattern})(?![\w-])"), what) for pattern, what in wanted.items()]
    # decisions are history, and the shared deny rules in the settings name what a project without sealed data lacks
    shared = {*drift.listed(new, ".foundation-managed"), ".copier-answers.yml", "docs/decisions.md", owned.SETTINGS}
    found = {}
    for rel in tracked:
        if rel in shared or not (root / rel).is_file() or (root / rel).is_symlink():
            continue
        for n, line in enumerate((root / rel).read_text(errors="replace").splitlines(), 1):
            for pattern, what in wanted:
                if pattern.search(line):
                    found.setdefault((rel, what), {})[str(n)] = True
    return [f"{rel} names `{what}` (line {', '.join(lines)})" for (rel, what), lines in sorted(found.items())]


def description(answers, release, commit, touched, changelog, done, moved, names):
    what = f"From {answers['_commit']} to {release} of the shared template"
    if release == answers["_commit"]:
        what = f"Somebody edited shared files here; this puts back those of {release}, the release that this project has"
    text = (f"{what}, opened by `make update-projects` in repo-foundation {AS_COMMIT.format(commit)}. While that is the branch's last "
            "commit, the next release's pull request replaces this one.")
    if answers.get("with_engine") != "false":
        text += " CI compares every shared file with the release."
    return (text + "\n\nLoosens: no, since what a release loosens was settled in repo-foundation\n\n"  # AGENTS.md, rule 3
            + bullets("To fix before merging, by taking the release's version:", done.problems)
            + bullets("Shared files change in repo-foundation: propose there what is needed of this.",
                      [f"the project's edit of {rel} was dropped" for rel in done.dropped])
            + bullets("Older updates that somebody changed (take over what is not here, then close it):", [f"#{n}" for n in touched])
            + bullets("This release no longer has what these files of the project name; correct them here:", names)
            + bullets("Moved once, since this release shares more; look it over and trim it here or later:", moved)
            + bullets("Files of the project that took the release's change:", done.taken)
            + bullets("Files of the project that changed the same lines: its lines stay, which works (the release's change is at the end):",
                      done.kept)
            + (f"The changelog{first_move.LEFT_OUT if first_move.is_due(answers) else ''}:\n\n{changelog}" if changelog else "")
            + (f"\n\n````diff\n{done.diff}````" if done.diff else ""))[:LONGEST]


def untouched(pull):
    """Whether the branch of a pull request is still at the commit that this script pushed."""
    return AS_COMMIT.format(pull["head"]["sha"]) in (pull["body"] or "")


def open_pulls(name):
    """The open pull requests that this script made here, each with its release. Somebody's fork may have a branch of the same name."""
    for pull in api(f"repos/{name}/pulls?state=open&per_page=100"):
        if pull["head"]["ref"].startswith(BRANCH) and (pull["head"]["repo"] or {}).get("full_name") == name:
            yield pull["head"]["ref"].removeprefix(BRANCH), pull


def older_pulls(name, release):
    return [pull for tag, pull in open_pulls(name) if (version(tag.removesuffix(REPAIR)) or version(release)) < version(release)]


def close_older(name, release):
    for pull in older_pulls(name, release):
        if untouched(pull):
            api(f"repos/{name}/pulls/{pull['number']}", "--method", "PATCH", fields={"state": "closed"})


def newest_pull(repo, branch):
    """The last pull request from this branch of the project, open, closed or merged."""
    return next(iter(api(f"repos/{repo['full_name']}/pulls?state=all&head={repo['owner']['login']}:{branch}")), None)


def conflicts(name, number):
    """Whether a pull request no longer merges. After a push to main GitHub works that out anew, and says null until it knows."""
    for _ in range(5):
        merges = api(f"repos/{name}/pulls/{number}")["mergeable"]
        if merges is not None:
            return not merges
        time.sleep(3)
    return False


def has(template, pinned, release):
    """Whether the commit that a project names is this release or came after it."""
    return not run("git", "merge-base", "--is-ancestor", release, pinned, cwd=template, check=False).returncode


def take(root, release, changed=()):
    """Update the clone at `root`: what updating.update says, what the one move of an old project leaves to look over, and which of its
    files name what is gone."""
    moved, names, more = [], [], first_move.GONE if first_move.is_due(drift.read_answers(root)) else {}

    def carry_over(*folders):
        done = first_move.carry_over(*folders, moved)
        names.extend(gone(*folders, more))
        return done
    return updating.update(root, release, carry_over, changed), moved, names


def offer(root, repo, answers, template, release, pull, dry_run):
    """Open the pull request that brings the clone at `root` to this release, or make the open one again where it no longer merges: what
    was done, in a line, or None."""
    name, pinned = repo["full_name"], answers["_commit"]
    pull, merged = (None, pull) if pull and pull["merged_at"] else (pull, None)
    branch, title = BRANCH + release, f"Chore: take repo-foundation {release}"
    if release == pinned:
        branch, title = branch + REPAIR, f"Fix: the shared files are those of repo-foundation {release} again"
    if pull:
        if not dry_run:
            close_older(name, release)  # in case the run that opened it did not get this far
        if not untouched(pull) or not conflicts(name, pull["number"]):  # a new commit would start its CI and its review again
            return None
    # A branch without a pull request is left from a run that stopped: the same update of the same commit makes the push below a no-op.
    # One whose pull request is merged is done with, and is written over.
    tip = run("git", "rev-parse", "--quiet", "--verify", f"origin/{branch}", cwd=root, check=False).stdout.strip()
    over = merged and merged["head"]["sha"] == tip
    base = "" if pull or over else run("git", "merge-base", "HEAD", f"origin/{branch}", cwd=root, check=False).stdout.strip()
    run("git", "reset", "--quiet", "--hard", base or "HEAD", cwd=root)
    done, moved, names = take(root, release)
    if dry_run:
        would = "refresh the" if pull else "open a"
        return f"would {would} pull request for {release}; to fix by hand: {', '.join(done.problems) or 'nothing'}"
    when = run("git", "log", "-1", "--format=%cI", cwd=root).stdout.strip()  # a clock would make another commit each time
    os.environ.update(GIT_AUTHOR_DATE=when, GIT_COMMITTER_DATE=when)
    run("git", "add", "--all", "--force", cwd=root)
    if not run("git", "status", "--porcelain", cwd=root).stdout:  # nothing that a repair can put back
        return None
    run("git", "commit", "--quiet", "--signoff", "-m", title, cwd=root)
    commit = run("git", "rev-parse", "HEAD", cwd=root).stdout.strip()
    touched = [old["number"] for old in older_pulls(name, release) if not untouched(old)]
    changelog = notes(template, pinned, release)
    if first_move.is_due(answers):
        changelog = first_move.to_do(changelog)
    body = description(answers, release, commit, touched, changelog, done, moved, names)
    push = ["git", "push", "--quiet", "origin", f"HEAD:refs/heads/{branch}"]  # refused if the branch holds somebody's work
    if pull:  # the text first, naming both commits: a run that stops in between leaves a pull request that the next one still knows
        was = pull["head"]["sha"]
        api(f"repos/{name}/pulls/{pull['number']}", "--method", "PATCH", fields={"body": f"{body}\n\n{WAS_COMMIT.format(was)}"})
        run(*push, f"--force-with-lease=refs/heads/{branch}:{was}", cwd=root)
        return f"refreshed {pull['html_url']}"
    run(*push, *([f"--force-with-lease=refs/heads/{branch}:{tip}"] if over else []), cwd=root)
    made = api(f"repos/{name}/pulls", fields={"title": title, "head": branch, "base": repo["default_branch"], "body": body})
    close_older(name, release)
    return f"opened {made['html_url']}"


def look_after(root, repo, answers, template, release, edited, dry_run):
    """One project, from its clone at `root`: what was done, in lines. `release`: the newest, or None while the first projects have it not;
    `edited`: whether a shared file on its main differs from the release there."""
    pinned = answers["_commit"]
    if release and not has(template, pinned, release):
        pull = newest_pull(repo, BRANCH + release)
        if not pull or pull["state"] == "open":
            yield offer(root, repo, answers, template, release, pull, dry_run)  # an edited file is the release's again after it, too
            return
        if FIRST in repo["topics"]:
            yield f"its pull request for {release} is closed, so no other project gets this release"
    if edited and version(pinned) and not first_move.is_due(answers):  # that puts them back
        pull = newest_pull(repo, BRANCH + pinned + REPAIR)
        if not pull or pull["state"] == "open" or pull["merged_at"]:
            yield offer(root, repo, answers, template, pinned, pull, dry_run)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--dry-run", action="store_true", help="do everything but the push and the pull request")
    parser.add_argument("--repo", help="only this one (owner/name)")
    args = parser.parse_args(argv)
    found = failed = behind = opened = 0
    first = {}  # the commit that each project with the topic names; "" while it cannot be read, so the others wait
    stale = []
    with tempfile.TemporaryDirectory() as tmp:
        try:
            os.environ.update(sealed_off(tmp))
            template = Path(tmp) / "template"
            run("git", "clone", "--quiet", "--bare", TEMPLATE, str(template))
            tags = releases(template)
            repos = list(repositories(args.repo))
            asked = {repo["full_name"] for repo in repos}
            if args.repo and FIRST not in repos[0]["topics"]:  # a release that was stopped there goes to no named project either
                repos += [repo for repo in repositories() if FIRST in repo["topics"]]
            for n, repo in enumerate(sorted(repos, key=lambda repo: FIRST not in repo["topics"])):
                name, leads = repo["full_name"], FIRST in repo["topics"]
                try:
                    if leads:
                        first[name] = ""
                    answers = answers_of(repo)
                    if not answers:
                        first.pop(name, None)
                        continue
                    pinned = answers.get("_commit", "")
                    if leads:
                        first[name] = pinned
                    if name not in asked:
                        continue
                    found += 1
                    behind += not leads and not has(template, pinned, tags[0])
                    waits = [] if leads else [one for one, pin in first.items() if not has(template, pin, tags[0])]
                    release = None if waits else tags[0]
                    if args.repo and waits and not has(template, pinned, tags[0]):
                        print(f"{name}: {tags[0]} comes once merged in {', '.join(waits)}")
                    root = Path(tmp) / f"project-{n}"
                    run("git", "clone", "--quiet", repo["clone_url"], str(root))
                    # The project's own CI compares these files too, but with the engine and the workflow of the change itself.
                    edited = drift.rerender(root)
                    for problem in edited:
                        failed += 1
                        print(f"{name}: {problem}", file=sys.stderr)
                    for done in filter(None, look_after(root, repo, answers, template, release, edited, args.dry_run)):
                        opened += done.startswith("opened")
                        print(f"{name}: {done}")
                    stale += [(f"{name}: {pull['html_url']} is open since {pull['created_at'][:10]}", leads and version(tag))
                              for tag, pull in open_pulls(name)
                              if datetime.now(UTC) - datetime.fromisoformat(pull["created_at"]) > timedelta(days=2)]
                except Exception as e:  # the others are still looked at
                    failed += 1
                    print(f"{name}: {type(e).__name__}: {e}", file=sys.stderr)
            for line, awaited in stale:
                print(line + (f"; projects that wait for it: {behind}" if awaited and behind else ""))
            if opened and not first and not args.repo:
                print(f"no project has the GitHub topic {FIRST}, so nobody tries a release before the others get it")
            if not found and not first.keys() & asked:
                raise UpdateError(f"no repository of this account was made from {TEMPLATE}")
        except UpdateError as e:
            sys.exit(f"update-projects: {e}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
