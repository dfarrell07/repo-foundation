"""Open an update pull request in every project that was made from this template and lacks its newest release.

    make update-projects [DRY_RUN=1]

A timer or a person runs it, signed in to `gh`. It looks through the account's own repositories for a .copier-answers.yml that names this
template, so a new project needs no entry anywhere. For each one behind the newest release tag it makes a fresh clone in a temporary
folder, updates it there as `make foundation-update` would, carries the release's changes to project-owned files over where they merge
cleanly, and pushes a branch foundation-vX.Y.Z with a pull request. It merges nothing, touches no checkout on this machine and runs no
code of the project: an owner merges. A pull request that was closed is not opened again; the next release gets its own, which replaces
one that is still open and whose branch nobody changed. It prints only what it did or could not do. The same update always gives the same
commit, so a run that stopped anywhere is finished by the next one.
"""

import argparse
import base64
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "template" / "tools"))

from foundation import drift  # noqa: E402

TEMPLATE = os.environ.get("FOUNDATION_DRIFT_SOURCE") or "https://github.com/dfarrell07/repo-foundation"
RELEASE = re.compile(r"v(\d+)\.(\d+)\.(\d+)")
BRANCH = "foundation-"
AS_COMMIT = "as commit {}"  # in the text of a pull request: while its branch is still there, nobody changed it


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
    return json.loads(done.stdout)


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


def carry_over(root, old, new):
    """Take what the release changed in the files copier never overwrites (`old` and `new`: the template rendered at the pinned and at the
    new release) where the project left the file alone or both changes merge cleanly. Returns (taken, left for a person). A lock file is
    only taken whole: lines of two versions would make a third that nobody compiled."""
    taken, left = [], []
    for rel in drift.PROJECT_OWNED:
        mine, before, after = (base / rel for base in (root, old, new))
        if not mine.is_file() or not after.is_file() or (before.is_file() and before.read_bytes() == after.read_bytes()):
            continue
        if mine.read_bytes() == after.read_bytes():
            continue
        merged = None
        if before.is_file() and mine.resolve() == root.resolve() / rel:  # not through a symlink out of the clone
            if mine.read_bytes() == before.read_bytes():
                merged = after.read_bytes()
            elif not rel.endswith(".txt"):
                done = subprocess.run(["git", "merge-file", "-p", str(mine), str(before), str(after)], capture_output=True, check=False)
                merged = done.stdout if done.returncode == 0 else None
        if merged is None:
            left.append(rel)
        else:
            mine.write_bytes(merged)
            taken.append(rel)
    return taken, left


def update_clone(root, tmp, release):
    """Update the clone at `root`. Returns the shared files that do not match the release, the project-owned files that took its change,
    those left for a person, and the release's own change to these (template text only)."""
    if (root / "foundation.manifest").is_symlink():  # the template's task writes to it
        raise UpdateError("foundation.manifest is a symlink")
    old = Path(shutil.move(drift.fresh_render(root, tmp), Path(tmp) / "old"))
    files = [p.relative_to(old) for p in old.rglob("*") if p.is_file()]
    dropped = [p for p in files if not os.path.lexists(root / p) and str(p) not in drift.listed(old, ".foundation-managed")]
    drift.update(root, release)
    for path in dropped:  # copier writes a project-owned file again that the project removed
        (root / path).unlink(missing_ok=True)
    new = drift.fresh_render(root, tmp)
    taken, left = carry_over(root, old, new)
    diff = "".join(run("git", "diff", "--no-index", "--no-prefix", "--", f"old/{p}", f"{new.name}/{p}", cwd=tmp, check=False).stdout
                   for p in left if not p.endswith(".txt"))
    return drift.compare(root, new), taken, left, diff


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


def description(answers, release, commit, kept, changelog, differ, taken, left, diff):
    text = (f"From {answers['_commit']} to {release} of the shared template, opened by `make update-projects` in repo-foundation "
            f"{AS_COMMIT.format(commit)}. While that is the branch's last commit, the next release's pull request replaces this one.")
    if answers.get("with_engine") != "false":
        text += " CI compares every shared file with the release."
    return (text + "\n\n"
            + bullets("To fix before merging, by taking the release's version:", differ)
            + bullets("Older updates that somebody changed (take over what is not here, then close it):", [f"#{n}" for n in kept])
            + bullets("Changed by the release and by this project: take over what fits (the release's change is at the end).", left)
            + bullets("Files of the project that took the release's change:", taken)
            + "The changelog; the lists above replace its lists of hand-merges:\n\n" + changelog
            + (f"\n\n````diff\n{diff}````" if diff else ""))[:60000]


def older_pulls(name, release):
    """The number of each open pull request of an older release, and whether its branch is still at the commit that this script pushed."""
    for pull in api(f"repos/{name}/pulls?state=open&per_page=100"):
        tag = version(pull["head"]["ref"].removeprefix(BRANCH))
        if tag and tag < version(release):
            yield pull["number"], AS_COMMIT.format(pull["head"]["sha"]) in (pull["body"] or "")


def close_older(name, release):
    for number, untouched in older_pulls(name, release):
        if untouched:
            api(f"repos/{name}/pulls/{number}", "--method", "PATCH", fields={"state": "closed"})


def update(repo, answers, template, release, dry_run):
    """One project: what was done, in a line, or None."""
    name, branch, pinned = repo["full_name"], BRANCH + release, answers.get("_commit", "")
    if run("git", "merge-base", "--is-ancestor", release, pinned, cwd=template, check=False).returncode == 0:
        return None
    if pulls := api(f"repos/{name}/pulls?state=all&head={repo['owner']['login']}:{branch}"):
        if pulls[0]["state"] == "open" and not dry_run:
            close_older(name, release)  # in case the run that opened it did not get this far
        return None
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp) / "project"
        run("git", "clone", "--quiet", repo["clone_url"], str(root))
        # A branch without a pull request is left from a run that stopped: the same update of the same commit makes the push below a no-op.
        base = run("git", "merge-base", "HEAD", f"origin/{branch}", cwd=root, check=False).stdout.strip()
        run("git", "reset", "--quiet", "--hard", base or "HEAD", cwd=root)
        result = differ, _, left, _ = update_clone(root, tmp, release)
        if dry_run:
            return f"would open a pull request for {release}; by hand: {', '.join(differ + left) or 'nothing'}"
        title = f"Chore: take repo-foundation {release}"
        when = run("git", "log", "-1", "--format=%cI", cwd=root).stdout.strip()  # a clock would make another commit each time
        os.environ.update(GIT_AUTHOR_DATE=when, GIT_COMMITTER_DATE=when)
        run("git", "add", "--all", "--force", cwd=root)
        run("git", "commit", "--quiet", "--signoff", "-m", title, cwd=root)
        run("git", "push", "--quiet", "origin", f"HEAD:refs/heads/{branch}", cwd=root)  # refused if the branch holds somebody's work
        commit = run("git", "rev-parse", "HEAD", cwd=root).stdout.strip()
        kept = [number for number, untouched in older_pulls(name, release) if not untouched]
        body = description(answers, release, commit, kept, notes(template, pinned, release), *result)
        made = api(f"repos/{name}/pulls", fields={"title": title, "head": branch, "base": repo["default_branch"], "body": body})
    close_older(name, release)
    return f"opened {made['html_url']}"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--dry-run", action="store_true", help="do everything but the push and the pull request")
    args = parser.parse_args(argv)
    found = failed = 0
    with tempfile.TemporaryDirectory() as tmp:
        try:
            os.environ.update(sealed_off(tmp))
            template = Path(tmp) / "template"
            run("git", "clone", "--quiet", "--bare", TEMPLATE, str(template))
            release = newest_release(template)
            for repo in repositories():
                try:
                    answers = answers_of(repo)
                    if answers:
                        found += 1
                        done = update(repo, answers, template, release, args.dry_run)
                        if done:
                            print(f"{repo['full_name']}: {done}")
                except Exception as e:  # whatever is wrong with one repository, the others still get their update
                    failed += 1
                    print(f"{repo['full_name']}: {type(e).__name__}: {e}", file=sys.stderr)
            if not found:
                raise UpdateError(f"no repository of this account was made from {TEMPLATE}")
        except UpdateError as e:
            sys.exit(f"update-projects: {e}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
