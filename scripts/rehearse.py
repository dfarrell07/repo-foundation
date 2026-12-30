"""Try a release on the real projects before its tag is pushed: update a throwaway clone of each to a commit of this checkout, as
update_projects.py will, and run its gate.

    make rehearse [V=<local tag>] [REPO=<owner/name, or the path of a clone>]

Without V it takes the last commit; what is not committed is not tried. Without REPO it takes every project that update_projects.py finds,
signed in to `gh`; a public project named by REPO needs no login. Unlike the update script it runs the projects' code, so no timer runs it.
That code gets an empty home folder, of the environment only what pip needs, no `origin`, and a git that reaches only folders of this
machine: it can push nothing.
"""

import argparse
import os
import subprocess
import sys
import tempfile
from pathlib import Path

import update_projects as up

ROOT = Path(__file__).resolve().parents[1]
KEPT = ("PATH", "LANG", "TMPDIR", "HTTPS_PROXY", "https_proxy", "NO_PROXY", "no_proxy", "SSL_CERT_FILE", "PIP_CERT")


def local_template(tmp, ref):
    """The commit or tag to rehearse. Every git command of this process that asks for the published template now gets a copy of this one."""
    template = Path(tmp) / "template.git"
    up.run("git", "clone", "--quiet", "--bare", str(ROOT), str(template))
    if up.version(ref) and up.releases(template)[0] != ref:  # which also wants its section in the changelog
        raise up.UpdateError(f"{ref} is not the newest release tag on this branch")
    n = os.environ["GIT_CONFIG_COUNT"]
    os.environ.update({f"GIT_CONFIG_KEY_{n}": f"url.{template.with_suffix('')}.insteadOf", f"GIT_CONFIG_VALUE_{n}": up.TEMPLATE,
                       "GIT_CONFIG_COUNT": str(int(n) + 1)})
    return ref if up.version(ref) else up.run("git", "rev-parse", "--verify", f"{ref}^{{commit}}", cwd=ROOT).stdout.strip()


def rehearse(url, release):
    """What is wrong in the project after the update ("" if nothing is), and what its pull request will ask somebody to look over."""
    with tempfile.TemporaryDirectory() as tmp:
        root, home = Path(tmp) / "project", Path(tmp) / "home"
        home.mkdir()
        up.run("git", "clone", "--quiet", url, str(root))
        up.run("git", "remote", "set-url", "origin", os.devnull, cwd=root)
        done = up.updating.update(root, release)
        up.run("git", "add", "--all", "--force", cwd=root)
        up.run("git", "commit", "--quiet", "-m", "Rehearsal", cwd=root)
        env = {**{key: os.environ[key] for key in KEPT if key in os.environ}, "HOME": str(home), "GIT_ALLOW_PROTOCOL": "file"}
        gate = subprocess.run(["make", "install", "gate"], cwd=root, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, text=True, errors="replace", check=False)
    dropped = [f"the project's edit of {rel} was dropped" for rel in done.dropped]
    return "\n".join([gate.stdout[-4000:]] * bool(gate.returncode) + done.problems), done.moved + done.names + dropped


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("ref", help="a local release tag, or HEAD")
    parser.add_argument("repo", nargs="?")
    args = parser.parse_args()
    results = []
    with tempfile.TemporaryDirectory() as tmp:
        try:
            os.environ.update(up.sealed_off(tmp))
            release = local_template(tmp, args.ref)
            named = {"full_name": args.repo, "clone_url": args.repo if Path(args.repo or "").is_dir() else f"https://github.com/{args.repo}"}
            for repo in [named] if args.repo else up.repositories():
                try:
                    if not args.repo and not up.answers_of(repo):
                        continue
                    wrong, moved = rehearse(repo["clone_url"], release)
                except Exception as e:  # the others are still tried
                    wrong, moved = f"{type(e).__name__}: {e}", []
                results.append("\n  to look over: ".join([f"{repo['full_name']}: {'FAILS' if wrong else 'passes'}", *moved]))
                print("\n".join(filter(None, [wrong, results[-1]])), flush=True)
        except up.UpdateError as e:
            sys.exit(f"rehearse: {e}")
    print(f"\nRehearsal of {args.ref} ({release[:12]}):", *results or ["no project found"], sep="\n")
    return not results or any(": FAILS" in line for line in results)


if __name__ == "__main__":
    sys.exit(main())
