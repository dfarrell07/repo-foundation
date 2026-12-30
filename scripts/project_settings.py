"""Compare the GitHub settings of this template and of every project made from it with what the design needs, and set them with APPLY=1.

    make project-settings [APPLY=1]

`main` takes only pull requests, in a project with the engine only with a green check "All Checks Pass" from GitHub Actions, and cannot be
deleted or force-pushed. No approval is asked for: agents share the owner's account, and GitHub lets nobody approve a pull request of
their own. A release tag of the template cannot be moved or deleted, because the projects pin it. In a public repository no workflow runs
for a pull request from outside before an owner allows it. Pushing other branches, as Dependabot and the update script do, stays free.
It changes nothing else. A free account has no such rules for a private repository: that is said and is no failure.
"""

import argparse
import sys

from update_projects import TEMPLATE, answers_of, api, repositories

GITHUB_ACTIONS = 15368  # the id of the app: a status of the same name from anything else does not count
OUTSIDERS = {"approval_policy": "all_external_contributors"}


def rulesets(template, with_ci):
    def ruleset(name, target, ref, *rules):
        return {"name": name, "target": target, "enforcement": "active", "bypass_actors": [],
                "conditions": {"ref_name": {"include": [ref], "exclude": []}}, "rules": list(rules)}

    pull_request = {"type": "pull_request", "parameters": {
        "required_approving_review_count": 0, "require_code_owner_review": False, "require_last_push_approval": False,
        "dismiss_stale_reviews_on_push": False, "required_review_thread_resolution": False}}
    checks = {"type": "required_status_checks", "parameters": {
        "strict_required_status_checks_policy": False,  # a branch need not be rebased on each merge before its own
        "required_status_checks": [{"context": "All Checks Pass", "integration_id": GITHUB_ACTIONS}]}}
    yield ruleset("main", "branch", "~DEFAULT_BRANCH", {"type": "deletion"}, {"type": "non_fast_forward"}, pull_request,
                  *([checks] if with_ci else []))
    if template:
        yield ruleset("releases", "tag", "refs/tags/v*", {"type": "deletion"}, {"type": "update"})


def holds(want, have):
    """Whether GitHub's answer has all that is wanted; it adds fields of its own to an object, and gives lists in any order."""
    if isinstance(want, dict):
        return isinstance(have, dict) and all(key in have and holds(value, have[key]) for key, value in want.items())
    if isinstance(want, list):
        return isinstance(have, list) and len(want) == len(have) and all(any(holds(w, h) for h in have) for w in want)
    return want == have


def differences(repo, template, with_ci):
    """What differs in one repository: its name, and the call that sets it."""
    name = repo["full_name"]
    if not repo["private"]:
        path = f"repos/{name}/actions/permissions/fork-pr-contributor-approval"
        if not holds(OUTSIDERS, api(path)):
            yield "workflows of outside pull requests", (path, "PUT", OUTSIDERS)
    there = {found["name"]: found["id"] for found in api(f"repos/{name}/rulesets?per_page=100")}
    for want in rulesets(template, with_ci):
        path = f"repos/{name}/rulesets"
        if want["name"] not in there:
            yield f"ruleset {want['name']}", (path, "POST", want)
        elif not holds(want, api(f"{path}/{there[want['name']]}")):
            yield f"ruleset {want['name']}", (f"{path}/{there[want['name']]}", "PUT", want)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--apply", action="store_true", help="set what differs")
    apply = parser.parse_args().apply
    status = 0
    for repo in repositories():
        name = repo["full_name"]
        try:
            template = TEMPLATE.lower().endswith(f"/{name}".lower())
            answers = None if template else answers_of(repo)
            if not template and not answers:
                continue
            for what, (path, method, fields) in differences(repo, template, template or answers.get("with_engine") != "false"):
                if apply:
                    api(path, "--method", method, fields=fields)
                else:
                    status = 1
                print(f"{name}: {what}: {'set' if apply else 'differs'}")
        except Exception as e:  # the others are still looked at
            if "Upgrade to GitHub Pro" in str(e):
                print(f"{name}: private, and this account's plan has no rulesets for it, so GitHub does not protect main there")
                continue
            status = 1
            print(f"{name}: {type(e).__name__}: {e}", file=sys.stderr)
    return status


if __name__ == "__main__":
    sys.exit(main())
