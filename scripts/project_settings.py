"""Compare the GitHub settings of this template and of every project made from it with what the design needs, and add with APPLY=1 what is
missing.

    make project-settings [APPLY=1]

`main` takes only pull requests, in a project with the engine only with a green check "All Checks Pass" from GitHub Actions, and cannot be
deleted or force-pushed. No approval is asked for: agents share the owner's account, and GitHub lets nobody approve a pull request of
their own. A release tag of the template cannot be moved or deleted, because the projects pin it. In a public repository no workflow runs
for a pull request from outside before an owner allows it. Pushing other branches, as Dependabot and the update script do, stays free.
The rules are in rulesets of this script's own, "foundation: main" and "foundation: releases". It lowers no value in them that somebody
raised and touches no other ruleset; GitHub asks for all that any of them asks for. A free account has no such rules for a private
repository: that is said and is no failure.
"""

import argparse
import json
import sys

from update_projects import TEMPLATE, UpdateError, answers_of, api, repositories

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
    yield ruleset("foundation: main", "branch", "~DEFAULT_BRANCH", {"type": "deletion"}, {"type": "non_fast_forward"}, pull_request,
                  *([checks] if with_ci else []))
    if template:
        yield ruleset("foundation: releases", "tag", "refs/tags/v*", {"type": "deletion"}, {"type": "update"})


def raised(want, have, at, said):
    """`have` with what it lacks of `want`: a stricter value stays, and so does what only `have` has. Each change goes into `said`."""
    if isinstance(want, dict):
        have = have or {}
        return {**have, **{key: raised(value, have.get(key), f"{at} {key}".strip(), said) for key, value in want.items()}}
    if isinstance(want, list) and want and isinstance(have, list):
        out = list(have)
        for item in want:
            kind = item.get("type") if isinstance(item, dict) else None
            same = next((n for n, h in enumerate(out) if h == item or kind and h.get("type") == kind), None)
            if same is None:
                out.append(item)
                said.append(f"{at}: {json.dumps(item)} is missing")
            elif kind:
                out[same] = raised(item, out[same], kind, said)
        return out
    new = max(want, have) if type(want) is type(have) and isinstance(want, int) else want
    if new != have:  # an empty list too: nobody passes by, and no branch is left out
        said.append(f"{at}: {json.dumps(have)}, not {json.dumps(new)}")
    return new


def differences(repo, template, with_ci):
    """What one repository lacks: in words, and the call that adds it."""
    name = repo["full_name"]
    if not repo["private"]:
        path, said = f"repos/{name}/actions/permissions/fork-pr-contributor-approval", []
        raised(OUTSIDERS, api(path), "", said)
        if said:
            yield "workflows of outside pull requests: " + "; ".join(said), (path, "PUT", OUTSIDERS)
    path = f"repos/{name}/rulesets"
    there = {found["name"]: found["id"] for found in api(f"{path}?per_page=100")}
    for want in rulesets(template, with_ci):
        if want["name"] not in there:
            yield f"ruleset {want['name']} is missing: " + ", ".join(rule["type"] for rule in want["rules"]), (path, "POST", want)
            continue
        own, said = f"{path}/{there[want['name']]}", []
        new = raised(want, api(own), "", said)
        if said:
            yield f"ruleset {want['name']}: " + "; ".join(said), (own, "PUT", {key: new[key] for key in want})


def settle(repo, template, with_ci, apply):
    """Print what one repository lacks, and add it if asked to. Whether something is still missing."""
    name = repo["full_name"]
    try:
        missing = False
        for what, (path, method, fields) in differences(repo, template, with_ci):
            if apply:
                api(path, "--method", method, fields=fields)
            missing = not apply
            print(f"{name}: {what}{' (set now)' if apply else ''}")
        return missing
    except UpdateError as e:
        if "Upgrade to GitHub Pro" not in str(e):
            raise
        print(f"{name}: private, and this account's plan has no rulesets for it, so GitHub does not protect main there")
        return False


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--apply", action="store_true", help="add what is missing")
    apply = parser.parse_args().apply
    status = 0
    for repo in repositories():
        try:
            template = TEMPLATE.lower().endswith(f"/{repo['full_name']}".lower())
            answers = None if template else answers_of(repo)
            if template or answers:
                status |= settle(repo, template, template or answers.get("with_engine") != "false", apply)
        except Exception as e:  # the others are still looked at
            status = 1
            print(f"{repo['full_name']}: {type(e).__name__}: {e}", file=sys.stderr)
    return int(status)


if __name__ == "__main__":
    sys.exit(main())
