"""Compare the GitHub settings of this template and of every project made from it with what the design needs, and add with APPLY=1 what is
missing.

    make project-settings [APPLY=1]

`main` takes only pull requests, in a project with the engine only with a green check "All Checks Pass" from GitHub Actions, and cannot be
deleted or force-pushed. No approval is asked for: agents share the owner's account, and GitHub lets nobody approve a pull request of
their own. A release tag of the template cannot be moved or deleted, because the projects pin it. In a public repository no workflow runs
for a pull request from outside before an owner allows it. Pushing other branches, as Dependabot and the update script do, stays free.
Everywhere GitHub tells the owner of a known hole in a package that the repository pins, also where no newer version mends it yet.
The rules are in rulesets of this script's own, "foundation: main" and "foundation: releases". It lowers no value in them that somebody
raised and touches no other ruleset, nor the older branch protection; GitHub asks for all that any of them asks for. So it names what that
protection adds, and a check that some rule requires and no workflow of the project reports, which blocks every merge; where an update is
open, its workflows count. A free account has no such rules for a private repository: that is said and is no failure.
"""

import argparse
import base64
import json
import re
import sys

import yaml

from update_projects import TEMPLATE, UpdateError, answers_of, api, open_pulls, repositories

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
    if not api(path := f"repos/{name}/vulnerability-alerts"):
        yield "GitHub's alerts for packages with a known hole are off", (path, "PUT", {})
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


def reported(name, ref):
    """What the workflows at `ref` call their checks, as patterns: of a matrix, a called workflow or an expression only GitHub knows all."""
    for file in api(f"repos/{name}/contents/.github/workflows?ref={ref}") or []:
        if file["name"].endswith((".yml", ".yaml")):
            text = base64.b64decode(api(f"repos/{name}/contents/{file['path']}?ref={ref}")["content"]).decode()
            for key, job in (yaml.safe_load(text).get("jobs") or {}).items():
                open_end = "( .*)?" if "uses" in job or "strategy" in job else ""
                yield ".*".join(map(re.escape, re.split(r"\$\{\{.*?\}\}", str(job.get("name", key))))) + open_end


def asked_too(protection):
    """What branch protection asks for beside the rulesets, in words; its checks are for `blocking`."""
    reviews = protection.get("required_pull_request_reviews") or {}
    if count := reviews.get("required_approving_review_count"):
        yield f"{count} approval{'s' * (count > 1)}, which nobody can give for a pull request of their own account"
    yield from (key.replace("_", " ") for part in (reviews, protection) for key, value in part.items()
                if key.startswith("require") and (value is True or isinstance(value, dict) and value.get("enabled")))


def blocking(repo, protection):
    """The checks from GitHub Actions, or from nobody named, that some rule or branch protection requires and no workflow reports."""
    name, branch = repo["full_name"], repo["default_branch"]
    rules = api(f"repos/{name}/rules/branches/{branch}?per_page=100")
    wanted = {(check["context"], check.get("integration_id")) for rule in rules if rule["type"] == "required_status_checks"
              for check in rule["parameters"]["required_status_checks"]}
    wanted |= {(check["context"], check["app_id"]) for check in (protection.get("required_status_checks") or {}).get("checks", [])}
    wanted = {context for context, app in wanted if app in (None, -1, GITHUB_ACTIONS)}
    if not wanted:
        return []
    update = max((pull for _, pull in open_pulls(name)), key=lambda pull: pull["created_at"], default=None)
    names = [*reported(name, update["head"]["ref"] if update else branch)]
    return sorted(context for context in wanted if not any(re.fullmatch(pattern, context) for pattern in names))


def settle(repo, template, with_ci, apply):
    """Print what one repository lacks, and add it if asked to. Whether something is still missing."""
    name, missing = repo["full_name"], False
    try:
        for what, (path, method, fields) in differences(repo, template, with_ci):
            if apply:
                api(path, "--method", method, fields=fields)
            missing = not apply
            print(f"{name}: {what}{' (set now)' if apply else ''}")
        protection = api(f"repos/{name}/branches/{repo['default_branch']}/protection") or {}
        if more := ", ".join(asked_too(protection)):
            print(f"{name}: main also has branch protection, which stays as it is and asks for more: {more}")
        if blocked := blocking(repo, protection):
            print(f"{name}: a rule requires {', '.join(map(repr, blocked))}, which no workflow here reports. Unless something else does, "
                  "nothing can merge: take it out of the ruleset or branch protection in GitHub's settings (`All Checks Pass` is enough)")
        return missing or bool(blocked)
    except UpdateError as e:
        if "Upgrade to GitHub Pro" not in str(e):
            raise
        print(f"{name}: private, and this account's plan has no rulesets for it, so GitHub does not protect main there")
        return missing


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
