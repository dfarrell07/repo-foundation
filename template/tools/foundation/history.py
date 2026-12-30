"""Scan of every commit in a range, for the pre-push hook and for CI (shared engine file: change it in repo-foundation).

The pre-commit hook checks what is staged; a commit made with --no-verify, on another machine or by a tool that skips hooks
reaches a push unchecked. This scans each commit a push or a pull request adds: its message (as the commit-msg hook does, and also
the lines that start with `#`, which are published), the paths it adds or changes (policy.toml [files], so a protected path that was
added and removed again inside the range still counts) and the lines its diff adds (a private key or a token is a hard failure
anywhere). The private words of this computer count in the files too. The name and message of a pushed tag are scanned as well. Below that:
what the history of the bundles must not show (a text that a removed key opens, a list without its seal, a bundle that is gone). Not here:
the size of a file and what is in sealed/, which `make check` looks at (the pre-commit hook for what is staged, CI for the tip). Standard
library only."""

import hashlib
import io
import re
import subprocess
import tomllib
from pathlib import Path

from . import policy, scan, seal
from .seal import BUNDLES, SEALED_SUFFIXES, keeps_marks, parse_old, parse_recipients, pending_change, typed

ZERO = re.compile(r"0+")
ORIGIN_MAIN = "refs/remotes/origin/main"
BUNDLE_FILES = ":(glob)*/*/sealed/*"  # git's pattern for the files of every bundle, whatever the units folder is called
NO_HISTORY = ("is not sealed to the current recipients, and this clone lacks origin/main or part of its history, which would show "
              "whether a key change waits for its seal: git fetch origin (with --unshallow in a shallow clone)")
BUNDLE_FILE = re.compile(rf"([^/]+/[^/]+/sealed/(?:{'|'.join(BUNDLES)}))\.(?:age|recipients|sealed-to)")


class HistoryError(seal.SealError):
    """The range could not be read; callers treat it as a refusal."""


def git_bytes(root, *args, lines=()):
    """The output of git, which gets `lines` to read: a push may hold hundreds of seals, and one call answers for all."""
    given = "".join(f"{line}\n" for line in lines).encode()  # git skips a last line that has no line break
    try:
        # what `git replace` puts in the place of a commit stays on this computer: the push sends the original
        done = subprocess.run(["git", "--no-replace-objects", "-C", str(root), *args], input=given, capture_output=True, timeout=120,
                              check=False)
    except (OSError, subprocess.SubprocessError) as e:
        raise HistoryError(f"git {args[0]} could not run: {e}") from e
    if done.returncode:
        raise HistoryError(f"git {' '.join(args[:2])} failed: {done.stderr.decode(errors='replace').strip()[:200]}")
    return done.stdout


def git(root, *args, lines=()):
    # a sealed .age blob is binary: undecodable bytes become U+FFFD. Not text=True: it would break a line of a diff at a lone CR
    return git_bytes(root, *args, lines=lines).decode(errors="replace")


def commits(root, base, head, exclude_remote=None, *paths):
    """The commits `head` adds over `base`, oldest first; with `paths`, those that touch one of them. --full-history: a merge that takes
    one file of a bundle from each parent touches it. A base that is empty or all zeros (a new branch) means everything
    `head` reaches that no remote-tracking branch of `exclude_remote` already has. The same for a base commit this clone does
    not have (a force push over a tip that was never fetched): more is scanned, never less. Without `exclude_remote` (CI) that would fail
    open, since a full checkout has the head on a remote-tracking ref: the whole history of `head` is scanned."""
    known = bool(base) and not ZERO.fullmatch(base) and subprocess.run(
        ["git", "-C", str(root), "cat-file", "-e", f"{base}^{{commit}}"], capture_output=True, check=False).returncode == 0
    if known:
        spec = [f"{base}..{head}"]
    else:  # a new branch, or the remote's old tip is not here (a force push over a commit never fetched): scan what no remote has
        spec = [head, "--not", f"--remotes={exclude_remote}"] if exclude_remote else [head]
    return git(root, "rev-list", "--reverse", "--full-history", *spec, "--", *paths).split()


def paths_of(root, sha):
    """Paths a commit adds, copies, renames or modifies (a merge: against its first parent)."""
    out = git(root, "diff-tree", "--root", "-r", "-z", "--no-commit-id", "--name-only", "--diff-filter=ACMRT", "-m", "--first-parent", sha)
    return sorted({p for p in out.split("\0") if p})


def message_of(root, sha):
    return git(root, "log", "-n1", "--no-show-signature", "--format=%B", sha)


def added_text(root, sha):
    """The paths a commit adds or changes and the lines its diff adds. Not the removed lines: they are published already, and the
    commit that takes a leaked key out must reach the remote. --text and --no-textconv: a file with NUL bytes, or one that a
    committed .gitattributes marks binary or -diff, would otherwise print only "Binary files differ". log.showRoot, --no-color and
    --diff-merges: the person's git config could show nothing of a first commit, put a color before the `+`, or show a merge in another
    form or not at all."""
    shown = git(root, "-c", "log.showRoot=true", "show", "--format=", "--text", "--no-color", "--no-textconv", "--no-ext-diff", "-U0",
                "--diff-merges=first-parent", sha)
    return "\n".join([*paths_of(root, sha), *(line for line in shown.split("\n") if line.startswith("+"))])


def tags_of(root, rev):
    """(id, name, message) of the annotated tag `rev`, and of each tag it points to; nothing when `rev` is a commit."""
    out = []
    while git(root, "cat-file", "-t", rev).strip() == "tag":
        header, _, message = git(root, "cat-file", "tag", rev).partition("\n\n")
        fields = dict(line.partition(" ")[::2] for line in header.splitlines())
        out.append((rev[:10], fields["tag"], message))
        rev = fields["object"]
    return out


# --- the bundles in the history ------------------------------------------------------------------------------------

def _blob(repo, commit, rel):
    """The object id of a file at a commit, "" when there is none."""
    return seal._git(repo, "rev-parse", "--verify", "--quiet", f"{commit}:{rel}").stdout.strip()


def merge_bases(repo, main, *heads):
    """The commits where `heads` (more than one: the merge of them) left `main`: several after merges in both directions, none without a
    common history."""
    return seal._git(repo, "merge-base", "--all", main, *heads).stdout.split()


def _objects(repo, names):
    """{name: (id, bytes)} of every `<commit>:<path>`, ("", b"") where there is none."""
    out, names = {}, sorted(names)
    shown = io.BytesIO(git_bytes(repo, "cat-file", "--batch", lines=names))
    for name in names:
        line = shown.readline()
        found = re.fullmatch(rb"([0-9a-f]+) blob (\d+)\n", line)
        if not (found or line.endswith(b" missing\n")):
            raise HistoryError("cannot read the files of a commit (git cat-file); refusing")
        out[name] = (found[1].decode(), shown.read(int(found[2]) + 1)[:-1]) if found else ("", b"")  # a line break ends each object
    return out


def _keys(listed):
    return {line for line in map(bytes.strip, listed.splitlines()) if line and not line.startswith(b"#")}


def _texts_under_removed_keys(repo, main, commits, head):
    """(commit, bundle) for each ciphertext that one of `commits` brings, that `main` never had, and that a removed key opens: one that
    `head` does not list, or one that `main` dropped since the commit left it. A ciphertext that does not match its sidecar, or was sealed
    to a list that neither the range nor the commit before it has, may open with any key."""
    touched, at = [], ""
    for line in git(repo, "diff-tree", "--stdin", "--root", "-r", "-m", "--name-only", "--", BUNDLE_FILES, lines=commits).splitlines():
        found = BUNDLE_FILE.fullmatch(line)
        if found:
            touched.append((at, found[1]))
        elif re.fullmatch(r"[0-9a-f]{40,64}", line):  # the id of the next commit (a merge: once for each parent)
            at = line
    if not touched:
        return
    touched = list(dict.fromkeys(touched))
    files = _objects(repo, {f"{at}:{bundle}{end}" for commit, bundle in touched for at in (commit, head, main) for end in SEALED_SUFFIXES}
                     | {f"{commit}^{n}:{bundle}.recipients" for commit, bundle in touched for n in (1, 2)})  # a list older than the range
    lists = {hashlib.sha256(data).hexdigest(): _keys(data) for name, (_, data) in files.items() if name.endswith(".recipients")}
    published = set(git(repo, "log", "--full-history", "--no-show-signature", "--format=", "--root", "-m", "--raw", "--no-abbrev",
                        main, "--", BUNDLE_FILES).split())  # the ids of every file of a bundle that main ever had
    for commit, bundle in touched:
        blob, text = files[f"{commit}:{bundle}.age"]
        if not blob or blob in published:
            continue
        sealed_to, _, sha = files[f"{commit}:{bundle}.sealed-to"][1].decode(errors="replace").strip().partition(" ")
        keys = lists.get(sealed_to) if sha == hashlib.sha256(text).hexdigest() else None
        at_head, at_main = (_keys(files[f"{at}:{bundle}.recipients"][1]) for at in (head, main))  # empty: the bundle is not there
        if keys is None or (at_head and keys - at_head):
            yield commit, bundle
        elif at_main and keys - at_main:  # added on this branch, or dropped on main
            bases = [f"{base}:{bundle}.recipients" for base in merge_bases(repo, main, commit)]
            if any((keys - at_main) & _keys(listed) for _, listed in _objects(repo, bases).values()):
                yield commit, bundle


def _tips(repo, head, bases):
    """{bundle: [{suffix: (id, bytes)} at `head`, then at each of `bases`]} of every bundle that `head` has."""
    names = map(BUNDLE_FILE.fullmatch, git(repo, "ls-tree", "-r", "--name-only", head).splitlines())
    bundles = sorted({found[1] for found in names if found})
    files = _objects(repo, {f"{at}:{bundle}{end}" for at in (head, *bases) for bundle in bundles for end in SEALED_SUFFIXES})
    return {bundle: [{end: files[f"{at}:{bundle}{end}"] for end in SEALED_SUFFIXES} for at in (head, *bases)] for bundle in bundles}


def _sealed_as_listed(tip):
    shas = [hashlib.sha256(tip[end][1]).hexdigest() for end in (".recipients", ".age")]
    return tip[".sealed-to"][1].decode(errors="replace").split() == shas


def stale_bundles(repo, main, commits, head):
    """Problems for the bundles of a push or a pull request: a text that a removed key opens, in any of `commits` (those of the range that
    touch a bundle: a new seal on top leaves it in the history), and at `head` a bundle that is neither sealed to the keys listed beside it
    nor the one of the commit where `head` left `main` (main before the push), whose key change waits for its seal. git runs no commit
    hook on a merge without a conflict, and once such a text is main's nothing tells it from one that main had before the key change.
    Without a common history only `head` is judged, since an older commit whose key change waited for its seal looks the same."""
    bases = merge_bases(repo, main, head)
    first = {}  # each bundle once, with the first commit that has it
    for commit, bundle in _texts_under_removed_keys(repo, main, commits, head) if bases else ():
        first.setdefault(bundle, commit)
    for bundle, (now, *before) in _tips(repo, head, bases).items():
        blob = now[".age"][0]
        if blob and not _sealed_as_listed(now) and blob not in [tip[".age"][0] for tip in before]:
            first.setdefault(bundle, head)
    why = ("may open with a removed key, and a new seal on top leaves it in the history: keep your edits aside, start again from "
           "origin/main (repeat a key change of your own there), make unlock, re-apply the edits, make seal")
    why = why if bases else NO_HISTORY
    return [f"{commit[:10]} {unit}/{name}: {name}.age {typed(why, Path(repo, folder, unit), name)}"
            for bundle, commit in first.items() for folder, unit, _, name in [bundle.split("/")]]


def unsealed_lists(repo, main, head):
    """Problems for the lists that the change from `main` to `head` alters without their new seal: until that comes, a removed key opens the
    text and a new one does not. Only the keys of an owner who comes or leaves with this change may wait, since `make seal` wants the
    policy.toml of main. A list that waits on main already is no matter of this change."""
    def owners(commit):
        return set(tomllib.loads(git(repo, "show", f"{commit}:policy.toml")).get("keys", {}).get("owners", []))

    out, bases = [], merge_bases(repo, main, head)
    for bundle, (now, *before) in _tips(repo, head, bases).items():
        lists = [tip[".recipients"][1] for tip in before]
        if not bases or now[".recipients"][1] in lists or _sealed_as_listed(now):
            continue
        text, *texts = (listed.decode(errors="replace") for listed in (now[".recipients"][1], *lists))
        listed, lists, kept = parse_recipients(text), [parse_old(old) for old in texts], [keeps_marks(old, text) for old in texts]
        if any(set(listed) == set(old) and marks for old, marks in zip(lists, kept, strict=True)):  # only a comment is gone
            continue
        moved = [{"the paper" if kind == "recovery" else owner for owner, kind, _ in set(listed) ^ set(old)} for old in lists]
        if not any(names and marks and names <= owners(head) ^ owners(base) for names, marks, base in zip(moved, kept, bases, strict=True)):
            _, unit, _, name = bundle.split("/")
            out.append(f"{unit}/{name}: this change alters its list of keys without the seal ({pending_change(name, lists[0], listed)}): "
                       "make seal, and commit it in the same pull request. Only the keys of an owner whom the change adds to "
                       "policy.toml, or takes out, go to main first (docs/keys-runbook.md)")
    return out


def branch_bases(repo):
    """The commits where this branch left origin/main. During a merge: where the merge that it becomes left it."""
    merging = seal._git(repo, "rev-parse", "--verify", "--quiet", "MERGE_HEAD").stdout.split()
    return merge_bases(repo, ORIGIN_MAIN, "HEAD", *merging)


def missing_history(repo):
    """Whether this clone cannot tell where a ciphertext came from: no origin/main (or one with nothing in common), or a shallow clone,
    whose oldest commit seems to add every file."""
    return not branch_bases(repo) or seal._git(repo, "rev-parse", "--is-shallow-repository").stdout.strip() == "true"


def list_from_main(repo, rel, path):
    """The list of keys that the ciphertext at `path` was sealed to, "" unless it is the one of a commit where this branch left origin/main,
    and was sealed to the keys listed there when it reached main. That of a key change waiting for its seal is both. One written or merged
    since the change came from a branch that did not know the new keys, so the gate does not only warn. On main itself that is seen only
    while main is the first parent of the merge: a `git pull` makes it the second, so what a push adds to main is also compared
    (stale_bundles)."""
    ours = seal._git(repo, "hash-object", "--no-filters", str(path)).stdout.strip()
    sealed = Path(path).with_suffix(".sealed-to").read_text().split()[0]
    for base in branch_bases(repo):
        if not ours or _blob(repo, base, rel) != ours:
            continue
        reached = seal._git(repo, "log", "-1", "--no-show-signature", "--first-parent", "--format=%H", base, "--", rel).stdout.strip()
        listed = seal._git(repo, "show", f"{reached}:{Path(rel).with_suffix('.recipients').as_posix()}").stdout
        if sealed == hashlib.sha256(listed.encode()).hexdigest():
            return listed
    return ""


def lost_bundles(root, main, head, bases, retired=()):
    """Problems for the ciphertexts and lists of keys that `main` has and the branch `head`, which left it at `bases`, has deleted or moved
    away: the data opens from the history only for who knows that it was there. A bundle goes when an owner has named it or its unit in
    policy.toml, a file that no agent writes."""
    def bundles(rev):
        return {name for name in git(root, "ls-tree", "-r", "-z", "--name-only", rev).split("\0")
                if BUNDLE_FILE.fullmatch(name) and not name.endswith(".sealed-to")}

    if not bases:  # a first push: there is nothing to compare with
        return []
    here, out = bundles(head), []
    for name in sorted(bundles(main) & set().union(*map(bundles, bases)) - here):
        unit, bundle = name.split("/")[1], f"{name.split('/')[1]}/{Path(name).stem}"
        if not {unit, bundle} & set(retired):
            goes = bundle if any(other.split("/")[1] == unit for other in here) else unit
            out.append(f"{name}: deleted, and main still has it: bring it back, or an owner who retires it adds \"{goes}\" to [keys] "
                       "retired in policy.toml, in a new commit of the same pull request")
    return out


def added_words(root, sha, patterns, shared):
    """Problems for the private words that a commit brings into a name or a text, but for those in `shared` files. What a parent has already
    was judged there, or is published, and a merge brings only what no parent has."""
    fields = git(root, "diff-tree", "--root", "-r", "-c", "-z", "--raw", "--no-abbrev", "--no-renames", "--no-commit-id", sha).split("\0")
    changes = [(re.findall(r"\b(?:[0-9a-f]{40}|[0-9a-f]{64})\b", ids), path) for ids, path in zip(fields[::2], fields[1::2], strict=False)
               if path not in shared]
    texts, out = _objects(root, {blob for ids, _ in changes for blob in ids}), []
    for (*before, now), path in changes:
        *known, lines = (scan.word_lines(patterns, path, texts[blob][1]) for blob in (*before, now))
        shown, named = scan.mask(patterns, path)
        if named and all(map(ZERO.fullmatch, before)):
            out.append(f"{shown}: the file name holds a private word")
        if len(lines) > max(map(len, known)):
            out += [f"{shown}:{line}: a private word" for line in lines]
    return out


def scan_range(root, base, head, words, files_policy, exclude_remote=None, file_words=(), shared=()):
    """Problems (one line each, never the matched value) for every commit in base..head, and for `head` itself when it is a tag.
    `file_words` may stand in no file but the `shared` ones, in a commit that no remote has yet."""
    root = Path(root)
    problems, patterns = [], scan.word_patterns(file_words)
    unpublished = set(git(root, "rev-list", head, "--not", "--remotes").split()) if patterns else ()
    for short, name, message in tags_of(root, head):
        problems += [f"tag {short} name: {kind}" for kind in scan.scan_name(name, words, root)]
        problems += [f"tag {short} message: {f}" for f in scan.scan_message(message, words, root, published=True)]
    if git(root, "cat-file", "-t", f"{head}^{{}}").strip() != "commit":  # what it brings is in no commit below
        raise HistoryError("a tag on a file or a folder is not scanned: put it on a commit")
    for sha in commits(root, base, head, exclude_remote):
        short = sha[:10]
        problems += [f"{short} message: {f}" for f in scan.scan_message(message_of(root, sha), words, root, published=True)]
        problems += [f"{short} {p}" for p in policy.violations(paths_of(root, sha), files_policy)]
        problems += [f"{short}: adds {kind}" for kind in scan.secret_kinds(added_text(root, sha))]
        problems += [f"{short} {p}" for p in (added_words(root, sha, patterns, shared) if sha in unpublished else ())]
    return problems
