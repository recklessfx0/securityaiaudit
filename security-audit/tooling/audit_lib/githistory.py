"""audit_lib.githistory: local commit integrity sweep (signature drops, odd dates, quiet bootstrap edits).

Part of audit.py, split into modules that share one namespace (see __init__.py).

Catches traces of the "git commit --amend + force-push" worm pattern in the last commits. Local `git log` only.
The repository, including its .git/config, is untrusted: signatures are detected by the presence of the gpgsig
header and never verified, because %G? and log.showSignature run the repo-configurable gpg.program.
Every hit is a hypothesis for raw/git-integrity.txt, not a finding.
"""

from __future__ import annotations

import os
import re
import subprocess
from datetime import datetime, timezone
from pathlib import Path

GIT_INTEGRITY_FILE = "git-integrity.txt"
GIT_HISTORY_COMMITS = 30
DAY = 86400
REWRITE_SKEW = 7 * DAY      # an ordinary rebase or amend usually happens within a week
BACKDATE_SKEW = 1 * DAY     # clocks and time zones differ by hours, not days
SIGNED_BASELINE = 3         # older signed commits needed before an unsigned one counts as a drop
WEB_COMMITTER = "noreply@github.com"  # web merges/rebases are signed and dated by GitHub, not by the author
TEST_HOOK = re.compile(r"(?:^|/)(?:conftest\.py|package\.json|(?:jest|vitest|playwright)\.[^/]+)$", re.I)
DOCS_FOLDER = re.compile(r"(?:^|/)(?:docs?|website)/", re.I)


def safe_git(target: Path, *args, stdin: bytes = None):
    """Run a read-only git command without pager, hooks, lazy fetches or replace refs. Bytes, or None on failure."""
    env = dict(os.environ, GIT_NO_LAZY_FETCH="1", GIT_ALLOW_PROTOCOL="none", GIT_TERMINAL_PROMPT="0",
               GIT_OPTIONAL_LOCKS="0", GIT_NO_REPLACE_OBJECTS="1",
               # a broken .git must not make git fall back to a repository further up
               GIT_CEILING_DIRECTORIES=str(Path(target).resolve().parent))
    for name in ("GIT_DIR", "GIT_WORK_TREE", "GIT_EXTERNAL_DIFF"):
        env.pop(name, None)
    cmd = ["git", "--no-pager", "-c", "core.fsmonitor=false", "-c", "log.showSignature=false",
           "-c", "core.quotepath=off", "-C", str(target)] + list(args)
    feed = {"input": stdin} if stdin is not None else {"stdin": subprocess.DEVNULL}
    try:
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env, timeout=20, **feed)
    except (OSError, subprocess.SubprocessError):
        return None
    return p.stdout if p.returncode == 0 else None


def signed_commits(target: Path, hashes: list) -> set:
    """Hashes whose commit object carries a signature header (presence only, not validity)."""
    data = safe_git(target, "cat-file", "--batch", stdin=("\n".join(hashes) + "\n").encode()) or b""
    signed = set()
    pos = 0
    while pos < len(data):
        end = data.find(b"\n", pos)
        head = data[pos:end].split()
        if end == -1 or len(head) != 3 or not head[2].isdigit():
            break
        size = int(head[2])
        headers = data[end + 1:end + 1 + size].split(b"\n\n", 1)[0]
        if re.search(rb"^gpgsig(?:-sha256)? ", headers, re.M):
            signed.add(head[0].decode())
        pos = end + 1 + size + 1
    return signed


def recent_commits(target: Path):
    """Newest first, or None when the history cannot be read."""
    out = safe_git(target, "log", "-n", str(GIT_HISTORY_COMMITS), "--no-ext-diff", "--no-textconv", "--no-renames",
                   "--no-color", "--name-only", "--format=%x00%H%n%P%n%at%n%ct%n%ae%n%ce%n%s", "HEAD", "--")
    if out is None:
        return None
    commits = []
    for record in out.decode("utf-8", "replace").split("\0")[1:]:
        f = record.split("\n")
        try:
            commits.append({"hash": f[0], "parents": f[1].split(), "author_time": int(f[2]), "time": int(f[3]),
                            "author": f[4].lower(), "committer": f[5].lower(), "subject": f[6],
                            "hooks": [p for p in f[7:] if is_bootstrap_file(p)]})
        except (IndexError, ValueError):
            continue
    signed = signed_commits(target, [c["hash"] for c in commits]) if commits else set()
    for c in commits:
        c["signed"] = c["hash"] in signed
        c["web"] = c["committer"] == WEB_COMMITTER
    return commits


def is_bootstrap_file(rel: str) -> bool:
    return "node_modules/" not in rel and bool(HOOK_FILE.search(rel) or is_hook_json(rel))


def mostly_signed(commits: list) -> bool:
    signed = sum(1 for c in commits if c["signed"])
    return signed >= SIGNED_BASELINE and signed >= 0.8 * len(commits)


def quiet_bootstrap_files(commit: dict) -> list:
    """Bootstrap files that a "test:" or "docs:" commit has no obvious reason to change."""
    m = re.match(r"(tests?|docs?)(?:\([^)]*\))?!?:", commit["subject"], re.I)
    if not m:
        return []
    expected = TEST_HOOK if m.group(1).lower().startswith("test") else DOCS_FOLDER
    return [p for p in commit["hooks"] if not expected.search(p)]


def span(seconds: int) -> str:
    return "%d day(s)" % (abs(seconds) // DAY)


def commit_hits(commits: list) -> list:
    """(commit, label, files, detail). Only commits that touch build/test bootstrap files can produce a hit."""
    by_hash = {c["hash"]: c for c in commits}
    hits = []
    for i, c in enumerate(commits):
        files = c["hooks"]
        if not files:
            continue
        older = [o for o in commits[i + 1:] if not o["web"]]
        if not c["signed"] and not c["web"] and (
                mostly_signed(older) or mostly_signed([o for o in older if o["author"] == c["author"]])):
            hits.append((c, "signature-drop", files, "unsigned, but earlier commits are signed"))
        skew = c["time"] - c["author_time"]
        if not c["web"] and skew >= REWRITE_SKEW:
            hits.append((c, "late-rewrite", files, "committed %s after its author date (amend or rebase)" % span(skew)))
        elif skew <= -BACKDATE_SKEW:
            hits.append((c, "author-date-in-future", files, "author date is %s after the commit date" % span(skew)))
        parents = [by_hash[p]["time"] for p in c["parents"] if p in by_hash]
        if parents and max(parents) - c["time"] >= BACKDATE_SKEW:
            hits.append((c, "older-than-parent", files, "commit date is %s before its parent (backdated clock)" % span(
                max(parents) - c["time"])))
        quiet = quiet_bootstrap_files(c)
        if quiet:
            hits.append((c, "quiet-bootstrap-change", quiet, "message does not mention a build/test setup change"))
    return hits


def printable(text: str, limit: int) -> str:
    return redact_matches("".join(ch if ch.isprintable() else "?" for ch in text))[:limit]


def git_integrity(target: Path):
    """(hit lines, note lines). Never raises for a missing git binary, a non-repo, or an empty/shallow history."""
    if not (target / ".git").exists():
        return [], ["# not checked: no .git in the target folder"]
    if not which("git"):
        return [], ["# not checked: git is not installed"]
    commits = recent_commits(target)
    if commits is None:
        return [], ["# not checked: git could not read the history (no commits yet, or not a trusted directory)"]
    notes = ["# checked the last %d commit(s); signatures are detected, not verified" % len(commits)]
    if (safe_git(target, "rev-parse", "--is-shallow-repository") or b"").strip() == b"true":
        notes.append("# shallow clone: older commits are missing, so a signature drop may go unnoticed")
    lines = []
    for c, label, files, detail in commit_hits(commits):
        shown = ", ".join(printable(p, 120) for p in files[:4]) + (" +%d more" % (len(files) - 4) if len(files) > 4 else "")
        try:
            day = datetime.fromtimestamp(c["time"], timezone.utc).date().isoformat()
        except (OverflowError, OSError, ValueError):
            day = "invalid-date"
        lines.append("commit %s (%s): [git-integrity:%s] %s | %s | %s" % (
            c["hash"][:12], day, label, detail, shown, printable(c["subject"], 100)))
    return lines, notes
