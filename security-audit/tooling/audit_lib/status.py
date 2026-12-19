"""audit_lib.status: diff scoping and the status command.

Part of audit.py, split into modules that share one namespace (see __init__.py).
"""

from __future__ import annotations

import argparse
import fnmatch
import hashlib
import bisect
import json
import os
import re
import shutil
import subprocess
import sys
import time
import traceback
import urllib.parse
from collections import Counter, OrderedDict
from datetime import datetime, timezone
from pathlib import Path

# ---------------------------------------------------------------------------
# diff / status
# ---------------------------------------------------------------------------

def cmd_diff(args) -> int:
    target = resolve_target(args)
    out = find_report_dir(target, args.out)
    if not which("git"):
        print("error: git is not available", file=sys.stderr)
        return 2
    info = git_info(target)
    if not info.get("is_git"):
        print("error: target is not a git work tree", file=sys.stderr)
        return 2
    base = args.base or "HEAD"
    if base.startswith("-") or any(ch.isspace() for ch in base):
        print("error: --base must be a git ref or revision, not an option", file=sys.stderr)
        return 2
    files = []
    scopes = [[base + "...HEAD"], ["--cached"]]
    if worktree_is_safe(target):
        scopes.insert(1, [])
    else:
        print("warning: this repository's .git/config defines a content filter (a program git would run), so "
              "unstaged changes were not listed", file=sys.stderr)
    for scope in scopes:
        listed = safe_git(target, "diff", "--name-only", "--no-ext-diff", "--no-textconv",
                          "--ignore-submodules=dirty", *scope, "--", timeout=60, search_parents=True)
        if listed is not None:
            files.extend([x.strip() for x in listed.decode("utf-8", "replace").splitlines() if x.strip()])
    files = [f.replace("\\", "/") for f in OrderedDict.fromkeys(files)]
    if not files:
        if args.json:
            print(json.dumps({"base": base, "head": info.get("commit"), "files": [], "rows": []}, indent=2))
            return 0
        print("No changed files found against %s." % base)
        return 0
    source_exts = TEXT_EXTS
    rows = []
    for f in files:
        ext = f.rsplit(".", 1)[-1].lower() if "." in f else ""
        kind = "source" if ext in source_exts else "other"
        if any(k in f.lower() for k in ("test", "spec", "fixture")):
            kind = "test"
        if any(k in f.lower() for k in ("readme", "docs/", ".md")):
            kind = "doc"
        callers = []
        if kind == "source":
            stem = Path(f).stem
            if len(stem) >= 4:
                callers = find_callers(target, stem, f)
        rows.append((f, kind, callers))
    lines = ["# Diff scope — %s" % target.name, "",
             "Base: `%s` · HEAD: `%s` · generated %s" % (base, info.get("commit"), iso_now()), "",
             "| File | Kind | Likely callers (verify) |", "|---|---|---|"]
    for f, kind, callers in rows:
        lines.append("| `%s` | %s | %s |" % (f, kind, ", ".join("`%s`" % c for c in callers) or "-"))
    lines.append("")
    lines.append("Review the changed files first, then their callers, then the authz/middleware that protects them. Record findings with `audit.py new-finding`.")
    out.mkdir(parents=True, exist_ok=True)
    protect_dir(out)
    write_text(out / "diff-scope.md", "\n".join(lines) + "\n")
    state = load_state(out)
    save_state(out, target, "diff", {"phase": "diff-scoped", "scope": files})
    if args.json:
        print(json.dumps({"base": base, "head": info.get("commit"), "files": files,
                          "rows": [{"file": f, "kind": k, "callers": c} for f, k, c in rows]}, indent=2))
        return 0
    print("Changed files vs %s (%d):" % (base, len(files)))
    for f, kind, callers in rows:
        print("  %-60s %-6s %s" % (f, kind, ("callers: " + ", ".join(callers)) if callers else ""))
    print("")
    print("Wrote %s" % (out / "diff-scope.md"))
    return 0


def find_callers(target: Path, stem: str, changed: str) -> list:
    rx = re.compile(r"\b" + re.escape(stem) + r"\b")
    hits = []
    scanned = 0
    skip = skip_dirs_for(target)
    for dirpath, dirnames, filenames in os.walk(target):
        dirnames[:] = [d for d in dirnames if d not in skip]
        for n in filenames:
            p = Path(dirpath) / n
            rel = os.path.relpath(p, target).replace("\\", "/")
            if rel == changed or not is_text_file(p):
                continue
            scanned += 1
            if scanned > 6000:
                return hits
            if rx.search(read_text(p, limit=200_000)):
                hits.append(rel)
                if len(hits) >= 5:
                    return hits
    return hits
