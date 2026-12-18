"""audit_lib.patch: fix patches: parse, check, attach, overlap detection.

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
# fix patches: patches/F-###.patch, checked to apply cleanly against the audited tree
# ---------------------------------------------------------------------------

PATCHES_DIR = "patches"
PATCH_MAX_BYTES = 256_000
PATCH_INLINE_LINES = 300
HUNK_HEADER = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


def _patch_path(raw: str):
    """Header path -> repo-relative POSIX path; None for /dev/null; raises ValueError for unsafe paths."""
    p = raw.split("\t", 1)[0].strip()
    if p == "/dev/null":
        return None
    if p.startswith('"') and p.endswith('"'):
        p = p[1:-1]
    if p.startswith(("a/", "b/")):
        p = p[2:]
    p = p.replace("\\", "/")
    if not p or p.startswith("/") or re.match(r"^[A-Za-z]:", p) or ".." in p.split("/"):
        raise ValueError("unsafe path in patch header: %r" % raw.strip())
    return p


def parse_unified_diff(text: str) -> list:
    """[{old, new, hunks: [{old_start, old_len, new_start, new_len, lines: [(op, text)]}]}]. Raises ValueError."""
    files, cur, hunk = [], None, None
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        line = lines[i]
        if hunk is None and line.startswith("--- ") and i + 1 < len(lines) and lines[i + 1].startswith("+++ "):
            cur = {"old": _patch_path(line[4:]), "new": _patch_path(lines[i + 1][4:]), "hunks": []}
            if cur["old"] is None and cur["new"] is None:
                raise ValueError("file header with /dev/null on both sides")
            files.append(cur)
            hunk = None
            i += 2
            continue
        m = HUNK_HEADER.match(line)
        if m and hunk is None:
            if cur is None:
                raise ValueError("hunk before any ---/+++ file header (line %d)" % (i + 1))
            hunk = {"old_start": int(m.group(1)), "old_len": int(m.group(2) if m.group(2) is not None else 1),
                    "new_start": int(m.group(3)), "new_len": int(m.group(4) if m.group(4) is not None else 1),
                    "lines": []}
            hunk["_old"], hunk["_new"] = hunk["old_len"], hunk["new_len"]
            cur["hunks"].append(hunk)
            if hunk["_old"] == 0 and hunk["_new"] == 0:
                raise ValueError("empty hunk at line %d" % (i + 1))
            i += 1
            continue
        if hunk is not None:
            # Inside a hunk, consume exactly the line counts its header announced; anything after is trailer
            # text (git signatures, commit messages) and is ignored.
            if line.startswith("\\"):
                i += 1
                continue  # "\ No newline at end of file"
            op, body = (line[:1], line[1:]) if line else (" ", "")
            if op not in (" ", "-", "+"):
                raise ValueError("line %d inside a hunk does not start with ' ', '-' or '+': %r" % (i + 1, line[:60]))
            if op in (" ", "-"):
                hunk["_old"] -= 1
            if op in (" ", "+"):
                hunk["_new"] -= 1
            if hunk["_old"] < 0 or hunk["_new"] < 0:
                raise ValueError("%s: hunk @@ -%d,%d +%d,%d @@ has more lines than its header (corrupt or "
                                 "hand-edited diff)" % (cur["new"] or cur["old"], hunk["old_start"], hunk["old_len"],
                                                        hunk["new_start"], hunk["new_len"]))
            hunk["lines"].append((op, body))
            if hunk["_old"] == 0 and hunk["_new"] == 0:
                hunk = None
        i += 1
    if hunk is not None:
        raise ValueError("%s: last hunk is truncated (fewer lines than its header)" % (cur["new"] or cur["old"]))
    if not files:
        raise ValueError("no ---/+++ file headers found; give a unified diff (git diff / diff -u)")
    for f in files:
        if not f["hunks"]:
            raise ValueError("%s: file header without hunks" % (f["new"] or f["old"]))
        for h in f["hunks"]:
            h.pop("_old", None)
            h.pop("_new", None)
    return files


def check_patch(text: str, target: Path) -> dict:
    """Would this diff apply cleanly to the audited tree? Exact context match; offsets allowed, no fuzz.

    Pure stdlib (no git/patch binary); nothing in the target is modified.
    """
    res = {"ok": False, "files": [], "hunks": 0, "offsets": 0, "errors": [], "spans": {}}
    if len(text.encode("utf-8", "replace")) > PATCH_MAX_BYTES:
        res["errors"].append("patch is larger than %d bytes; attach a minimal fix" % PATCH_MAX_BYTES)
        return res
    try:
        files = parse_unified_diff(text)
    except ValueError as e:
        res["errors"].append(str(e))
        return res
    try:
        root = target.resolve()
    except OSError:
        root = target
    for f in files:
        rel = f["new"] or f["old"]
        res["files"].append(rel)
        fp = (root / (f["old"] or f["new"])).resolve()
        if not (fp == root or root in fp.parents):
            res["errors"].append("%s is outside the target" % rel)
            continue
        if f["old"] is None:   # new file
            if fp.exists():
                res["errors"].append("%s: patch creates it, but it already exists" % rel)
            res["hunks"] += len(f["hunks"])
            res["spans"].setdefault(coverage_key(rel), []).append([0, 0])  # [first line, line count]; 0 = creates
            continue
        if not fp.is_file():
            res["errors"].append("%s: file does not exist in the target" % f["old"])
            continue
        src = [ln.rstrip("\r") for ln in read_text(fp).split("\n")]
        if src and src[-1] == "":
            src.pop()
        cursor, drift = 0, 0
        for h in f["hunks"]:
            res["hunks"] += 1
            old = [body.rstrip("\r") for op, body in h["lines"] if op in (" ", "-")]
            # old_start counts lines of the original file; only an observed offset shifts later hunks.
            want = (h["old_start"] - 1 if old else h["old_start"]) + drift
            want = min(max(0, want), len(src))
            positions = [p for p in range(cursor, len(src) - len(old) + 1) if src[p:p + len(old)] == old]
            if not positions:
                ctx = next((b for op, b in h["lines"] if op in (" ", "-") and b.strip()), "")
                res["errors"].append("%s: hunk @@ -%d,%d @@ does not match the audited code%s (stale or "
                                     "hallucinated diff)" % (rel, h["old_start"], h["old_len"],
                                                             (" near %r" % ctx.strip()[:60]) if ctx else ""))
                break
            pos = min(positions, key=lambda p: (abs(p - want), p))
            if pos != want:
                res["offsets"] += 1
                drift += pos - want
            cursor = pos + len(old)
            # the audited lines this hunk reads or rewrites (context included): [first line, line count]
            res["spans"].setdefault(coverage_key(f["old"]), []).append([pos + 1, len(old)])
        if f["new"] is None and not res["errors"]:
            total = sum(h["old_len"] for h in f["hunks"])
            if total != len(src):
                res["errors"].append("%s: patch deletes the file but does not cover its whole content" % rel)
    for label, rx in SECRET_PATTERNS:
        m = rx.search(text)
        if m and not SECRET_PLACEHOLDER.search(m.group(0)):
            res["errors"].append("patch contains an unredacted %s; never ship secrets in the report (describe "
                                 "the removal in `fix` instead of attaching it as a diff)" % label)
            break
    res["ok"] = not res["errors"]
    return res


def finding_patch_path(f: dict, out: Path):
    """The patch attached to a finding: its `patch` field, else patches/<id>.patch if present."""
    rel = f.get("patch")
    if rel:
        p = (out / str(rel)).resolve()
        try:
            if out.resolve() not in p.parents:
                return None
        except OSError:
            return None
        return p
    if f.get("id"):
        p = out / PATCHES_DIR / ("%s.patch" % f["id"])
        if p.is_file():
            return p.resolve()
    return None


def check_finding_patch(f: dict, out: Path, target: Path):
    """None if no patch; else check_patch() plus whether it touches a cited file."""
    p = finding_patch_path(f, out)
    if p is None:
        if f.get("patch"):
            return {"ok": False, "path": str(f["patch"]), "errors": ["patch path must be inside the report dir"],
                    "files": [], "hunks": 0, "offsets": 0, "touches_location": False}
        return None
    rel = p.relative_to(out.resolve()).as_posix() if out.resolve() in p.parents else str(p)
    if not p.is_file():
        return {"ok": False, "path": rel, "errors": ["%s is missing" % rel], "files": [], "hunks": 0,
                "offsets": 0, "touches_location": False}
    res = check_patch(read_text(p, limit=PATCH_MAX_BYTES + 1), target)
    res["touches_location"] = patch_touches_location(f, res["files"])
    res["path"] = rel
    return res


def attach_patch(data: dict, f: dict, src: Path, out: Path, target: Path) -> tuple:
    """Copy a diff to patches/<id>.patch after checking it. Returns (ok, message)."""
    try:
        text = src.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as e:
        return False, "cannot read %s: %s" % (src, e)
    res = check_patch(text, target)
    if not res["ok"]:
        return False, "patch for %s rejected:\n  - %s" % (f.get("id"), "\n  - ".join(res["errors"]))
    (out / PATCHES_DIR).mkdir(parents=True, exist_ok=True)
    protect_dir(out / PATCHES_DIR)
    rel = "%s/%s.patch" % (PATCHES_DIR, f["id"])
    write_text(out / rel, text if text.endswith("\n") else text + "\n")
    f["patch"] = rel
    msg = "%s: %s applies cleanly (%d hunk(s) in %s%s)" % (
        f["id"], rel, res["hunks"], ", ".join(res["files"]),
        ("; %d hunk(s) at an offset" % res["offsets"]) if res["offsets"] else "")
    if not patch_touches_location(f, res["files"]):
        msg += "\nnote: the patch does not touch any file the finding cites; check it fixes this finding"
    others = [(x.get("id"), check_finding_patch(x, out, target)) for x in data.get("findings") or []
              if isinstance(x, dict) and x is not f and x.get("id") != f.get("id")]
    for c in patch_conflicts([(f["id"], res)] + others):
        if c[0] == f["id"]:
            msg += "\nwarning: " + describe_patch_conflict(c)
    return True, msg


def patch_touches_location(f: dict, files) -> bool:
    cited = {coverage_key(l.get("file")) for l in (f.get("locations") or []) if isinstance(l, dict)}
    return any(coverage_key(x) in cited for x in files)


def check_patches(data: dict, findings: list, target: Path, out: Path) -> tuple:
    """Evidence gate for fix patches: a stale or hallucinated diff is an error, like a stale snippet."""
    errors, warnings = [], []
    ids = set()
    checked = []
    for f in findings:
        if not isinstance(f, dict):
            continue
        ids.add(str(f.get("id")))
        res = check_finding_patch(f, out, target)
        if res is None:
            continue
        fid = f.get("id")
        for e in res["errors"]:
            errors.append("%s: patch %s: %s" % (fid, res.get("path"), e))
        if res["ok"] and not res["touches_location"]:
            warnings.append("%s: patch %s does not touch any file the finding cites" % (fid, res.get("path")))
        checked.append((fid, res))
    for c in patch_conflicts(checked):
        warnings.append(describe_patch_conflict(c))
    pdir = out / PATCHES_DIR
    if pdir.is_dir():
        for p in sorted(pdir.glob("*.patch")):
            if p.stem not in ids:
                warnings.append("%s/%s has no matching finding; delete it or attach it with `audit.py patch`"
                                % (PATCHES_DIR, p.name))
    return errors, warnings


def _spans_overlap(a, b) -> bool:
    """Do two [first line, count] hunk spans touch the same audited lines? A pure insertion (count 0) conflicts
    with a hunk that contains its insertion point; [0, 0] (file creation) conflicts with any other creation."""
    (s1, n1), (s2, n2) = a, b
    if s1 == 0 or s2 == 0:
        return s1 == s2 == 0
    e1, e2 = s1 + n1, s2 + n2
    if n1 == 0 or n2 == 0:
        return s1 <= e2 and s2 <= e1
    return s1 < e2 and s2 < e1


def patch_conflicts(results) -> list:
    """[(id_a, id_b, file, line)] for patches of different findings whose hunks overlap in the same file:
    each applies on its own, but not both one after the other."""
    out, seen = [], set()
    rows = [(fid, res) for fid, res in results if res and res.get("ok")]
    for i, (fa, ra) in enumerate(rows):
        for fb, rb in rows[i + 1:]:
            for path, spans in sorted((ra.get("spans") or {}).items()):
                other = (rb.get("spans") or {}).get(path) or []
                hit = next((sa for sa in spans for sb in other if _spans_overlap(sa, sb)), None)
                if hit is not None and (fa, fb, path) not in seen:
                    seen.add((fa, fb, path))
                    out.append((fa, fb, path, hit[0]))
    return out


def describe_patch_conflict(c) -> str:
    fa, fb, path, line = c
    where = "both create it" if line == 0 else "near line %d" % line
    return ("%s and %s: their patches overlap in %s (%s); they will not both apply. Merge them into one "
            "patch, or check whether the two findings share a root cause" % (fa, fb, path, where))


def patch_summary(data: dict, out: Path, target: Path) -> dict:
    rows = []
    for f in data.get("findings") or []:
        if isinstance(f, dict):
            res = check_finding_patch(f, out, target)
            if res is not None:
                rows.append((f.get("id"), res["ok"]))
    return {"attached": len(rows), "apply_cleanly": sum(1 for _, ok in rows if ok),
            "failing": [fid for fid, ok in rows if not ok]}


def cmd_patch(args) -> int:
    target = resolve_target(args)
    out = find_report_dir(target, args.out)
    findings_path = out / "findings.json"
    data = load_json(findings_path, None)
    if not isinstance(data, dict):
        print("error: %s not found or invalid; run init first" % findings_path, file=sys.stderr)
        return 2
    target = resolve_report_target(out, data, target)
    findings = [f for f in (data.get("findings") or []) if isinstance(f, dict)]
    if args.finding and args.file:
        f = next((x for x in findings if x.get("id") == args.finding), None)
        if f is None:
            print("error: no finding %s" % args.finding, file=sys.stderr)
            return 2
        ok, msg = attach_patch(data, f, Path(args.file), out, target)
        if not ok:
            print("error: " + msg, file=sys.stderr)
            return 2
        save_json(findings_path, data)
        write_text(out / "findings" / (f["id"] + ".md"), render_finding_md(f, check_finding_patch(f, out, target), out))
        print(msg)
        return 0
    if args.finding or args.file:
        print("error: give both --finding F-### and --file <diff>, or neither to check every attached patch",
              file=sys.stderr)
        return 2
    rows = []
    for f in findings:
        res = check_finding_patch(f, out, target)
        if res is not None:
            rows.append(dict(res, id=f.get("id")))
    conflicts = patch_conflicts([(r["id"], r) for r in rows])
    for r in rows:
        r["conflicts_with"] = sorted({b if a == r["id"] else a for a, b, _p, _l in conflicts if r["id"] in (a, b)})
    if args.json:
        print(json.dumps(rows, indent=2, ensure_ascii=False))
    else:
        for r in rows:
            print("%-6s %-26s %s" % (r["id"], r.get("path"), "applies cleanly (%d hunk(s))" % r["hunks"]
                                     if r["ok"] else "DOES NOT APPLY: " + "; ".join(r["errors"])))
        for c in conflicts:
            print("warning: " + describe_patch_conflict(c))
        print("%d patch(es), %d apply cleanly%s" % (len(rows), sum(1 for r in rows if r["ok"]),
                                                   (", %d overlapping pair(s)" % len(conflicts)) if conflicts else ""))
    return 0 if all(r["ok"] for r in rows) else 1
