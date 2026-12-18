"""audit_lib.review: fingerprints, pre-final spot-check and rejected candidates.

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
# new-finding / render
# ---------------------------------------------------------------------------

def stable_fingerprint(f: dict) -> str:
    """Line-independent identity of a finding: first CWE + first file + normalised snippet (or title).
    Shared by SARIF `partialFingerprints` and `compare`, so an issue keeps its identity across edits above it."""
    cwes = [str(c) for c in (f.get("cwe") or [])]
    rule_id = cwes[0] if cwes else "security-finding"
    first = next((l for l in (f.get("locations") or []) if isinstance(l, dict)), {})
    src = "|".join([rule_id, str(first.get("file", "")), norm_ws(first.get("snippet") or f.get("title", ""))])
    return hashlib.sha256(src.encode("utf-8")).hexdigest()[:32]


def finding_fingerprint(f: dict) -> str:
    """Hash of the parts of a finding a spot-check judges; any change means the check must be redone."""
    keys = ("title", "priority", "status", "locations", "trace", "preconditions", "refutation_attempted",
            "impact", "fix")
    blob = json.dumps({k: f.get(k) for k in keys}, sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()[:16]


def spot_check_sample(findings: list, take_all: bool = False) -> list:
    """All P0/P1, then the next SPOT_CHECK_OTHERS findings by priority (deterministic)."""
    order = {p: i for i, p in enumerate(PRIORITIES)}
    fs = sorted((f for f in findings if isinstance(f, dict) and f.get("id")),
                key=lambda f: (order.get(f.get("priority"), 9), str(f.get("id"))))
    if take_all:
        return [f["id"] for f in fs]
    high = [f["id"] for f in fs if f.get("priority") in ("P0", "P1")]
    rest = [f["id"] for f in fs if f.get("priority") not in ("P0", "P1")][:SPOT_CHECK_OTHERS]
    return high + rest


def check_spot_check(data: dict, findings: list, meta: dict) -> tuple:
    errors, warnings = [], []
    sc = data.get("spot_check")
    if sc is not None and not isinstance(sc, dict):
        return ["spot_check must be an object"], warnings
    sc = sc or {}
    results = sc.get("results") or {}
    if not isinstance(results, dict):
        return ["spot_check.results must be an object"], warnings
    by_id = {f.get("id"): f for f in findings if isinstance(f, dict)}
    for fid, r in results.items():
        if not isinstance(r, dict):
            errors.append("spot_check.results.%s must be an object" % fid)
            continue
        if r.get("result") not in ("pass", "fail"):
            errors.append("spot_check.results.%s.result must be pass or fail" % fid)
        if fid not in by_id:
            warnings.append("spot_check covers %s, which is no longer a finding" % fid)
        elif r.get("result") == "fail":
            warnings.append("%s failed the spot-check (%s): fix the finding, then re-check it" % (
                fid, r.get("note") or "no note"))
        elif r.get("fingerprint") and r["fingerprint"] != finding_fingerprint(by_id[fid]):
            warnings.append("%s changed after its spot-check; run `audit.py spotcheck --record %s` again" % (fid, fid))
    if meta.get("status") != "final" or meta.get("mode") == "triage" or not by_id:
        return errors, warnings
    if not sc:
        warnings.append("meta.status is final but no pre-final spot-check was recorded (audit.py spotcheck)")
        return errors, warnings
    missing = [fid for fid in spot_check_sample(list(by_id.values())) if fid not in results]
    if missing:
        warnings.append("spot-check is incomplete: no result for %s" % ", ".join(missing))
    return errors, warnings


def render_spot_check_md(data: dict, sample: list) -> str:
    by_id = {f.get("id"): f for f in (data.get("findings") or []) if isinstance(f, dict)}
    results = ((data.get("spot_check") or {}).get("results") or {})
    lines = ["# Pre-final semantic spot-check", ""]
    lines.append("A fresh context (the verifier or critic in `DELEGATION.md`, or the same agent re-reading the code as "
                 "someone else's claim) checks what `validate` cannot. Sample: every P0/P1 and the next %d findings "
                 "by priority. Record each result with `audit.py spotcheck <target> --record F-### --result pass|fail "
                 "--note \"...\" --reviewer <role>`." % SPOT_CHECK_OTHERS)
    lines.append("")
    if not sample:
        lines.append("No findings to check.")
        lines.append("")
        return "\n".join(lines)
    for fid in sample:
        f = by_id.get(fid) or {}
        r = results.get(fid) or {}
        mark = {"pass": "x", "fail": "!"}.get(r.get("result"), " ")
        lines.append("## [%s] %s — %s (%s, %s)" % (mark, fid, f.get("title", "?"), f.get("priority", "?"),
                                                f.get("status", "?")))
        lines.append("")
        locs = ", ".join("`%s:%s`" % (l.get("file"), l.get("line", "?"))
                         for l in (f.get("locations") or []) if isinstance(l, dict))
        lines.append("- **Locations**: %s" % (locs or "?"))
        for i, step in enumerate(f.get("trace") or [], 1):
            lines.append("- Trace %d: %s" % (i, step))
        lines.append("- **Refutation attempted**: %s" % (f.get("refutation_attempted") or "—"))
        lines.append("- **Fix**: %s" % (f.get("fix") or "—"))
        lines.append("")
        for key, q in SPOT_CHECK_QUESTIONS:
            lines.append("- [ ] `%s` %s" % (key, q))
        if r:
            lines.append("")
            lines.append("**Result**: %s%s%s" % (r.get("result"), (" — " + r["note"]) if r.get("note") else "",
                                                 (" (%s, %s)" % (r.get("reviewer") or "?", r.get("date") or "?"))))
        lines.append("")
    return "\n".join(lines)


def cmd_spotcheck(args) -> int:
    target = resolve_target(args)
    out = find_report_dir(target, args.out)
    findings_path = out / "findings.json"
    data = load_json(findings_path, None)
    if not isinstance(data, dict):
        print("error: %s not found or invalid; run init first" % findings_path, file=sys.stderr)
        return 2
    findings = [f for f in (data.get("findings") or []) if isinstance(f, dict)]
    by_id = {f.get("id"): f for f in findings}
    sc = data.get("spot_check")
    if not isinstance(sc, dict):
        sc = {}
    results = sc.get("results") if isinstance(sc.get("results"), dict) else {}
    sample = spot_check_sample(findings, take_all=args.all)
    sample += [fid for fid in (sc.get("sample") or []) if fid in by_id and fid not in sample]
    changed = False
    if args.record:
        if args.result not in ("pass", "fail"):
            print("error: --record needs --result pass|fail", file=sys.stderr)
            return 2
        if args.result == "fail" and not (args.note or "").strip():
            print("error: a failed spot-check needs --note (what is wrong)", file=sys.stderr)
            return 2
        for fid in args.record:
            if fid not in by_id:
                print("error: %s is not a finding" % fid, file=sys.stderr)
                return 2
            results[fid] = {"result": args.result, "note": args.note or "", "reviewer": args.reviewer or "",
                            "date": today(), "fingerprint": finding_fingerprint(by_id[fid])}
            if fid not in sample:
                sample.append(fid)
            print("[spotcheck] %s -> %s%s" % (fid, args.result, (" (" + args.note + ")") if args.note else ""),
                  file=sys.stderr if args.json else sys.stdout)
        changed = True
    if changed or sc.get("sample") != sample:
        sc.update({"sample": sample, "results": results, "updated": iso_now()})
        data["spot_check"] = sc
        save_json(findings_path, data)
    write_text(out / SPOT_CHECK_MD, render_spot_check_md(data, sample))
    current = {fid: r for fid, r in results.items() if fid in by_id}
    stale = [fid for fid, r in current.items() if r.get("fingerprint") != finding_fingerprint(by_id[fid])]
    todo = [fid for fid in sample if fid not in current or fid in stale]
    failed = [fid for fid, r in current.items() if r.get("result") == "fail"]
    summary = {"sample": sample, "done": [f for f in sample if f not in todo], "todo": todo, "stale": stale,
               "failed": failed, "checklist": str(out / SPOT_CHECK_MD)}
    if args.json:
        print(json.dumps(summary, indent=2, ensure_ascii=False))
        return 0
    if not args.record:
        print("Sample (%d): %s" % (len(sample), ", ".join(sample) or "none"))
        print("Checklist: %s" % (out / SPOT_CHECK_MD))
    print("spotcheck: %d sampled, %d done, %d to do%s%s" % (
        len(sample), len(summary["done"]), len(todo),
        (", stale: " + ", ".join(stale)) if stale else "", (", FAILED: " + ", ".join(failed)) if failed else ""))
    return 0


def next_rejected_id(rejected: list) -> str:
    nums = [int(m.group(1)) for r in rejected if isinstance(r, dict)
            for m in [re.fullmatch(r"R-(\d+)", str(r.get("id", "")))] if m]
    return "R-%03d" % ((max(nums) + 1) if nums else 1)


def rejected_at(data: dict, file: str, line) -> list:
    """Rejected candidates recorded for the same file and (if given) within 3 lines of `line`."""
    def norm(x):
        x = str(x or "").replace("\\", "/")
        return (x[2:] if x.startswith("./") else x).lower()
    want = norm(file)
    hits = []
    for r in data.get("rejected") or []:
        if not isinstance(r, dict):
            continue
        if norm(r.get("file")) != want:
            continue
        rl = r.get("line")
        if isinstance(line, int) and isinstance(rl, int) and abs(rl - line) > 3:
            continue
        hits.append(r)
    return hits


def check_rejected(data: dict, findings: list, target: Path) -> tuple:
    """Rejected candidates are not findings: their problems are warnings (stale refutation), not evidence errors."""
    errors, warnings = [], []
    rejected = data.get("rejected")
    if rejected is None:
        return errors, warnings
    if not isinstance(rejected, list):
        return ["rejected must be a list"], warnings
    seen = Counter()
    try:
        target_res = target.resolve()
    except OSError:
        target_res = target
    for i, r in enumerate(rejected):
        if not isinstance(r, dict):
            errors.append("rejected[%d]: expected object" % i)
            continue
        rid = r.get("id", "#%d" % i)
        seen[rid] += 1
        if not str(r.get("reason") or "").strip():
            errors.append("%s: rejected candidate without a reason (the refutation is the whole point)" % rid)
        rel = str(r.get("file") or "")
        if not rel:
            continue
        fp = (target / rel)
        try:
            fp_res = fp.resolve()
            inside = fp_res == target_res or target_res in fp_res.parents
        except OSError:
            inside = False
        if not inside:
            errors.append("%s: file %r is outside the target" % (rid, rel))
            continue
        if not fp.is_file():
            warnings.append("%s: %s no longer exists; drop the entry or re-check the refutation" % (rid, rel))
            continue
        if r.get("snippet"):
            ok, found = snippet_anchor(fp, r.get("line"), r["snippet"])
            if not ok:
                warnings.append("%s: code at %s:%s changed since it was refuted%s; re-check the refutation" % (
                    rid, rel, r.get("line"), (" (snippet now at line %d)" % found) if found else ""))
    for rid, n in seen.items():
        if n > 1:
            errors.append("duplicate rejected id %s (%d times)" % (rid, n))
    for f in findings:
        if not isinstance(f, dict):
            continue
        for loc in f.get("locations") or []:
            if not isinstance(loc, dict):
                continue
            for r in rejected_at(data, loc.get("file"), loc.get("line")):
                if r.get("id") not in str(f.get("refutation_attempted") or ""):
                    warnings.append("%s and rejected %s cite the same location %s:%s; explain in "
                                    "refutation_attempted why %s no longer holds, or drop one" % (
                                        f.get("id"), r.get("id"), loc.get("file"), loc.get("line"), r.get("id")))
    return errors, warnings


def cmd_reject(args) -> int:
    target = resolve_target(args)
    out = find_report_dir(target, args.out)
    findings_path = out / "findings.json"
    data = load_json(findings_path, None)
    if not isinstance(data, dict):
        print("error: %s not found or invalid; run init first" % findings_path, file=sys.stderr)
        return 2
    target = resolve_report_target(out, data, target)
    rejected = data.get("rejected")
    if rejected is None:
        rejected = data["rejected"] = []
    if not isinstance(rejected, list):
        print("error: findings.json 'rejected' must be a list", file=sys.stderr)
        return 2
    if args.list or not args.file:
        if args.json:
            print(json.dumps(rejected, indent=2, ensure_ascii=False))
            return 0
        if not args.list:
            print("error: give --file, --candidate and --reason to record a refuted candidate (or --list)",
                  file=sys.stderr)
            return 2
        for r in rejected:
            if isinstance(r, dict):
                print("%s  %s:%s  %s  [%s]\n        reason: %s" % (
                    r.get("id"), r.get("file"), r.get("line", "?"), r.get("candidate"), r.get("rule") or "-",
                    r.get("reason")))
        print("rejected: %d candidate(s)" % len(rejected))
        return 0
    if not (args.candidate or "").strip() or not (args.reason or "").strip():
        print("error: --candidate and --reason are required", file=sys.stderr)
        return 2
    fp = target / args.file
    try:
        target_res = target.resolve()
        fp_res = fp.resolve()
        inside = fp_res == target_res or target_res in fp_res.parents
    except OSError:
        inside = False
    if not inside:
        print("error: %s is outside the target" % args.file, file=sys.stderr)
        return 2
    if not fp.is_file():
        print("error: %s does not exist in the target" % args.file, file=sys.stderr)
        return 2
    if args.line is not None:
        n = count_lines(fp)
        if n >= 0 and not 1 <= args.line <= n:
            print("error: %s has %d lines; --line %d is out of range" % (args.file, n, args.line), file=sys.stderr)
            return 2
    for r in rejected_at(data, args.file, args.line):
        if (r.get("rule") or "") == (args.rule or "") and str(r.get("candidate", "")).lower() == args.candidate.lower():
            print("%s already records this candidate; nothing added" % r.get("id"))
            return 0
    entry = {"id": next_rejected_id(rejected), "candidate": args.candidate, "file": args.file}
    if args.line is not None:
        entry["line"] = args.line
        snip = source_line(fp, args.line)
        if snip:
            entry["snippet"] = redact_matches(snip.strip())[:200]
    if args.rule:
        entry["rule"] = args.rule
    if args.cwe:
        entry["cwe"] = args.cwe
    entry["reason"] = args.reason
    entry["reviewer"] = args.reviewer or ""
    entry["date"] = today()
    rejected.append(entry)
    save_json(findings_path, data)
    print("%s recorded as refuted (%s:%s). It stays in findings.json so a resumed audit does not re-raise it."
          % (entry["id"], entry["file"], entry.get("line", "?")))
    return 0
