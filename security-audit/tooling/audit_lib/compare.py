"""audit_lib.compare: cross-audit baseline comparison.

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
# compare: cross-audit baseline (NEW / PERSISTENT / REGRESSED / FIXED / MISSING / REFUTED)
# ---------------------------------------------------------------------------

COMPARE_CLASSES = ["NEW", "REGRESSED", "PERSISTENT", "MISSING", "FIXED", "REFUTED"]
COMPARE_HELP = {
    "NEW": "not in the baseline",
    "REGRESSED": "reported in an earlier audit, absent from the baseline, reported again now",
    "PERSISTENT": "in the baseline and still reported",
    "MISSING": "in the baseline, not re-reported, but the cited code is unchanged: re-record it or refute it",
    "FIXED": "in the baseline, not re-reported, and the cited code is gone or changed",
    "REFUTED": "in the baseline, now disproved by a rejected[] entry at the same location",
}


def finding_snapshot(f: dict) -> dict:
    """The compact, line-independent record of a finding that `compare` keeps from the baseline."""
    first = next((l for l in (f.get("locations") or []) if isinstance(l, dict)), {})
    snap = {"id": f.get("id"), "fingerprint": stable_fingerprint(f), "title": f.get("title", ""),
            "priority": f.get("priority"), "status": f.get("status"),
            "cwe": [str(c) for c in (f.get("cwe") or [])], "file": first.get("file", "")}
    if isinstance(first.get("line"), int) and not isinstance(first.get("line"), bool):
        snap["line"] = first["line"]
    if first.get("snippet"):
        snap["snippet"] = str(first["snippet"])[:400]
    return snap


def loose_key(item: dict) -> str:
    """Fallback identity when the cited snippet was edited: first CWE + file + normalised title."""
    cwe = (item.get("cwe") or ["security-finding"])[0]
    return "|".join([cwe, str(item.get("file", "")).replace("\\", "/").lower(), norm_ws(item.get("title", "")).lower()])


def match_items(current: list, previous: list) -> tuple:
    """One-to-one matching, fingerprint first, then loose key. Returns ({cur_idx: (prev_idx, how)}, unmatched_prev)."""
    taken, pairs = set(), {}
    for how, key in (("fingerprint", lambda x: x.get("fingerprint")), ("title", loose_key)):
        index = {}
        for j, p in enumerate(previous):
            if j not in taken:
                index.setdefault(key(p), []).append(j)
        for i, c in enumerate(current):
            if i in pairs:
                continue
            for j in index.get(key(c), []):
                if j not in taken:
                    taken.add(j)
                    pairs[i] = (j, how)
                    break
    return pairs, [j for j in range(len(previous)) if j not in taken]


def baseline_code_state(item: dict, target: Path) -> str:
    """'gone' (file removed), 'changed' (snippet no longer anywhere in the file), 'present' or 'unknown'."""
    rel = str(item.get("file") or "")
    if not rel:
        return "unknown"
    fp = target / rel
    try:
        target_res = target.resolve()
        fp_res = fp.resolve()
        if not (fp_res == target_res or target_res in fp_res.parents):
            return "unknown"
    except OSError:
        return "unknown"
    if not fp.is_file():
        return "gone"
    if not item.get("snippet"):
        return "unknown"
    ok, found = snippet_anchor(fp, item.get("line"), item["snippet"])
    return "present" if (ok or found) else "changed"


def compare_findings(data: dict, target: Path):
    """Classify the current findings against data['baseline'] (written by `audit.py compare`).

    Recomputed on every render/status/summary, so the result never goes stale as findings are added.
    """
    base = data.get("baseline")
    if not isinstance(base, dict) or not isinstance(base.get("findings"), list):
        return None
    current = [finding_snapshot(f) for f in (data.get("findings") or []) if isinstance(f, dict)]
    previous = [b for b in base["findings"] if isinstance(b, dict)]
    history = [h for h in (base.get("history") or []) if isinstance(h, dict)]
    pairs, unmatched_prev = match_items(current, previous)
    rest = [i for i in range(len(current)) if i not in pairs]
    reg_pairs, _ = match_items([current[i] for i in rest], history)
    items = []
    for i, c in enumerate(current):
        row = {"class": "NEW", "id": c["id"], "title": c["title"], "priority": c["priority"], "file": c["file"],
               "line": c.get("line"), "fingerprint": c["fingerprint"]}
        if i in pairs:
            j, how = pairs[i]
            row.update({"class": "PERSISTENT", "baseline_id": previous[j].get("id"), "matched_by": how,
                        "baseline_priority": previous[j].get("priority")})
        elif rest.index(i) in reg_pairs:
            j, how = reg_pairs[rest.index(i)]
            row.update({"class": "REGRESSED", "baseline_id": history[j].get("id"), "matched_by": how,
                        "last_seen": history[j].get("audit_date", "")})
        items.append(row)
    for j in unmatched_prev:
        p = previous[j]
        row = {"id": None, "baseline_id": p.get("id"), "title": p.get("title", ""), "priority": p.get("priority"),
               "file": p.get("file", ""), "line": p.get("line"), "fingerprint": p.get("fingerprint")}
        refuted = rejected_at(data, p.get("file"), p.get("line")) if p.get("file") else []
        state = baseline_code_state(p, target)
        if refuted:
            row.update({"class": "REFUTED", "rejected_id": refuted[0].get("id")})
        elif state in ("gone", "changed"):
            row.update({"class": "FIXED", "evidence": "file removed" if state == "gone" else "cited code changed"})
        else:
            row.update({"class": "MISSING", "evidence": "cited code unchanged" if state == "present"
                        else "no snippet to verify the code"})
        items.append(row)
    order = {c: n for n, c in enumerate(COMPARE_CLASSES)}
    prio = {p: n for n, p in enumerate(PRIORITIES)}
    items.sort(key=lambda r: (order[r["class"]], prio.get(r.get("priority"), 9), str(r.get("id") or r.get("baseline_id"))))
    counts = OrderedDict((c, sum(1 for r in items if r["class"] == c)) for c in COMPARE_CLASSES)
    reopened = [r for r in (base.get("reopened") or []) if isinstance(r, dict) and not reopened_resolved(data, r)]
    return {"baseline": {k: base.get(k) for k in ("source", "project", "date", "commit", "compared", "sha256")},
            "counts": counts, "items": items,
            "carried_over": len(base.get("carried_over") or []), "reopened": reopened}


def reopened_resolved(data: dict, r: dict) -> bool:
    """A re-opened refutation is settled once the auditor records a new rejection or a finding at that spot."""
    if rejected_at(data, r.get("file"), r.get("line")):   # re-opened entries are never carried, so any hit is new
        return True
    for f in data.get("findings") or []:
        for loc in (f.get("locations") or []) if isinstance(f, dict) else []:
            if not isinstance(loc, dict) or str(loc.get("file", "")).replace("\\", "/").lower() != \
                    str(r.get("file", "")).replace("\\", "/").lower():
                continue
            if not isinstance(r.get("line"), int) or not isinstance(loc.get("line"), int) or \
                    abs(loc["line"] - r["line"]) <= 3:
                return True
    return False


def carry_over_rejected(data: dict, baseline: dict, target: Path) -> tuple:
    """Import baseline refutations whose anchored code has not drifted; re-open the rest. Returns (carried, reopened)."""
    rejected = data.setdefault("rejected", [])
    carried, reopened = [], []
    for r in baseline.get("rejected") or []:
        if not isinstance(r, dict) or not r.get("file") or not str(r.get("reason") or "").strip():
            continue
        base_ref = {"baseline_id": r.get("id"), "candidate": r.get("candidate", ""), "file": r["file"],
                    "line": r.get("line"), "rule": r.get("rule", ""), "reason": r.get("reason", "")}
        state = baseline_code_state(r, target)
        if state == "gone":
            continue  # the code it was about no longer exists: nothing to carry or re-check
        if state != "present":
            base_ref["why"] = ("code changed since it was refuted" if state == "changed"
                               else "no snippet was recorded, so drift cannot be ruled out")
            reopened.append(base_ref)
            continue
        line = r.get("line")
        fp = target / r["file"]
        ok, found = snippet_anchor(fp, line, r["snippet"])
        if not ok and found:
            line = found
        dup = [x for x in rejected_at(data, r["file"], line) if
               (x.get("rule") or "") == (r.get("rule") or "") and
               str(x.get("candidate", "")).lower() == str(r.get("candidate", "")).lower()]
        if dup:
            continue
        entry = {"id": next_rejected_id(rejected), "candidate": r.get("candidate") or "refuted candidate",
                 "file": r["file"]}
        if isinstance(line, int):
            entry["line"] = line
        entry["snippet"] = r["snippet"]
        for k in ("rule", "cwe"):
            if r.get(k):
                entry[k] = r[k]
        entry["reason"] = r["reason"]
        entry["reviewer"] = r.get("reviewer", "")
        entry["date"] = r.get("date", "")
        entry["carried_from"] = "%s (%s)" % (r.get("id"), baseline.get("meta", {}).get("date") or "baseline")
        entry["carried"] = today()
        rejected.append(entry)
        carried.append({"id": entry["id"], "baseline_id": r.get("id"), "file": r["file"], "line": entry.get("line")})
    return carried, reopened


def resolve_baseline_path(value: str) -> Path:
    p = Path(value).expanduser()
    if p.is_dir():
        p = p / "findings.json"
    return p


def cmd_compare(args) -> int:
    target = resolve_target(args)
    out = find_report_dir(target, args.out)
    findings_path = out / "findings.json"
    data = load_json(findings_path, None)
    if not isinstance(data, dict):
        print("error: %s not found or invalid; run init first" % findings_path, file=sys.stderr)
        return 2
    target = resolve_report_target(out, data, target)
    if args.baseline:
        base_path = resolve_baseline_path(args.baseline)
        try:
            if base_path.resolve() == findings_path.resolve():
                print("error: the baseline is this audit's own findings.json; give the previous audit's file",
                      file=sys.stderr)
                return 2
        except OSError:
            pass
        baseline = load_json(base_path, None)
        if not isinstance(baseline, dict) or not isinstance(baseline.get("findings"), list):
            print("error: %s is not a findings.json with a findings list" % base_path, file=sys.stderr)
            return 2
        base_findings = [finding_snapshot(f) for f in baseline["findings"] if isinstance(f, dict)]
        bmeta = baseline.get("meta") or {}
        # Everything reported in audits before the baseline but absent from it: a reappearance is a regression.
        earlier = []
        prior = baseline.get("baseline") if isinstance(baseline.get("baseline"), dict) else {}
        for it in (prior.get("findings") or []) + (prior.get("history") or []):
            if isinstance(it, dict):
                it = dict(it)
                it.setdefault("audit_date", prior.get("date") or "")
                earlier.append(it)
        _, gone = match_items(base_findings, earlier)
        history, seen = [], set()
        for j in gone:
            if earlier[j].get("fingerprint") not in seen:
                seen.add(earlier[j].get("fingerprint"))
                history.append(earlier[j])
        old = data.get("baseline") if isinstance(data.get("baseline"), dict) else {}
        digest = hashlib.sha256(base_path.read_bytes()).hexdigest()
        data["baseline"] = {
            "source": str(base_path), "sha256": digest, "project": bmeta.get("project", ""),
            "date": bmeta.get("date", ""), "commit": bmeta.get("commit", ""), "compared": today(),
            "findings": base_findings, "history": history,
            "carried_over": old.get("carried_over", []) if old.get("sha256") == digest else [],
            "reopened": old.get("reopened", []) if old.get("sha256") == digest else [],
        }
        if args.carry_over:
            carried, reopened = carry_over_rejected(data, baseline, target)
            data["baseline"]["carried_over"] = data["baseline"]["carried_over"] + carried
            data["baseline"]["reopened"] = reopened
        save_json(findings_path, data)
    elif not isinstance(data.get("baseline"), dict):
        print("error: no baseline recorded yet; run compare --baseline <previous findings.json or report dir>",
              file=sys.stderr)
        return 2
    elif args.carry_over:
        print("error: --carry-over needs --baseline (the previous findings.json holds the refutations)", file=sys.stderr)
        return 2
    result = compare_findings(data, target)
    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return 0
    b = result["baseline"]
    print("Baseline: %s (%s, commit %s)" % (b.get("source"), b.get("date") or "?", b.get("commit") or "?"))
    print("  " + "  ".join("%s:%d" % (c, n) for c, n in result["counts"].items()))
    for row in result["items"]:
        ref = row.get("id") or "-"
        if row.get("baseline_id"):
            ref += " (was %s)" % row["baseline_id"]
        extra = row.get("evidence") or (("matched by " + row["matched_by"]) if row.get("matched_by") == "title" else "")
        print("  %-10s %-22s %-4s %s  %s:%s%s" % (row["class"], ref, row.get("priority") or "", row["title"][:70],
                                                 row.get("file") or "?", row.get("line") or "?",
                                                 ("  [" + extra + "]") if extra else ""))
    if args.baseline and args.carry_over:
        print("Carried over %d refutation(s) whose code is unchanged; re-opened %d for re-checking." % (
            len(data["baseline"]["carried_over"]), len(data["baseline"]["reopened"])))
    for r in result["reopened"]:
        print("  RE-OPEN   %s  %s:%s  %s  (%s)" % (r.get("baseline_id"), r.get("file"), r.get("line") or "?",
                                                 r.get("candidate"), r.get("why")))
    if result["counts"]["MISSING"]:
        print("MISSING findings still have their code in place: re-record them with new-finding, "
              "or refute them with reject, before the report is final.")
    print("Rendered into REPORT.md and summary.json on the next render/finish.")
    return 0
