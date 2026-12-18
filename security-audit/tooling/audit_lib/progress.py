"""audit_lib.progress: the coverage and status commands (ledger edits, resume point).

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

def cmd_coverage(args) -> int:
    target = resolve_target(args)
    out = find_report_dir(target, args.out)
    cov = load_coverage(out)
    if cov is None:
        inv = load_json(out / "inventory.json", None)
        if not isinstance(inv, dict):
            print("error: %s has no coverage.json or inventory.json; run init first" % out, file=sys.stderr)
            return 2
        legacy = (out / "coverage.md").is_file()
        cov = seed_coverage(out, inv)
        save_coverage(out, cov)
        print("[coverage] created %s from inventory.json%s" % (
            COVERAGE_JSON, " and the existing coverage.md" if legacy else ""), file=sys.stderr)
    elif import_coverage_md_edits(out, cov):
        print("[coverage] imported newer hand edits from coverage.md", file=sys.stderr)
    if args.set:
        status = normalize_coverage_status(args.status) if args.status else ""
        if args.status and not status:
            print("error: --status must be one of %s" % ", ".join(COVERAGE_STATUSES), file=sys.stderr)
            return 2
        index = {coverage_key(c.get("path")): c for c in cov.get("components") or [] if isinstance(c, dict)}
        if status in COVERAGE_NEEDS_REASON and not (args.reason or "").strip():
            if any(not str((index.get(coverage_key(p)) or {}).get("reason") or "").strip() for p in args.set):
                print("error: status %s needs --reason (why it was not reviewed / is out of scope)" % status,
                      file=sys.stderr)
                return 2
        for path in args.set:
            row = index.get(coverage_key(path))
            if row is None:
                if not status:
                    print("error: %r is not in the ledger; give --status to add it" % path, file=sys.stderr)
                    return 2
                clean = str(path).strip().strip("`").replace("\\", "/")
                row = coverage_component(clean, "manual", "-", risk_rank(clean), "added by the auditor")
                cov.setdefault("components", []).append(row)
                index[coverage_key(path)] = row
                print("[coverage] added %s" % clean, file=sys.stderr)
            if status:
                row["status"] = status
            for field, value in (("reason", args.reason), ("reviewer", args.reviewer), ("pass", args.pass_),
                                 ("notes", args.notes)):
                if value is not None:
                    row[field] = value
            row["updated"] = iso_now()
            print("[coverage] %s -> %s%s" % (row["path"], coverage_status_label(row["status"]),
                                             (" (" + row["reason"] + ")") if row.get("reason") else ""),
                  file=sys.stderr)
    save_coverage(out, cov)
    sync_coverage_md(out)
    errors, warnings = coverage_problems(cov)
    if args.json:
        print(json.dumps({"coverage": cov, "counts": coverage_counts(out), "errors": errors, "warnings": warnings},
                         indent=2, ensure_ascii=False))
        return 1 if errors else 0
    if not args.set:
        print("%-44s %-9s %-13s %-12s %s" % ("COMPONENT", "RISK", "STATUS", "REVIEWER", "REASON / NOTES"))
        for c in cov.get("components") or []:
            if not isinstance(c, dict):
                continue
            print("%-44s %-9s %-13s %-12s %s" % (
                str(c.get("path"))[:44], c.get("risk", "?"), coverage_status_label(c.get("status")) or "MISSING",
                (str(c.get("reviewer") or "-") + ("/" + c["pass"] if c.get("pass") else ""))[:12],
                c.get("reason") or c.get("notes") or ""))
    cc = coverage_counts(out)
    print("coverage: %d component(s): %d full, %d skimmed, %d not reviewed, %d out of scope, "
          "%d gap(s) without a reason" % (cc["components"], cc["full"], cc["skimmed"], cc["not_reviewed"],
                                           cc["out_of_scope"], cc["unexplained"]))
    for w in warnings:
        print("WARN:  " + w)
    for e in errors:
        print("ERROR: " + e)
    return 1 if errors else 0


def cmd_status(args) -> int:
    target = resolve_target(args)
    out = find_report_dir(target, args.out)
    state = load_state(out)
    data = load_json(out / "findings.json", None)
    inv = load_json(out / "inventory.json", {}) or {}
    scan = load_json(out / "raw" / "_scan.json", {}) or {}
    consent = load_json(out / "raw" / "_consent.json", {}) or {}
    db = load_json(out / "db-audit.json", {}) or {}
    learning = load_learning(out)
    if data is None:
        result = {"initialised": False, "out": str(out), "next": "audit.py init %s --mode standard" % target}
        if args.json:
            print(json.dumps(result, indent=2))
        else:
            print("Not initialised: %s" % out)
            print("Next: python3 %s init %s --mode standard" % (AUDIT_PY.as_posix(), target))
        return 0
    if not isinstance(data, dict):
        print("error: %s/findings.json must contain a JSON object" % out, file=sys.stderr)
        return 2
    target = resolve_report_target(out, data, target)
    val = validate_findings(data, target, out, strict=False)
    findings = [f for f in (data.get("findings") or []) if isinstance(f, dict)]
    counts = val["counts"]
    cov_counts = coverage_counts(out)
    reviewed, not_reviewed = cov_counts["reviewed"], cov_counts["not_reviewed"]
    tools_ran = [t for t in scan.get("tools", []) if str(t.get("result", "")).startswith("ran")]
    stale = []
    if (out / "findings.json").is_file() and (out / "REPORT.md").is_file():
        if (out / "REPORT.md").stat().st_mtime + 1 < (out / "findings.json").stat().st_mtime:
            stale.append("REPORT.md is older than findings.json")
    missing_md = [f.get("id") for f in findings if f.get("id") and not (out / "findings" / (str(f["id"]) + ".md")).is_file()]
    next_steps = []
    if not inv:
        next_steps.append("python3 %s detect --write" % AUDIT_PY.as_posix())
    if state.get("mode") in ("standard", "deep") and not (out / "threat-model.md").is_file():
        next_steps.append("create threat-model.md from templates/threat-model.md")
    elif state.get("mode") in ("standard", "deep") and (out / "threat-model.md").is_file() and "<system>" in read_text(out / "threat-model.md"):
        next_steps.append("fill threat-model.md (STRIDE on the top 3 assets)")
    intake = intake_state(out, state.get("mode"))
    if intake and not intake["exists"]:
        next_steps.append("create questions.md: audit.py init %s --mode %s (keeps findings), then ask the owner"
                          % (target, state.get("mode")))
    elif intake and intake["open"]:
        next_steps.append("ask the owner the open intake questions in questions.md (%s) and record the answers; "
                          "never fill them from the code" % ", ".join(intake["open"]))
    if not scan:
        next_steps.append("show the tool plan (`audit.py scan --plan`), ask the owner, then run --native-only or --run --tools <ids>")
    if inv.get("databases") and not db:
        next_steps.append("run `audit.py db` for database design/migration/query/cache candidates")
    cmp_state = compare_findings(data, target)
    if cmp_state:
        open_items = [r.get("baseline_id") for r in cmp_state["items"] if r["class"] == "MISSING"]
        open_items += [r.get("baseline_id") for r in cmp_state["reopened"]]
        if open_items:
            next_steps.append("settle the baseline items that still need a decision (re-record or reject): %s "
                              "(audit.py compare)" % ", ".join(str(x) for x in open_items[:6]))
    elif state.get("mode") in ("standard", "deep") and not findings:
        next_steps.append("if this target was audited before: audit.py compare --baseline <previous report dir> "
                          "--carry-over")
    hot_state = hotspot_review_state(inv, load_coverage(out) or {})
    if hot_state["top_unreviewed"]:
        next_steps.append("read the top unreviewed hotspot(s) first, then mark them with `audit.py coverage --set`: " +
                          ", ".join("%s (%d)" % (h["path"], h["score"]) for h in hot_state["top_unreviewed"][:3]))
    for f in scan.get("failed", []) or []:
        hint = {"timeout": "raise it with --tool-timeout %s=SECONDS" % f.get("tool"),
                "missing-config": "add the tool's config or record the gap",
                }.get(f.get("class"), "read raw/%s.console.log" % re.sub(r"\W+", "_", str(f.get("tool"))))
        next_steps.append("scanner %s failed (%s): %s, or record it as a coverage gap" % (f.get("tool"), f.get("class"), hint))
    if cov_counts.get("source") == "coverage.md":
        next_steps.append("run `audit.py coverage` once to migrate coverage.md into coverage.json")
    elif cov_counts.get("source") == COVERAGE_JSON and (not reviewed or cov_counts.get("unexplained")):
        next_steps.append("update the coverage ledger: audit.py coverage --set <path> --status <full|skimmed|"
                          "not-reviewed|out-of-scope> --reason \"...\" (%d reviewed, %d gap(s) without a reason)" % (
                              reviewed, cov_counts.get("unexplained", 0)))
    if learning.get("entries"):
        next_steps.append("review learning.md; ask the owner whether to report proposals upstream")
    no_plan = [f.get("id") for f in findings if f.get("status") in ("Probable", "Possible")
               and not str(f.get("validation_plan") or "").strip()]
    if no_plan:
        next_steps.append("add a validation_plan to %s (shown in %s)" % (", ".join(no_plan[:6]), NEEDS_VALIDATION_MD))
    sc_res = (data.get("spot_check") or {}).get("results") or {}
    sc_todo = [fid for fid in spot_check_sample(findings) if fid not in sc_res]
    if findings and sc_todo and state.get("mode") != "triage":
        next_steps.append("before final: run the pre-final spot-check (audit.py spotcheck; %d to check: %s)" % (
            len(sc_todo), ", ".join(sc_todo[:6])))
    if findings:
        next_steps.append("use `audit.py finish` to validate, learn, render and save the final package")
    if not findings:
        next_steps.append("audit the risk-ranked components, then record findings with new-finding")
    if val["errors"]:
        next_steps.append("fix validation errors: python3 %s validate" % AUDIT_PY.as_posix())
    if missing_md or stale:
        next_steps.append("python3 %s render" % AUDIT_PY.as_posix())
    if not val["errors"] and findings and not missing_md:
        if (data.get("meta") or {}).get("status") == "final":
            next_steps.append("run validate --strict, then hand off to the human reviewer")
        else:
            next_steps.append("set meta.status=final, fill executive_summary/residual_risk, then validate --strict")
    if not next_steps:
        next_steps.append("continue the audit loop")
    result = {
        "initialised": True, "out": str(out), "target": str(target), "mode": state.get("mode"),
        "findings": len(findings), "counts": counts, "status_counts": val["status_counts"],
        "verdict": val.get("verdict", "PASS" if not val["errors"] else "FAIL"),
        "errors": val["errors"], "warnings": val["warnings"],
        "coverage": cov_counts,
        "hotspots": hot_state,
        "comparison": comparison_summary(cmp_state),
        "rejected": len([r for r in (data.get("rejected") or []) if isinstance(r, dict)]),
        "tools_ran": len(tools_ran), "scanner_files": scan.get("files", 0),
        "tools": {"approved": consent.get("approved", []), "declined": consent.get("declined", []),
                   "not_installed": consent.get("not_installed", [])},
        "database": {"engines": [e.get("label") for e in db.get("engines", [])],
                      "candidates": len(db.get("candidates") or []), "counts": db.get("counts", {})},
        "learning": len(learning.get("entries") or []),
        "intake": intake,
        "report_stale": stale, "missing_finding_md": missing_md,
        "next": next_steps,
        "playbook": playbook_hints(target, out),
    }
    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return 0
    print("Target: %s" % target)
    print("Report: %s (mode: %s)" % (out, state.get("mode", "?")))
    print("Findings: %d  " % len(findings) + "  ".join("%s:%d" % (p, counts[p]) for p in PRIORITIES))
    print("Validation: %d error(s), %d warning(s)%s" % (
        len(val["errors"]), len(val["warnings"]), " - FAIL" if val["errors"] else ""))
    print("Coverage: %d reviewed row(s), %d not reviewed" % (reviewed, not_reviewed))
    if hot_state["total"]:
        print("Hotspots: %d of %d ranked file(s) not reviewed%s" % (
            hot_state["unreviewed"], hot_state["total"],
            ("; top: " + ", ".join("%s (%d)" % (h["path"], h["score"]) for h in hot_state["top_unreviewed"][:3]))
            if hot_state["top_unreviewed"] else ""))
    if cmp_state:
        print("Since baseline %s: %s%s" % (
            cmp_state["baseline"].get("date") or "?",
            "  ".join("%s:%d" % (c, n) for c, n in cmp_state["counts"].items()),
            ("  re-opened:%d" % len(cmp_state["reopened"])) if cmp_state["reopened"] else ""))
    print("Scanners: %d tool(s) with output, %d file(s) swept" % (len(tools_ran), scan.get("files", 0)))
    if consent:
        print("Tool consent: %d approved, %d declined" % (len(consent.get("approved") or []), len(consent.get("declined") or [])))
    if db:
        print("Database: %s; %d static candidate(s)" % (
            ", ".join(e.get("label") for e in db.get("engines", [])) or "mixed",
            len(db.get("candidates") or [])))
    if intake:
        print("Owner intake: %s" % ("questions.md missing" if not intake["exists"] else "%d of %d answered%s" % (
            intake["answered"], intake["questions"],
            ("; open: " + ", ".join(intake["open"])) if intake["open"] else "")))
    print("Learning: %d proposal(s)" % len(learning.get("entries") or []))
    if data.get("rejected"):
        print("Refuted candidates: %d (audit.py reject --list)" % len(data.get("rejected") or []))
    if stale:
        print("Stale: " + "; ".join(stale))
    if missing_md:
        print("Missing finding Markdown: " + ", ".join(missing_md))
    print("")
    print("Next:")
    for s in next_steps:
        print("  - " + s)
    pending = [h for h in result["playbook"] if not h["commands"] or not all(c["done"] for c in h["commands"])]
    if pending:
        print("")
        print("Playbook (scan --plan for details): " + ", ".join(h["id"] for h in pending))
    return 0
