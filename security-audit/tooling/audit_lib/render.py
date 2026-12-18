"""audit_lib.render: new-finding, finding/report Markdown, SARIF, HTML and the render command.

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

def next_finding_id(findings: list) -> str:
    nums = []
    for f in findings:
        m = re.fullmatch(r"F-(\d{3})", str(f.get("id", "")))
        if m:
            nums.append(int(m.group(1)))
    return "F-%03d" % ((max(nums) + 1) if nums else 1)


def cmd_new_finding(args) -> int:
    target = resolve_target(args)
    out = find_report_dir(target, args.out)
    findings_path = out / "findings.json"
    data = load_json(findings_path, None)
    if data is None:
        if findings_path.is_file():
            print("error: %s exists but is not valid JSON" % findings_path, file=sys.stderr)
        else:
            print("error: %s not found; run init first" % findings_path, file=sys.stderr)
        return 2
    if not isinstance(data, dict):
        print("error: %s must contain a JSON object" % findings_path, file=sys.stderr)
        return 2
    target = resolve_report_target(out, data, target)
    cwe = args.cwe or []
    owasp = args.owasp or []
    loc_entry = {"file": args.file, "line": args.line, "symbol": args.symbol or ""}
    snippet = args.snippet
    if not snippet and args.line:
        snippet = source_line(target / args.file, args.line)
    if snippet:
        loc_entry["snippet"] = redact_matches(snippet.strip())[:200]
    finding = {
        "id": next_finding_id([x for x in (data.get("findings") or []) if isinstance(x, dict)]),
        "title": args.title,
        "summary": args.summary or args.title,
        "priority": args.priority,
        "status": args.status,
        "confidence": args.confidence,
        "cwe": cwe,
        "owasp_top10_2025": owasp,
        "component": args.component or "",
        "exposure": args.exposure or "",
        "locations": [loc_entry],
        "trace": args.trace or [],
        "preconditions": args.preconditions or "",
        "tool_evidence": args.tool_evidence or "",
        "refutation_attempted": args.refutation or "",
        "impact": args.impact or "",
        "poc": args.poc or "",
        "fix": args.fix or "",
        "regression_test": args.regression_test or "",
        "references": args.reference or [],
    }
    if args.validation_plan:
        finding["validation_plan"] = args.validation_plan
    if args.asvs:
        finding["asvs"] = args.asvs
    if args.extra_id:
        finding["extra_ids"] = args.extra_id
    if args.cvss_vector:
        finding["cvss4"] = {"vector": args.cvss_vector}
        if args.cvss_score is not None:
            finding["cvss4"]["score"] = args.cvss_score
    if not isinstance(data.get("findings"), list):
        data["findings"] = []
    for r in rejected_at(data, args.file, args.line):
        print("note: %s refuted a candidate here earlier (%s): %s\n      Say in --refutation why that no longer "
              "holds (mention %s), or drop this finding." % (r.get("id"), r.get("candidate"), r.get("reason"),
                                                             r.get("id")), file=sys.stderr)
    patch_msg = ""
    if args.patch:
        ok, patch_msg = attach_patch(data, finding, Path(args.patch), out, target)
        if not ok:
            print("error: " + patch_msg + "\nNothing was recorded. Fix the diff (or drop --patch) and retry.",
                  file=sys.stderr)
            return 2
    data["findings"].append(finding)
    if isinstance(data.get("meta"), dict) and data["meta"].get("status") == "final":
        data["meta"]["status"] = "draft"
        print("note: meta.status reset to draft because a finding was added")
    save_json(findings_path, data)
    write_text(out / "findings" / (finding["id"] + ".md"),
               render_finding_md(finding, check_finding_patch(finding, out, target), out))
    state = load_state(out)
    save_state(out, target, state.get("mode", "standard"), {"phase": "auditing"})
    print("%s recorded in %s" % (finding["id"], findings_path))
    if patch_msg:
        print("  Patch: " + patch_msg.replace("\n", "\n  "))
    print("  Markdown: %s" % (out / "findings" / (finding["id"] + ".md")))
    print("  Validate: python3 %s validate" % AUDIT_PY.as_posix())
    return 0


def md_escape(value) -> str:
    return str(value if value is not None else "").replace("|", "\\|")


def render_finding_md(f: dict, patch: dict = None, out: Path = None) -> str:
    if not isinstance(f, dict):
        return ""
    locs = [l for l in (f.get("locations") or []) if isinstance(l, dict)]
    loc_txt = "<br>".join("`%s:%s`%s" % (l.get("file", "?"), l.get("line", "?") if l.get("line") is not None else "?",
                                         (" (`%s`)" % l["symbol"]) if l.get("symbol") else "")
                          for l in locs) or "TBD"
    lines = []
    lines.append("# %s — %s" % (f.get("id", "F-###"), f.get("title", "<title>")))
    lines.append("")
    lines.append("| Field | Value |")
    lines.append("|---|---|")
    pr = f.get("priority", "?")
    lines.append("| Severity / Priority | %s — **%s** |" % (PRIORITY_LABEL.get(pr, "?"), pr))
    cvss = f.get("cvss4") or {}
    if not isinstance(cvss, dict):
        cvss = {}
    if cvss.get("vector"):
        lines.append("| CVSS v4.0 | `%s` → **%s** |" % (cvss["vector"], cvss.get("score", "?")))
    else:
        lines.append("| CVSS v4.0 | not scored (state why in the report) |")
    lines.append("| Status | %s |" % f.get("status", "?"))
    lines.append("| Confidence | %s |" % f.get("confidence", "?"))
    lines.append("| CWE | %s |" % ", ".join(f.get("cwe") or ["?"]))
    lines.append("| OWASP Top 10:2025 | %s |" % ", ".join(f.get("owasp_top10_2025") or ["?"]))
    lines.append("| ASVS 5.0 | %s |" % (", ".join(f.get("asvs") or []) or "-"))
    lines.append("| Extra ids | %s |" % (", ".join(f.get("extra_ids") or []) or "-"))
    lines.append("| Component | %s |" % (f.get("component") or "-"))
    lines.append("| Exposure | %s |" % (f.get("exposure") or "-"))
    lines.append("| Locations | %s |" % loc_txt)
    lines.append("")
    lines.append("## Summary")
    lines.append("")
    lines.append(str(f.get("summary") or f.get("title") or ""))
    lines.append("")
    lines.append("## Evidence")
    lines.append("")
    lines.append("- **Locations**: " + loc_txt)
    trace = f.get("trace") or []
    lines.append("- **Source → sink trace**:")
    if trace:
        for i, step in enumerate(trace, 1):
            lines.append("  %d. %s" % (i, step))
    else:
        lines.append("  1. TBD (who controls the input, what transforms it, where it lands)")
    lines.append("- **Preconditions**: %s" % (f.get("preconditions") or "TBD"))
    lines.append("- **Tool evidence**: %s" % (f.get("tool_evidence") or "manual review"))
    lines.append("- **Refutation attempted**: %s" % (f.get("refutation_attempted") or "TBD — Pass B is mandatory"))
    lines.append("")
    lines.append("## Impact")
    lines.append("")
    lines.append(str(f.get("impact") or "TBD"))
    lines.append("")
    lines.append("## Proof of concept (minimal, safe — or \"static analysis only, not executed\")")
    lines.append("")
    poc = f.get("poc") or "Static analysis only, not executed."
    lines.append("```")
    lines.append(str(poc))
    lines.append("```")
    lines.append("")
    if f.get("status") != "Confirmed" or f.get("validation_plan"):
        lines.append("## Validation plan")
        lines.append("")
        lines.append(str(f.get("validation_plan") or "TBD — the local or staging check that would confirm or disprove this."))
        lines.append("")
    lines.append("## Fix")
    lines.append("")
    lines.append(str(f.get("fix") or "TBD"))
    if f.get("regression_test"):
        lines.append("")
        lines.append("**Regression test**: " + str(f["regression_test"]))
    if patch:
        lines.append("")
        lines.append("## Patch")
        lines.append("")
        if patch.get("ok"):
            lines.append("`%s` applies cleanly to the audited tree (%d hunk(s) in %s%s). Checked by `audit.py "
                         "validate`; review it before applying (`git apply %s`)." % (
                             patch.get("path"), patch.get("hunks", 0), ", ".join("`%s`" % x for x in patch.get("files", [])),
                             ("; %d at an offset" % patch["offsets"]) if patch.get("offsets") else "",
                             patch.get("path")))
        else:
            lines.append("**`%s` does not apply to the audited tree**: %s" % (
                patch.get("path"), "; ".join(patch.get("errors") or ["unknown error"])))
        p = (out / str(patch.get("path"))) if out is not None and patch.get("path") else None
        if p is not None and p.is_file():
            body = read_text(p, limit=PATCH_MAX_BYTES).rstrip("\n").splitlines()
            if len(body) <= PATCH_INLINE_LINES:
                lines += ["", "```diff"] + body + ["```"]
            else:
                lines += ["", "_%d lines; see `%s`._" % (len(body), patch.get("path"))]
    refs = f.get("references") or []
    if refs:
        lines.append("")
        lines.append("## References")
        lines.append("")
        for r in refs:
            lines.append("- " + str(r))
    lines.append("")
    return "\n".join(lines)


def comparison_target(data: dict, out: Path) -> Path:
    state = load_state(out)
    return resolve_report_target(out, data, Path(state.get("target") or out.parent))


def render_comparison_md(data: dict, out: Path) -> list:
    cmp_ = compare_findings(data, comparison_target(data, out))
    if not cmp_:
        return []
    b = cmp_["baseline"]
    lines = ["### Changes since the previous audit", ""]
    lines.append("Baseline: %s, commit `%s` (`%s`). Matched by line-independent fingerprint (CWE + file + snippet), "
                 "falling back to CWE + file + title. FIXED needs evidence that the cited code changed." % (
                     b.get("date") or "date unknown", b.get("commit") or "?", Path(str(b.get("source") or "?")).name))
    lines.append("")
    lines.append("| Change | Count | Meaning |")
    lines.append("|---|---|---|")
    for c, n in cmp_["counts"].items():
        lines.append("| %s | %d | %s |" % (c, n, COMPARE_HELP[c]))
    lines.append("")
    shown = [r for r in cmp_["items"] if r["class"] != "PERSISTENT"]
    if shown:
        lines.append("| Change | Finding | Baseline | Priority | Title | Location | Note |")
        lines.append("|---|---|---|---|---|---|---|")
        for r in shown:
            note = r.get("evidence") or (("re-refuted as " + r["rejected_id"]) if r.get("rejected_id") else "")
            if r.get("last_seen"):
                note = "last seen %s" % r["last_seen"]
            lines.append("| %s | %s | %s | %s | %s | `%s:%s` | %s |" % (
                r["class"], r.get("id") or "-", r.get("baseline_id") or "-", r.get("priority") or "-",
                md_escape(r.get("title")), r.get("file") or "?", r.get("line") or "?", md_escape(note) or "-"))
        lines.append("")
    if cmp_["carried_over"]:
        lines.append("- %d refuted candidate(s) carried over from the baseline (code unchanged; see `rejected[]`)."
                     % cmp_["carried_over"])
    if cmp_["reopened"]:
        lines.append("- **Re-opened refutations** (code changed or unverifiable since the baseline; re-check each):")
        for r in cmp_["reopened"]:
            lines.append("  - %s `%s:%s` — %s (%s)" % (r.get("baseline_id"), r.get("file"), r.get("line") or "?",
                                                    md_escape(r.get("candidate")), r.get("why")))
    if cmp_["carried_over"] or cmp_["reopened"]:
        lines.append("")
    return lines


def render_report_md(data: dict, out: Path) -> str:
    meta = data.get("meta") or {}
    findings = [f for f in (data.get("findings") or []) if isinstance(f, dict)]
    counts = {p: sum(1 for f in findings if f.get("priority") == p) for p in PRIORITIES}
    tools_meta = list(meta.get("tools") or [])
    if not tools_meta:
        scan = load_json(out / "raw" / "_scan.json", {}) or {}
        tools_meta = ["%s %s" % (t.get("tool"), t.get("version")) for t in scan.get("tools", [])
                      if str(t.get("result", "")).startswith("ran")]
    lines = []
    lines.append("# Security Audit Report — %s" % (meta.get("project") or Path(meta.get("target", ".")).name))
    lines.append("")
    if meta.get("status") != "final":
        lines.append("> **DRAFT** — audit in progress. This file is generated from `findings.json`; do not edit it by hand.")
        lines.append("")
    lines.append("| Field | Value |")
    lines.append("|---|---|")
    lines.append("| Date | %s |" % (meta.get("date") or "?"))
    lines.append("| Mode | %s |" % (meta.get("mode") or "?"))
    lines.append("| Target | `%s` |" % (meta.get("target") or "?"))
    lines.append("| Commit / version | `%s` |" % (meta.get("commit") or "?"))
    lines.append("| Auditor | %s |" % (meta.get("auditor") or "LLM-assisted — human review recommended before acting on P0/P1"))
    lines.append("| Dynamic testing | %s |" % (meta.get("dynamic") or "no"))
    lines.append("| Standards | OWASP Top 10:2025 · ASVS 5.0 (L2) · API Top 10:2023 · LLM Top 10 2025 · Agentic Top 10 2026 · CWE · CVSS v4.0 |")
    lines.append("| Tools | %s |" % (", ".join(tools_meta) or "see coverage.md"))
    lines.append("")
    scope = meta.get("scope") or []
    out_scope = meta.get("out_of_scope") or []
    lines.append("## Audit basis and consent")
    lines.append("")
    lines.append("- **Scope**: %s" % (", ".join("`%s`" % x for x in scope) or "not recorded"))
    lines.append("- **Out of scope**: %s" % (", ".join(str(x) for x in out_scope) or "not recorded"))
    lines.append("- **Dynamic testing**: %s" % (meta.get("dynamic") or "no"))
    qpath = out / QUESTIONS_MD
    if qpath.is_file():
        qs = parse_questions_md(read_text(qpath))
        open_q = ["Q%d" % x["n"] for x in qs if not x["answered"]]
        lines.append("- **Owner intake** (`%s`): %d of %d answered%s" % (
            QUESTIONS_MD, len(qs) - len(open_q), len(qs),
            ("; still open: " + ", ".join(open_q) + " (the audit assumed nothing for these)") if open_q else ""))
        for x in qs:
            if x["answered"]:
                answer = " ".join(x["answer"].split())
                lines.append("  - *%s*: %s" % (md_escape(x["title"]),
                                               md_escape(answer if len(answer) <= 400 else answer[:397] + "...")))
    consent = load_json(out / "raw" / "_consent.json", {}) or {}
    if consent:
        lines.append("- **Tool consent**: mode `%s`; approved external tools: %s; declined: %s; not installed: %s" % (
            consent.get("mode", "?"),
            ", ".join(consent.get("approved") or []) or "none",
            ", ".join(consent.get("declined") or []) or "none",
            ", ".join(consent.get("not_installed") or []) or "none"))
        lines.append("- **Network for scanners**: %s" % ("allowed" if consent.get("network_allowed") else "not allowed"))
        lines.append("- **Built-in sweeps**: always run; they do not depend on external tools.")
        scan_rec = load_json(out / "raw" / "_scan.json", {}) or {}
        if scan_rec.get("failed"):
            lines.append("- **Scanner failures (coverage gaps, not clean results)**: %s" % ", ".join(
                "%s (%s)" % (f.get("tool"), f.get("class")) for f in scan_rec["failed"]))
        hits = [t.get("tool") for t in scan_rec.get("tools", []) if t.get("cache") == "hit"]
        if hits:
            max_age = (scan_rec.get("cache") or {}).get("max_age_h", 24)
            lines.append("- **Cached scanner results** (same tool version, files and command, < %gh old): %s" % (
                float(max_age), ", ".join(hits)))
    else:
        lines.append("- **Tool consent**: no scan consent record yet; run `audit.py scan --plan` and ask the owner.")
    lines.append("")
    lines.append("## 1. Executive summary")
    lines.append("")
    summary = (meta.get("executive_summary") or "").strip()
    if not summary:
        total = len(findings)
        summary = ("This report records %d finding(s): %s. The audit is not complete until `audit.py validate` passes "
                   "and every `not reviewed` row in `coverage.md` has a reason." % (
                       total, ", ".join("%s %d" % (p, counts[p]) for p in PRIORITIES if counts[p]) or "none"))
    lines.append(summary)
    lines.append("")
    lines.append("| Priority | Count |")
    lines.append("|---|---|")
    for p in PRIORITIES:
        label = "Info" if p == "Info" else "%s %s" % (p, PRIORITY_LABEL[p])
        lines.append("| %s | %d |" % (label, counts[p]))
    lines.append("")
    lines += render_comparison_md(data, out)
    lines.append("## 2. Top risks & recommended order of fixes")
    lines.append("")
    order = [f for f in findings if f.get("priority") in ("P0", "P1")]
    patch_target = comparison_target(data, out)
    if order:
        for i, f in enumerate(order, 1):
            res = check_finding_patch(f, out, patch_target)
            lines.append("%d. **%s** — %s (`findings/%s.md`) — %s%s" % (
                i, f.get("id"), f.get("title"), f.get("id"), f.get("component") or "see finding",
                "" if res is None else (" — patch `%s` applies cleanly" % res["path"] if res["ok"]
                                        else " — **patch `%s` does not apply**" % res["path"])))
    else:
        lines.append("No P0/P1 findings recorded. Confirm this is not an artefact of missing coverage.")
    lines.append("")
    lines.append("## 3. Attack surface & architecture notes")
    lines.append("")
    inv = load_json(out / "inventory.json", {}) or {}
    if inv:
        lines.append("- Stack: " + (", ".join(x["label"] for x in inv.get("languages", [])) or "not detected") +
                     (("; frameworks: " + ", ".join(x["label"] for x in inv.get("frameworks", []))) if inv.get("frameworks") else ""))
        lines.append("- Entry-point hints: %d files, %d routes (see `inventory.md`)" % (
            len(inv.get("entrypoints", {}).get("files", [])), len(inv.get("entrypoints", {}).get("routes", []))))
        lines.append("- Data stores: " + (", ".join(inv.get("data_stores") or []) or "none detected"))
        lines.append("- Trust boundaries: " + (", ".join(inv.get("trust_boundaries") or []) or "none detected"))
    else:
        lines.append("Run `audit.py detect --write` to populate `inventory.md`.")
    if (out / "threat-model.md").is_file():
        lines.append("- Threat model: `threat-model.md`")
    db = load_json(out / "db-audit.json", {}) or {}
    if db:
        lines.append("- Databases: " + (", ".join(e.get("label") for e in db.get("engines", [])) or "mixed") +
                     ("; caching: " + ", ".join(db.get("caching") or []) if db.get("caching") else ""))
        lines.append("- Database static candidates: %d (see `db-audit.md`; candidates still require REFUTE)" % len(db.get("candidates") or []))
    vuln = load_json(out / VULN_JSON, {}) or {}
    if vuln:
        items = vuln.get("items") or []
        kev = sorted({c for it in items for c in it.get("kev") or []})
        lines.append("- Known-vulnerable dependencies: %d package(s), %d advisories%s (sources: %s; see `%s`). "
                     "Unpinned not checked: %d; private not sent: %d." % (
                         len(items), sum(len(it.get("vulns") or []) for it in items),
                         ("; **CISA KEV: %s**" % ", ".join(kev)) if kev else "",
                         ", ".join(vuln.get("sources") or []), VULN_MD,
                         len(vuln.get("unpinned") or []), len(vuln.get("private_skipped") or [])))
    elif (out / DEPS_INVENTORY).is_file():
        lines.append("- Dependencies inventoried but NOT checked against vulnerability databases "
                     "(`deps --online` not approved) — coverage gap.")
    lines.append("")
    lines.append("## 4. Findings (summary table)")
    lines.append("")
    lines.append("| ID | Title | Priority | Status | CWE | Top10:2025 | Component |")
    lines.append("|---|---|---|---|---|---|---|")
    for f in sorted(findings, key=lambda x: (PRIORITIES.index(x.get("priority", "Info")), str(x.get("id")))):
        lines.append("| [%s](findings/%s.md) | %s | %s | %s | %s | %s | %s |" % (
            f.get("id"), f.get("id"), md_escape(f.get("title")), f.get("priority"), f.get("status"),
            ", ".join(f.get("cwe") or []), ", ".join(f.get("owasp_top10_2025") or []), md_escape(f.get("component") or "-")))
    if not findings:
        lines.append("| - | No findings recorded yet | - | - | - | - | - |")
    lines.append("")
    lines.append("## 5. Positive observations")
    lines.append("")
    positives = meta.get("positive_observations") or []
    if positives:
        for p in positives:
            if isinstance(p, dict):
                lines.append("- **%s** — %s" % (p.get("title", "control"), p.get("evidence", "")))
            else:
                lines.append("- " + str(p))
    else:
        lines.append("None recorded. Positive controls matter: they calibrate trust in the rest of the report.")
    lines.append("")
    lines.append("## 6. Standards coverage")
    lines.append("")
    lines.append("| Standard | Fail (findings) | Not verified |")
    lines.append("|---|---|---|")
    owasp_hits = Counter()
    for f in findings:
        for a in f.get("owasp_top10_2025") or []:
            owasp_hits[a] += 1
    lines.append("| OWASP Top 10:2025 | %s | chapters without findings are not automatically pass |" % (
        ", ".join("%s:%d" % (a, n) for a, n in sorted(owasp_hits.items())) or "none"))
    asvs_hits = Counter()
    for f in findings:
        for v in f.get("asvs") or []:
            asvs_hits[str(v).split(".")[0]] += 1
    lines.append("| ASVS 5.0 L2 | %s | see the chapter matrix in `coverage.md` |" % (
        ", ".join("%s:%d" % (k, n) for k, n in sorted(asvs_hits.items())) or "none"))
    lines.append("")
    lines.append("## 7. Compliance observations (not legal advice)")
    lines.append("")
    comp = meta.get("compliance") or []
    lines.append("\n".join("- " + str(c) for c in comp) if comp else "None recorded.")
    lines.append("")
    lines.append("## 8. Coverage & residual risk")
    lines.append("")
    lines.append("Coverage is tracked in `coverage.json` and rendered to `coverage.md` (every component has a status and a reason).")
    lines.append("")
    cov = load_coverage(out)
    if cov is not None:
        cc = coverage_counts(out)
        lines.append("| Components | Full | Skimmed | Not reviewed | Out of scope | Gaps without a reason |")
        lines.append("|---|---|---|---|---|---|")
        lines.append("| %d | %d | %d | %d | %d | %d |" % (cc["components"], cc["full"], cc["skimmed"],
                                                       cc["not_reviewed"], cc["out_of_scope"], cc["unexplained"]))
        gaps = [c for c in cov.get("components") or [] if isinstance(c, dict)
                and normalize_coverage_status(c.get("status")) in COVERAGE_NEEDS_REASON]
        if gaps:
            lines.append("")
            lines.append("Not reviewed / out of scope (residual risk lives here):")
            lines.append("")
            for c in gaps[:25]:
                lines.append("- `%s` (%s, risk %s): %s" % (c.get("path"), coverage_status_label(c.get("status")),
                                                         c.get("risk", "?"), c.get("reason") or "**no reason recorded**"))
            if len(gaps) > 25:
                lines.append("- … %d more in `coverage.md`" % (len(gaps) - 25))
        lines.append("")
    lines.append("> No further issues were identified **within the reviewed coverage**; residual risk: %s" %
                 (meta.get("residual_risk") or "<fill in>"))
    lines.append("")
    lines.append("## 9. Remediation roadmap")
    lines.append("")
    lines.append("| Window | Priority | Action |")
    lines.append("|---|---|---|")
    lines.append("| 0–48 h | P0 | rotate exposed secrets, patch critical issues |")
    lines.append("| ≤ 7 days | P1 | high issues with a confirmed path |")
    lines.append("| ≤ 30 days | P2 | medium issues and missing controls |")
    lines.append("| backlog | P3 / Info | hardening and defence in depth |")
    lines.append("")
    learning = load_learning(out)
    entries = learning.get("entries") or []
    lines.append("## 10. Learning and improvement opportunities")
    lines.append("")
    if entries:
        lines.append("These are proposals for the audit pack, not target vulnerabilities. Review them with the owner; "
                     "nothing is posted automatically.")
        lines.append("")
        lines.append("| ID | Kind | Proposal | Upstream issue |")
        lines.append("|---|---|---|---|")
        for e in entries:
            lines.append("| %s | %s | %s | %s |" % (
                e.get("id"), e.get("kind"), md_escape(e.get("title")),
                "[open](%s)" % e.get("issue_url") if e.get("issue_url") else "-"))
        lines.append("")
        lines.append("Full details and drafts: `learning.md` and `learning/drafts/`.")
        lines.append("")
        lines.append("Report upstream only after explicit owner approval:")
        lines.append("`audit.py learn <target> --report --dry-run` then `--report --yes`.")
    else:
        lines.append("No unknown stacks, missing tools or review observations were recorded. "
                     "Run `audit.py learn --from-report` after the audit to capture improvement ideas.")
    lines.append("")
    lines.append("## 11. Artefacts and verification")
    lines.append("")
    lines.append("| Artefact | Purpose |")
    lines.append("|---|---|")
    lines.append("| `REPORT.md` | this summary |")
    lines.append("| `findings.json` | structured source of truth |")
    lines.append("| `findings/F-###.md` | per-finding evidence and fix |")
    lines.append("| `inventory.md` / `inventory.json` | stack and attack surface |")
    lines.append("| `coverage.json` / `coverage.md` | coverage ledger (source of truth / rendered) and tool table |")
    lines.append("| `%s` | non-Confirmed findings and the check that would confirm or disprove each |" % NEEDS_VALIDATION_MD)
    lines.append("| `%s` | pre-final semantic spot-check checklist (`audit.py spotcheck`) |" % SPOT_CHECK_MD)
    lines.append("| `threat-model.md` | STRIDE model (standard/deep) |")
    lines.append("| `%s` | owner intake questions and answers (standard/deep) |" % QUESTIONS_MD)
    lines.append("| `db-audit.md` / `db-audit.json` | static database candidates (schema, migrations, queries, config, caching) |")
    lines.append("| `%s` / `%s` | known CVEs in dependencies (OSV, CISA KEV, EPSS, EUVD) and upgrade plan |" % (VULN_MD, VULN_JSON))
    lines.append("| `raw/` | scanner output and `_tools.tsv` / `_consent.json` |")
    lines.append("| `learning.md` / `learning.json` | improvement proposals and upstream issue drafts |")
    lines.append("| `summary.json` | machine-readable final summary |")
    lines.append("")
    lines.append("Before handing off, run `audit.py validate --strict` and confirm every `not reviewed` row has a reason.")
    lines.append("")
    lines.append("## Appendix A — Methodology and tools")
    lines.append("")
    lines.append("- Method: DISCOVER → TRACE → REFUTE → RATE → FIX; every finding has evidence and a refutation attempt.")
    lines.append("- Tools: %s" % (", ".join(tools_meta) or "manual review / see coverage.md"))
    lines.append("- Raw output: `raw/` (`_tools.tsv` lists what ran; `_scan.json` is machine-readable).")
    lines.append("")
    lines.append("## Appendix B — Retest checklist")
    lines.append("")
    for f in findings:
        if f.get("priority") in ("P0", "P1"):
            lines.append("- [ ] %s %s — retest the PoC and the regression test" % (f.get("id"), f.get("title")))
    if not any(f.get("priority") in ("P0", "P1") for f in findings):
        lines.append("- [ ] Confirm every finding was either fixed or accepted with an owner.")
    lines.append("")
    rejected = [r for r in (data.get("rejected") or []) if isinstance(r, dict)]
    lines.append("## Appendix C — Refuted candidates (Pass B)")
    lines.append("")
    if rejected:
        lines.append("Candidates that looked like issues but were disproved. Kept so a re-audit does not raise them again; "
                     "re-check any whose code has changed.")
        lines.append("")
        lines.append("| ID | Location | Candidate | Why it is not exploitable |")
        lines.append("|---|---|---|---|")
        for r in rejected:
            lines.append("| %s | `%s:%s` | %s | %s |" % (r.get("id"), md_escape(r.get("file")), r.get("line", "?"),
                                                    md_escape(r.get("candidate")), md_escape(r.get("reason"))))
    else:
        lines.append("None recorded. Record disproved candidates with `audit.py reject` so the refutation work is kept.")
    lines.append("")
    sc = data.get("spot_check") if isinstance(data.get("spot_check"), dict) else {}
    res = sc.get("results") if isinstance(sc.get("results"), dict) else {}
    lines.append("## Appendix D — Pre-final spot-check")
    lines.append("")
    if res:
        by_id = {f.get("id"): f for f in findings}
        lines.append("| Finding | Result | Reviewer | Date | Note |")
        lines.append("|---|---|---|---|---|")
        for fid in sc.get("sample") or sorted(res):
            r = res.get(fid)
            if not isinstance(r, dict):
                lines.append("| %s | **not checked** | - | - | - |" % fid)
                continue
            stale = fid in by_id and r.get("fingerprint") not in (None, finding_fingerprint(by_id[fid]))
            lines.append("| %s | %s%s | %s | %s | %s |" % (fid, r.get("result"), " (finding changed since)" if stale else "",
                                                       md_escape(r.get("reviewer") or "-"), r.get("date") or "-",
                                                       md_escape(r.get("note") or "")))
    else:
        lines.append("Not performed yet. Run `audit.py spotcheck` before setting `meta.status` to `final`.")
    lines.append("")
    lines.append("---")
    lines.append("_Generated by `audit.py render` from `findings.json` on %s. Edit the JSON, not this file._" % iso_now())
    lines.append("")
    return "\n".join(lines)


SARIF_LEVEL = {"P0": "error", "P1": "error", "P2": "warning", "P3": "note", "Info": "note"}
SARIF_SEVERITY = {"P0": 9.5, "P1": 8.0, "P2": 5.5, "P3": 3.0, "Info": 0.0}


def render_sarif(data: dict) -> dict:
    """SARIF 2.1.0 for GitHub code scanning / IDE viewers. Fingerprints use CWE + file + normalised
    snippet (not the line number) so an alert survives unrelated edits above it."""
    findings = [f for f in (data.get("findings") or []) if isinstance(f, dict)]
    rules, rule_index, results = [], {}, []
    for f in findings:
        cwes = [str(c) for c in (f.get("cwe") or [])]
        rule_id = cwes[0] if cwes else "security-finding"
        if rule_id not in rule_index:
            rule_index[rule_id] = len(rules)
            num = rule_id.split("-")[-1]
            rule = {"id": rule_id, "name": rule_id.replace("-", ""),
                    "shortDescription": {"text": rule_id},
                    "properties": {"tags": ["security", rule_id]}}
            if num.isdigit():
                rule["helpUri"] = "https://cwe.mitre.org/data/definitions/%s.html" % num
            rules.append(rule)
        pr = f.get("priority", "P2")
        score = (f.get("cvss4") or {}).get("score")
        sev = score if isinstance(score, (int, float)) and not isinstance(score, bool) else SARIF_SEVERITY.get(pr, 5.5)
        locs = []
        for loc in f.get("locations") or []:
            if not isinstance(loc, dict) or not loc.get("file"):
                continue
            phys = {"artifactLocation": {"uri": str(loc["file"]).replace("\\", "/"), "uriBaseId": "%SRCROOT%"}}
            if isinstance(loc.get("line"), int) and loc["line"] >= 1:
                phys["region"] = {"startLine": loc["line"]}
                if loc.get("snippet"):
                    phys["region"]["snippet"] = {"text": loc["snippet"]}
            locs.append({"physicalLocation": phys})
        if not locs:
            continue
        text = str(f.get("title", ""))
        if f.get("impact"):
            text += " — " + str(f["impact"])
        tags = ["security"] + cwes + ["OWASP-" + a for a in (f.get("owasp_top10_2025") or [])] + list(f.get("extra_ids") or [])
        results.append({
            "ruleId": rule_id, "ruleIndex": rule_index[rule_id], "level": SARIF_LEVEL.get(pr, "warning"),
            "message": {"text": text[:2000]},
            "locations": locs[:1], "relatedLocations": [dict(l, id=i) for i, l in enumerate(locs[1:], 1)],
            "partialFingerprints": {"securityaiaudit/v1": stable_fingerprint(f)},
            "properties": {"findingId": f.get("id"), "priority": pr, "status": f.get("status"),
                           "confidence": f.get("confidence"), "security-severity": "%.1f" % float(sev),
                           "tags": tags, "fix": str(f.get("fix", ""))[:2000]},
        })
        if not results[-1]["relatedLocations"]:
            del results[-1]["relatedLocations"]
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "securityaiaudit", "version": VERSION,
                                      "informationUri": OFFICIAL_REPO, "rules": rules}},
                  "automationDetails": {"id": "securityaiaudit/"},
                  "results": results}],
    }


def render_needs_validation_md(data: dict) -> str:
    findings = [f for f in (data.get("findings") or []) if isinstance(f, dict) and f.get("status") != "Confirmed"]
    order = {p: i for i, p in enumerate(PRIORITIES)}
    findings.sort(key=lambda f: (order.get(f.get("priority"), 9), 0 if f.get("status") == "Probable" else 1,
                                 str(f.get("id"))))
    lines = ["# Needs validation", ""]
    lines.append("Findings that are not `Confirmed`, highest priority first. Each one needs a human (or an authorised "
                 "local/staging check) to confirm or disprove it before anyone acts on it. Generated from "
                 "`findings.json`; edit `validation_plan` there, not this file.")
    lines.append("")
    if not findings:
        lines.append("Every recorded finding is `Confirmed`; nothing is waiting for validation.")
        lines.append("")
        return "\n".join(lines)
    missing = sum(1 for f in findings if not str(f.get("validation_plan") or "").strip())
    lines.append("%d finding(s) to validate%s." % (len(findings), (", %d without a plan" % missing) if missing else ""))
    lines.append("")
    for f in findings:
        loc = (f.get("locations") or [{}])[0] if isinstance((f.get("locations") or [{}])[0], dict) else {}
        lines.append("## [ ] %s — %s" % (f.get("id"), f.get("title")))
        lines.append("")
        lines.append("- **Priority / status**: %s / %s (confidence %s)" % (
            f.get("priority", "?"), f.get("status", "?"), f.get("confidence", "?")))
        lines.append("- **Location**: `%s:%s`" % (loc.get("file", "?"), loc.get("line", "?")))
        if f.get("preconditions"):
            lines.append("- **Preconditions**: %s" % f["preconditions"])
        lines.append("- **Validation plan**: %s" % (f.get("validation_plan") or
                                                    "**missing** — add `validation_plan` to %s" % f.get("id")))
        lines.append("- **Outcome**: _confirmed → set status `Confirmed` and add the PoC · disproved → move it to "
                     "`rejected` with `audit.py reject`_")
        lines.append("")
    lines.append("Dynamic checks need the owner's explicit authorisation, a named environment and a window "
                 "(`12-dynamic-testing-wstg.md`). Stop at proof; never touch production data.")
    lines.append("")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# REPORT.html: one self-contained file (no scripts, no external assets) for sharing
# ---------------------------------------------------------------------------

REPORT_HTML = "REPORT.html"
HTML_CSP = ("default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'; "
            "frame-ancestors 'none'")
HTML_CSS = """
:root{--bg:#fbfbfa;--fg:#1d1f21;--muted:#5f6368;--card:#fff;--line:#e3e3df;--code:#f3f3f0;
--p0:#b3261e;--p1:#d4570f;--p2:#a87900;--p3:#2f6db5;--info:#5f6368;--add:#e6f4ea;--del:#fce8e6;--hunk:#e8eaf6;
--ok:#1e7e34;--warn:#a87900;--bad:#b3261e}
@media (prefers-color-scheme:dark){:root{--bg:#121315;--fg:#e8e8e6;--muted:#a0a3a8;--card:#1b1c1f;--line:#2e3034;
--code:#232428;--add:#16301f;--del:#3a1a19;--hunk:#22253a;--p3:#6ea3e6;--info:#a0a3a8;--ok:#5cc078;--warn:#e0b54a;
--bad:#ef6f68}}
#t-auto:checked~.theme label[for=t-auto],#t-light:checked~.theme label[for=t-light],
#t-dark:checked~.theme label[for=t-dark]{background:#8884;font-weight:600}
#t-light:checked~.page{--bg:#fbfbfa;--fg:#1d1f21;--muted:#5f6368;--card:#fff;--line:#e3e3df;--code:#f3f3f0;
--add:#e6f4ea;--del:#fce8e6;--hunk:#e8eaf6;--p3:#2f6db5;--info:#5f6368;--ok:#1e7e34;--warn:#a87900;--bad:#b3261e}
#t-dark:checked~.page{--bg:#121315;--fg:#e8e8e6;--muted:#a0a3a8;--card:#1b1c1f;--line:#2e3034;--code:#232428;
--add:#16301f;--del:#3a1a19;--hunk:#22253a;--p3:#6ea3e6;--info:#a0a3a8;--ok:#5cc078;--warn:#e0b54a;--bad:#ef6f68}
*{box-sizing:border-box}body{margin:0}
input[name=theme]{position:fixed;top:0;right:0;opacity:0;pointer-events:none}
.theme{position:fixed;top:.6rem;right:.8rem;font:12px system-ui,sans-serif;z-index:2}
.theme label{cursor:pointer;padding:.2rem .5rem;border:1px solid #8884;
border-radius:999px;margin-left:.2rem;background:#8881}
.page{background:var(--bg);color:var(--fg);min-height:100vh;font:15px/1.55 system-ui,-apple-system,"Segoe UI",sans-serif;
padding:2rem 1rem 4rem}
main{max-width:980px;margin:0 auto}h1{font-size:1.7rem;margin:.2rem 0 1rem}h2{margin-top:2.2rem;
border-bottom:1px solid var(--line);padding-bottom:.3rem}a{color:var(--p3)}
code,pre{font:13px/1.45 ui-monospace,SFMono-Regular,Consolas,monospace}code{background:var(--code);padding:.05rem .3rem;
border-radius:4px}pre{background:var(--code);padding:.7rem .9rem;border-radius:6px;overflow:auto;white-space:pre}
table{border-collapse:collapse;width:100%;margin:.6rem 0}th,td{text-align:left;padding:.35rem .5rem;
border-bottom:1px solid var(--line);vertical-align:top;overflow-wrap:anywhere}
th{width:11rem}th{color:var(--muted);font-weight:600}
.draft{border:1px solid var(--warn);color:var(--warn);padding:.5rem .8rem;border-radius:6px;margin-bottom:1rem}
.badge{display:inline-block;min-width:2.6rem;text-align:center;padding:.05rem .45rem;border-radius:4px;color:#fff;
font-weight:700;font-size:12px}.b-P0{background:var(--p0)}.b-P1{background:var(--p1)}.b-P2{background:var(--p2)}
.b-P3{background:var(--p3)}.b-Info{background:var(--info)}
.tiles{display:flex;gap:.6rem;flex-wrap:wrap;margin:1rem 0}.tile{background:var(--card);border:1px solid var(--line);
border-radius:8px;padding:.6rem .9rem;min-width:7.5rem}.tile b{display:block;font-size:1.5rem}
details.finding{background:var(--card);border:1px solid var(--line);border-radius:8px;margin:.7rem 0;padding:.2rem .9rem}
details.finding>summary{cursor:pointer;padding:.5rem 0;font-weight:600;list-style-position:outside}
.meta{color:var(--muted);font-weight:400;font-size:13px}
ol.trace{list-style:none;padding:0;margin:.4rem 0}ol.trace li{position:relative;padding:.3rem .6rem .3rem 1.6rem;
border-left:2px solid var(--line);margin-left:.5rem}ol.trace li:before{content:"→";position:absolute;left:.35rem;
color:var(--muted)}ol.trace li:first-child:before{content:"●"}ol.trace li:last-child{border-left-color:var(--p0)}
pre.diff span{display:block;min-width:100%;width:max-content}.d-add{background:var(--add)}.d-del{background:var(--del)}.d-hunk{background:var(--hunk);
color:var(--muted)}.ok{color:var(--ok)}.warn{color:var(--warn)}.bad{color:var(--bad)}
footer{margin-top:3rem;color:var(--muted);font-size:13px}
@media print{.theme{display:none}details.finding{break-inside:avoid}details.finding:not([open])>*:not(summary){display:block}}
"""


def _h(value) -> str:
    import html as _html
    return _html.escape("" if value is None else str(value), quote=True)


def _html_link(url) -> str:
    u = str(url or "").strip()
    if re.match(r"^https?://[^\s\"'<>]+$", u):
        return '<a href="%s" rel="noopener noreferrer nofollow">%s</a>' % (_h(u), _h(u))
    return _h(u)


def _html_patch(out: Path, patch: dict) -> str:
    if not patch:
        return ""
    parts = ["<h4>Patch</h4>"]
    if patch.get("ok"):
        parts.append('<p class="ok">✔ <code>%s</code> applies cleanly to the audited tree (%d hunk(s) in %s). '
                     'Review before applying.</p>' % (_h(patch.get("path")), patch.get("hunks", 0),
                                                      ", ".join("<code>%s</code>" % _h(x) for x in patch.get("files", []))))
    else:
        parts.append('<p class="bad">✘ <code>%s</code> does not apply: %s</p>' % (
            _h(patch.get("path")), _h("; ".join(patch.get("errors") or ["unknown error"]))))
    p = None
    if patch.get("path"):
        try:
            out_root = out.resolve()
            cand = (out_root / str(patch.get("path"))).resolve()
            if out_root in cand.parents and cand.is_file():
                p = cand
        except (OSError, ValueError):
            p = None
    if p is not None:
        body = read_text(p, limit=PATCH_MAX_BYTES).rstrip("\n").splitlines()
        if len(body) > PATCH_INLINE_LINES:
            parts.append("<p class=\"meta\">%d lines; see <code>%s</code>.</p>" % (len(body), _h(patch.get("path"))))
        else:
            rows = []
            for ln in body:
                cls = ("d-hunk" if ln.startswith("@@") else "d-add" if ln.startswith("+") and not ln.startswith("+++")
                       else "d-del" if ln.startswith("-") and not ln.startswith("---") else "")
                rows.append('<span class="%s">%s</span>' % (cls, _h(ln) or " ") if cls else "<span>%s</span>" % (
                    _h(ln) or " "))
            parts.append('<pre class="diff">%s</pre>' % "".join(rows))
    return "\n".join(parts)


def _html_finding(f: dict, out: Path, patch_target: Path) -> str:
    fid, pr = str(f.get("id") or "F-???"), str(f.get("priority") or "?")
    cvss = f.get("cvss4") if isinstance(f.get("cvss4"), dict) else {}
    locs = [l for l in (f.get("locations") or []) if isinstance(l, dict)]
    rows = [("Severity / priority", '<span class="badge b-%s">%s</span> %s' % (_h(pr), _h(pr), _h(PRIORITY_LABEL.get(pr, "?")))),
            ("CVSS v4.0", ("<code>%s</code> → <b>%s</b>" % (_h(cvss.get("vector")), _h(cvss.get("score", "?"))))
             if cvss.get("vector") else "not scored"),
            ("Status / confidence", "%s / %s" % (_h(f.get("status", "?")), _h(f.get("confidence", "?")))),
            ("CWE", _h(", ".join(f.get("cwe") or []) or "?")),
            ("OWASP Top 10:2025", _h(", ".join(f.get("owasp_top10_2025") or []) or "-")),
            ("ASVS 5.0", _h(", ".join(f.get("asvs") or []) or "-")),
            ("Component / exposure", "%s / %s" % (_h(f.get("component") or "-"), _h(f.get("exposure") or "-")))]
    parts = ['<details class="finding" id="%s"%s>' % (_h(fid), " open" if pr in ("P0", "P1") else ""),
             '<summary><span class="badge b-%s">%s</span> %s — %s <span class="meta">%s · %s</span></summary>' % (
                 _h(pr), _h(pr), _h(fid), _h(f.get("title")), _h(f.get("status", "?")), _h(f.get("confidence", "?"))),
             "<table>" + "".join("<tr><th>%s</th><td>%s</td></tr>" % (k, v) for k, v in rows) + "</table>"]
    if f.get("summary"):
        parts.append("<p>%s</p>" % _h(f["summary"]))
    parts.append("<h4>Evidence</h4>")
    for l in locs:
        parts.append("<p><code>%s:%s</code>%s</p>" % (_h(l.get("file", "?")), _h(l.get("line", "?")),
                                                     (" <span class=\"meta\">%s</span>" % _h(l["symbol"])) if l.get("symbol") else ""))
        if l.get("snippet"):
            parts.append("<pre>%s</pre>" % _h(l["snippet"]))
    trace = [t for t in (f.get("trace") or []) if str(t).strip()]
    if trace:
        parts.append('<p class="meta">Source → sink</p><ol class="trace">%s</ol>' % "".join(
            "<li>%s</li>" % _h(t) for t in trace))
    for label, key in (("Preconditions", "preconditions"), ("Tool evidence", "tool_evidence"),
                       ("Refutation attempted (Pass B)", "refutation_attempted")):
        if f.get(key):
            parts.append("<p><b>%s:</b> %s</p>" % (label, _h(f[key])))
    parts.append("<h4>Impact</h4><p>%s</p>" % _h(f.get("impact") or "TBD"))
    parts.append("<h4>Proof of concept</h4><pre>%s</pre>" % _h(f.get("poc") or "Static analysis only, not executed."))
    if f.get("status") != "Confirmed" or f.get("validation_plan"):
        parts.append("<h4>Validation plan</h4><p>%s</p>" % _h(
            f.get("validation_plan") or "TBD — the local or staging check that would confirm or disprove this."))
    parts.append("<h4>Fix</h4><p>%s</p>" % _h(f.get("fix") or "TBD"))
    if f.get("regression_test"):
        parts.append("<p><b>Regression test:</b> %s</p>" % _h(f["regression_test"]))
    parts.append(_html_patch(out, check_finding_patch(f, out, patch_target)))
    refs = f.get("references") or []
    if refs:
        parts.append("<h4>References</h4><ul>%s</ul>" % "".join("<li>%s</li>" % _html_link(r) for r in refs))
    parts.append("</details>")
    return "\n".join(p for p in parts if p)


def render_report_html(data: dict, out: Path) -> str:
    """REPORT.html from findings.json + coverage.json. Every value is HTML-escaped (repo text is untrusted);
    a CSP meta tag forbids scripts and remote loads, so the file is safe to open and to attach to a ticket."""
    meta = data.get("meta") or {}
    findings = [f for f in (data.get("findings") or []) if isinstance(f, dict)]
    findings.sort(key=lambda f: (PRIORITIES.index(f.get("priority")) if f.get("priority") in PRIORITIES else 9,
                                 str(f.get("id"))))
    counts = {p: sum(1 for f in findings if f.get("priority") == p) for p in PRIORITIES}
    project = meta.get("project") or Path(str(meta.get("target") or ".")).name
    patch_target = comparison_target(data, out)
    b = ['<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">',
         '<meta http-equiv="Content-Security-Policy" content="%s">' % HTML_CSP,
         '<meta name="viewport" content="width=device-width, initial-scale=1">',
         '<meta name="referrer" content="no-referrer">',
         "<title>Security Audit Report — %s</title><style>%s</style></head><body>" % (_h(project), HTML_CSS),
         '<input type="radio" name="theme" id="t-auto" checked><input type="radio" name="theme" id="t-light">'
         '<input type="radio" name="theme" id="t-dark">'
         '<div class="theme"><label for="t-auto">auto</label><label for="t-light">light</label>'
         '<label for="t-dark">dark</label></div>',
         '<div class="page"><main>',
         "<h1>Security Audit Report — %s</h1>" % _h(project)]
    if meta.get("status") != "final":
        b.append('<div class="draft"><b>DRAFT</b> — audit in progress; generated from <code>findings.json</code>.</div>')
    b.append("<table>" + "".join("<tr><th>%s</th><td>%s</td></tr>" % (k, v) for k, v in (
        ("Date", _h(meta.get("date") or "?")), ("Mode", _h(meta.get("mode") or "?")),
        ("Target", "<code>%s</code>" % _h(meta.get("target") or "?")),
        ("Commit / version", "<code>%s</code>" % _h(meta.get("commit") or "?")),
        ("Auditor", _h(meta.get("auditor") or "LLM-assisted — human review recommended before acting on P0/P1")),
        ("Dynamic testing", _h(meta.get("dynamic") or "no")))) + "</table>")
    b.append("<h2>Summary</h2>")
    b.append('<div class="tiles">' + "".join(
        '<div class="tile"><span class="badge b-%s">%s</span><b>%d</b>%s</div>' % (
            p, p, counts[p], _h(PRIORITY_LABEL[p])) for p in PRIORITIES) + "</div>")
    summary = (meta.get("executive_summary") or "").strip()
    if summary:
        b.append("<p>%s</p>" % _h(summary))
    top = [f for f in findings if f.get("priority") in ("P0", "P1")]
    b.append("<h2>Top risks</h2>")
    if top:
        b.append("<ol>" + "".join('<li><a href="#%s">%s</a> — %s</li>' % (
            _h(f.get("id")), _h(f.get("id")), _h(f.get("title"))) for f in top) + "</ol>")
    else:
        b.append("<p>No P0/P1 findings recorded. Confirm this is not an artefact of missing coverage.</p>")
    b.append("<h2>Findings (%d)</h2>" % len(findings))
    b += [_html_finding(f, out, patch_target) for f in findings] or ["<p>No findings recorded.</p>"]
    cov = load_coverage(out) or {}
    comps = [c for c in cov.get("components") or [] if isinstance(c, dict)]
    b.append("<h2>Coverage ledger</h2>")
    if comps:
        cc = coverage_counts(out)
        b.append('<p>%d component(s): <span class="ok">%d full</span>, %d skimmed, '
                 '<span class="warn">%d not reviewed</span>, %d out of scope.</p>' % (
                     len(comps), cc.get("full", 0), cc.get("skimmed", 0), cc.get("not_reviewed", 0),
                     cc.get("out_of_scope", 0)))
        b.append("<table><tr><th>Component</th><th>Kind</th><th>Status</th><th>Reason / notes</th></tr>" + "".join(
            "<tr><td><code>%s</code></td><td>%s</td><td class=\"%s\">%s</td><td>%s</td></tr>" % (
                _h(c.get("path")), _h(c.get("kind") or "-"),
                {"full": "ok", "not-reviewed": "warn"}.get(normalize_coverage_status(c.get("status")), ""),
                _h(c.get("status") or "?"), _h(c.get("reason") or c.get("notes") or ""))
            for c in comps) + "</table>")
    else:
        b.append("<p>No <code>coverage.json</code> yet; run <code>audit.py init</code>.</p>")
    b.append('<footer>Generated %s by securityaiaudit <code>audit.py %s</code> from <code>findings.json</code>. '
             "Static report: no scripts, no external assets. Findings are evidence-gated by "
             "<code>audit.py validate</code>; review before acting.</footer>" % (_h(iso_now()), _h(VERSION)))
    b.append("</main></div></body></html>")
    return "\n".join(b) + "\n"


def render_all(out: Path, data: dict, write_report: bool = True, html: bool = False) -> None:
    meta = data.get("meta") or {}
    findings = [f for f in (data.get("findings") or []) if isinstance(f, dict)]
    (out / "findings").mkdir(parents=True, exist_ok=True)
    protect_dir(out)
    protect_dir(out / "findings")
    patch_target = comparison_target(data, out)
    for f in findings:
        if f.get("id"):
            write_text(out / "findings" / (str(f["id"]) + ".md"),
                       render_finding_md(f, check_finding_patch(f, out, patch_target), out))
    save_json(out / "findings.sarif", render_sarif(data))
    write_text(out / NEEDS_VALIDATION_MD, render_needs_validation_md(data))
    if write_report:
        write_text(out / "REPORT.md", render_report_md(data, out))
    if html:
        write_text(out / REPORT_HTML, render_report_html(data, out))


def cmd_render(args) -> int:
    target = resolve_target(args)
    out = find_report_dir(target, args.out)
    data = load_json(out / "findings.json", None)
    if data is None:
        print("error: %s/findings.json not found; run init first" % out, file=sys.stderr)
        return 2
    if not isinstance(data, dict):
        print("error: %s/findings.json must contain a JSON object" % out, file=sys.stderr)
        return 2
    sync_coverage_md(out)
    render_all(out, data, write_report=not args.no_report, html=args.html)
    if (out / "coverage.md").is_file():
        render_coverage_from_scan(out)
    target = resolve_report_target(out, data, target)
    val = validate_findings(data, target, out, strict=False)
    save_json(out / "summary.json", build_summary(out, target, data, val))
    state = load_state(out)
    save_state(out, target, state.get("mode", "standard"), {"phase": "rendered"})
    print("Rendered %d finding file(s) and REPORT.md%s in %s" % (
        len(data.get("findings") or []), (" + " + REPORT_HTML) if args.html else "", out))
    return 0
