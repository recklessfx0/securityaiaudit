"""audit_lib.intake: init / detect / modules commands and the owner intake questionnaire.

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
# init / detect / modules
# ---------------------------------------------------------------------------

def find_pack() -> Path:
    candidates = [PACK_DIR,
                  PACK_ROOT / ".claude" / "security-audit",
                  Path.home() / ".claude" / "security-audit"]
    for c in candidates:
        if (c / "00-methodology.md").is_file():
            return c
    return PACK_DIR


def cmd_detect(args) -> int:
    target = resolve_target(args)
    out = find_report_dir(target, args.out)
    inv = detect_inventory(target, args.mode)
    if args.write:
        out.mkdir(parents=True, exist_ok=True)
        protect_dir(out)
        save_json(out / "inventory.json", inv)
        write_text(out / "inventory.md", render_inventory_md(inv))
    if args.json:
        print(json.dumps(inv, indent=2, ensure_ascii=False))
        return 0
    print("Target: %s" % target)
    print("Detected: " + (", ".join(x["label"] for x in inv["languages"]) or "no language") +
          ((" | " + ", ".join(x["label"] for x in inv["frameworks"])) if inv["frameworks"] else ""))
    print("Files: %d (%s), entry points: %d, route hints: %d, risky files: %d" % (
        inv["stats"]["files"], human_bytes(inv["stats"]["bytes"]), len(inv["entrypoints"]["files"]),
        len(inv["entrypoints"]["routes"]), len(inv["risky_files"])))
    print("Modules to load:")
    for m in inv["modules"]:
        print("  - %s  (%s)" % (m["display"], m["why"]))
    if inv.get("hotspots"):
        print("Hotspots (read first; %d scored of %d code files):" % (
            inv["hotspot_stats"]["scored"], inv["hotspot_stats"]["considered"]))
        for h in inv["hotspots"][:5]:
            print("  %3d  %s%s" % (h["score"], h["path"], ("  [" + ", ".join(h["sinks"][:3]) + "]") if h["sinks"] else ""))
    if args.write:
        print("Wrote: %s" % (out / "inventory.json"))
        print("Wrote: %s" % (out / "inventory.md"))
    else:
        print("(use --write to save inventory.json/inventory.md)")
    return 0


def cmd_modules(args) -> int:
    target = resolve_target(args)
    inv = detect_inventory(target, args.mode, hotspots=False)  # fast path: no per-file scoring
    if args.json:
        print(json.dumps({"target": inv["target"], "languages": inv["languages"],
                          "frameworks": inv["frameworks"], "databases": inv.get("databases", []),
                          "modules": inv["modules"],
                          "unknowns": inv.get("unknowns", {}),
                          "conditional": inv.get("conditional", [])},
                         indent=2, ensure_ascii=False))
        return 0
    print("Target: %s" % target)
    print("Languages: " + (", ".join(x["label"] for x in inv["languages"]) or "none detected"))
    print("Frameworks: " + (", ".join(x["label"] for x in inv["frameworks"]) or "none detected"))
    print("Databases: " + (", ".join(x["label"] for x in inv.get("databases", [])) or "none detected"))
    print("Caching: " + (", ".join(inv.get("caching") or []) or "none detected"))
    unknowns = inv.get("unknowns") or {}
    if unknowns:
        parts = []
        for kind in ("languages", "frameworks", "manifests"):
            for x in unknowns.get(kind) or []:
                parts.append(x.get("label") or x.get("manifest") or "?")
        print("Unknown/unsupported: " + ", ".join(sorted(set(parts))))
        print("  Run `audit.py learn --from-report` to draft a module/issue proposal.")
    print("")
    print("Read these modules, in this order (nothing else from the pack):")
    for m in inv["modules"]:
        print("  %s" % m["display"])
        print("      %s" % m["why"])
    if inv.get("conditional"):
        print("")
        print("Conditional (only when the user names an authorised URL/environment):")
        for m in inv["conditional"]:
            print("  %s - %s" % (m["path"], m.get("why", "")))
    return 0


def cmd_tools(args) -> int:
    index = load_tools_index()
    platform = current_platform() if not getattr(args, "all_platforms", False) else None
    tools = []
    for entry in index["tools"]:
        if platform and not tool_supports_platform(entry, platform):
            continue
        if args.category and entry.get("category") != args.category:
            continue
        if args.auto_only and not entry.get("auto"):
            continue
        row = dict(entry)
        row["installed"] = tool_installed(entry)
        if args.installed and not row["installed"]:
            continue
        tools.append(row)
    if args.consent:
        print(index.get("consent", {}).get("prompt", ""))
        print("")
        print("Agent rule: " + index.get("consent", {}).get("agent_rule", ""))
        return 0
    if args.markdown:
        print("| Tool | Category | Platforms | Installed here | Network | Risk | Auto |")
        print("|---|---|---|---|---|---|---|")
        for t in tools:
            print("| [%s](%s) | %s | %s | %s | %s | %s | %s |" % (
                t["name"], t.get("url", ""), t.get("category", ""),
                ", ".join(t.get("platforms") or []), "yes" if t["installed"] else "no",
                "yes" if t.get("network") else "no", t.get("risk", ""), "yes" if t.get("auto") else "no"))
        return 0
    if args.json:
        print(json.dumps({"platform": platform or "all", "consent": index.get("consent", {}), "tools": tools},
                         indent=2, ensure_ascii=False))
        return 0
    print("Platform: %s" % (platform or "all"))
    print("External tools are optional. None is installed or run automatically; the owner must approve before a scan.")
    print("")
    print("%-22s %-13s %-9s %-7s %s" % ("TOOL", "CATEGORY", "INSTALLED", "AUTO", "PLATFORMS"))
    for t in tools:
        print("%-22s %-13s %-9s %-7s %s" % (
            t["id"], t.get("category", ""), "yes" if t["installed"] else "no",
            "yes" if t.get("auto") else "manual", ", ".join(t.get("platforms") or [])))
    print("")
    print("Show the owner the proposed tools before running them, then use:")
    print("  audit.py scan <target> --run --tools <id,id>    # after approval")
    print("  audit.py scan <target> --run --yes               # approve all applicable tools")
    print("  audit.py scan <target> --native-only             # built-in sweeps only")
    print("Details: audit.py tools --json | --markdown | --consent")
    return 0


# ---------------------------------------------------------------------------
# owner intake questionnaire (questions.md)
# ---------------------------------------------------------------------------

QUESTIONS_MD = "questions.md"
INTAKE_MODES = ("standard", "deep")
INTAKE_UNANSWERED = "_(unanswered)_"
INTAKE_MAX = 8


def _labels(items) -> list:
    return [x.get("label", x.get("id", "?")) if isinstance(x, dict) else str(x) for x in items or []]


def build_intake_questions(inv: dict) -> list:
    """5-8 owner questions, worded for the detected stack, about what code cannot tell an auditor."""
    frameworks = _labels(inv.get("frameworks"))
    languages = _labels(inv.get("languages"))
    stack = ", ".join(frameworks or languages) or "not detected"
    trust = set(inv.get("trust_boundaries") or [])
    stores = list(OrderedDict.fromkeys(_labels(inv.get("databases")) + list(inv.get("data_stores") or [])))
    routes = len((inv.get("entrypoints") or {}).get("routes") or [])
    rule_ids = {r.get("id") for r in inv.get("rules") or [] if isinstance(r, dict)}
    comps = [c["path"] for c in inv.get("components") or [] if isinstance(c, dict) and c.get("path")]
    deploy_files = [f for f in (inv.get("ci_cd") or []) if re.search(r"docker|compose|\.tf$|workflows|gitlab|jenkins", f, re.I)]
    q = []

    auth_hint = "the identity provider in use" if "identity provider" in trust else "sessions, tokens or API keys"
    q.append(("auth", "Authentication and roles",
              "How do users and services authenticate to the application (detected stack: %s; for example %s)? "
              "Which roles or permission levels exist, who can grant the highest one, and are there "
              "unauthenticated endpoints that are meant to be public?" % (stack, auth_hint),
              "Authorisation findings depend on the intended access model; code shows what is checked, not what "
              "should be (`06-authn-authz-session.md`)."))
    q.append(("tenancy", "Multi-tenancy and data ownership",
              "Does one deployment serve several customers, organisations or users whose data must stay separate? "
              "If so, what scopes a record to its owner%s, and is any data intentionally shared?"
              % ((" in " + ", ".join(stores[:3])) if stores else ""),
              "Object-level authorisation (BOLA/IDOR) can only be judged against the intended ownership rule."))
    q.append(("scope", "Scope and exclusions",
              "Which paths are not deployed or are out of scope (legacy code, vendored copies, examples, internal "
              "tools)?%s Is anything in scope that is not in this repository (separate services, infrastructure)?"
              % ((" Top-level components detected: " + ", ".join("`%s/`" % c for c in comps[:8]) + ".") if comps else ""),
              "Every out-of-scope row in `coverage.json` needs a reason; the owner's answer is that reason."))
    q.append(("deployment", "Deployment and exposure",
              "How is it deployed and exposed: internet-facing or internal only, behind which proxy, WAF or CDN, "
              "and which branch or configuration is production?%s Are debug modes and admin interfaces disabled "
              "there?" % ((" Deployment files detected: " + ", ".join("`%s`" % f for f in deploy_files[:4]) + ".")
                          if deploy_files else ""),
              "Exposure decides priority: the same bug is P1 on the internet and P3 behind a VPN."))
    q.append(("compliance", "Data and compliance",
              "Which personal, health or payment data does it process, and which rules or targets apply (GDPR, "
              "PCI DSS, HIPAA, SOC 2, ISO 27001, others)?%s"
              % (" A payment integration was detected: is card data ever handled directly?"
                 if "third-party payments" in trust else ""),
              "Sets the compliance lens (`15-privacy-compliance.md`) and which data-exposure findings matter most."))
    if "llm" in rule_ids or "LLM provider" in trust:
        q.append(("llm", "LLM / agent capabilities",
                  "What can the LLM or agent features do: which tools, data sources and actions can they reach, and "
                  "who can influence their input (users, documents, web pages, other systems)?",
                  "Prompt-injection impact is bounded by the agent's tools and data (`11-llm-ai-agents.md`)."))
    if "webhooks / queues" in trust or "messaging / community platform" in trust or routes >= 25:
        q.append(("integrations", "Inbound integrations",
                  "Which inbound webhooks, callbacks, queues or bot events does it accept%s, and how is each "
                  "authenticated (signature, shared secret, mTLS, IP allow-list)?"
                  % ((" (%d routes were detected)" % routes) if routes else ""),
                  "Unauthenticated callbacks are a common way past the main auth layer."))
    q.append(("concerns", "Known risks and earlier work",
              "Are there accepted risks, earlier audits or pentests, known incidents, or areas you are most "
              "worried about? Anything the auditor should not touch?",
              "Lets the audit start where the owner already sees risk, and avoids re-reporting accepted risks."))
    return q[:INTAKE_MAX]


def render_questions_md(inv: dict) -> str:
    qs = build_intake_questions(inv)
    lines = ["# Owner intake — %s" % Path(inv.get("target", ".")).name, "",
             "Ask the owner these questions before the deep dive and replace each question's unanswered marker "
             "with the owner's answer. \"Unknown\" or \"n/a — <why>\" is a valid answer; a guess is not. The auditor "
             "never fills these from the code. `audit.py status` tracks which are still open, and the report lists "
             "the answers as the audit basis.", "",
             "Generated by `audit.py init` from the detected stack (%s)." % (
                 ", ".join(_labels(inv.get("frameworks")) or _labels(inv.get("languages"))) or "not detected"), ""]
    for n, (key, title, question, why) in enumerate(qs, 1):
        lines += ["## Q%d. %s" % (n, title), "<!-- id: %s -->" % key, "", question, "", "> Why: " + why, "",
                  "**Answer:**", "", INTAKE_UNANSWERED, ""]
    return "\n".join(lines)


def parse_questions_md(text: str) -> list:
    """[{n, id, title, answer, answered}] from questions.md; tolerant of hand edits around the markers."""
    out = []
    blocks = re.split(r"(?m)^## Q(\d+)\.\s*", text)
    for i in range(1, len(blocks) - 1, 2):
        n, body = int(blocks[i]), blocks[i + 1]
        title = body.splitlines()[0].strip() if body.strip() else ""
        m = re.search(r"<!--\s*id:\s*([\w-]+)\s*-->", body)
        ans = ""
        a = re.search(r"\*\*Answer:\*\*(.*)", body, re.S)
        if a:
            ans = re.sub(r"<!--.*?-->", "", a.group(1), flags=re.S).strip()
        answered = bool(ans) and ans != INTAKE_UNANSWERED and not re.fullmatch(r"(?i)(todo|tbd|\?+|-+)\.?", ans)
        out.append({"n": n, "id": m.group(1) if m else "q%d" % n, "title": title,
                    "answer": ans if answered else "", "answered": answered})
    return out


def intake_state(out: Path, mode: str = None) -> dict:
    """None when no questionnaire applies; else counts plus the open question numbers."""
    path = out / QUESTIONS_MD
    if not path.is_file():
        if mode in INTAKE_MODES:
            return {"file": QUESTIONS_MD, "exists": False, "questions": 0, "answered": 0, "open": []}
        return None
    qs = parse_questions_md(read_text(path))
    return {"file": QUESTIONS_MD, "exists": True, "questions": len(qs),
            "answered": sum(1 for x in qs if x["answered"]),
            "open": ["Q%d" % x["n"] for x in qs if not x["answered"]]}


def cmd_init(args) -> int:
    target = resolve_target(args)
    out = find_report_dir(target, args.out)
    inv = detect_inventory(target, args.mode)
    out.mkdir(parents=True, exist_ok=True)
    (out / "findings").mkdir(exist_ok=True)
    (out / "raw").mkdir(exist_ok=True)
    protect_dir(out)
    protect_dir(out / "findings")
    protect_dir(out / "raw")

    findings_path = out / "findings.json"
    existing = load_json(findings_path, None)
    if findings_path.is_file() and existing is None:
        print("error: %s exists but is not valid JSON; fix or move it before init" % findings_path, file=sys.stderr)
        return 1
    if existing is not None and not isinstance(existing, dict):
        print("error: %s must contain a JSON object" % findings_path, file=sys.stderr)
        return 1
    if existing and existing.get("findings") and not args.force:
        print("note: preserving the %d existing finding(s) in %s" % (len(existing["findings"]), findings_path))
    if existing and args.force:
        backup = findings_path.with_name("findings.json.bak-" + datetime.now().strftime("%Y%m%d-%H%M%S"))
        shutil.copy2(findings_path, backup)
        print("note: backed up existing findings to %s" % backup.name)
    if existing and not args.force and isinstance(existing.get("meta"), dict):
        if existing["meta"].get("mode") != args.mode:
            existing["meta"]["mode"] = args.mode
            save_json(findings_path, existing)

    save_json(out / "inventory.json", inv)
    write_text(out / "inventory.md", render_inventory_md(inv))
    cov = seed_coverage(out, inv, force=args.force)
    save_coverage(out, cov)
    if not (out / "coverage.md").exists() or args.force:
        write_text(out / "coverage.md", render_coverage_md(inv, cov))
    sync_coverage_md(out)
    threat_model = PACK_DIR / "templates" / "threat-model.md"
    if threat_model.is_file() and (not (out / "threat-model.md").exists() or args.force):
        write_text(out / "threat-model.md", read_text(threat_model))
    if args.mode in INTAKE_MODES:
        qpath = out / QUESTIONS_MD
        if qpath.exists() and args.force and any(x["answered"] for x in parse_questions_md(read_text(qpath))):
            shutil.copy2(qpath, qpath.with_name(QUESTIONS_MD + ".bak-" + datetime.now().strftime("%Y%m%d-%H%M%S")))
        if not qpath.exists() or args.force:
            write_text(qpath, render_questions_md(inv))

    if not existing or args.force:
        data = {
            "schema": SCHEMA_ID,
            "meta": {
                "project": target.name or "project",
                "date": today(),
                "mode": args.mode,
                "commit": inv["git"]["commit"],
                "target": str(target),
                "auditor": "LLM-assisted (model: <name>) — human review recommended before acting on P0/P1",
                "model": "",
                "tools": [],
                "dynamic": "no",
                "language": "en",
                "status": "draft",
                "scope": [str(target)],
                "out_of_scope": ["the audit pack itself", "previously generated reports"],
                "executive_summary": "",
                "positive_observations": [],
                "compliance": [],
                "residual_risk": "",
            },
            "findings": [],
        }
        save_json(findings_path, data)
    save_state(out, target, args.mode)
    if not (out / "REPORT.md").exists() or args.force:
        render_all(out, load_json(findings_path, {"meta": {}, "findings": []}), write_report=True)

    print("Initialised %s" % out)
    print("  findings.json   structured findings (edit this, not REPORT.md)")
    print("  inventory.json  stack/entry-point evidence")
    print("  coverage.json   coverage ledger (source of truth; update with `audit.py coverage --set`)")
    print("  coverage.md     coverage ledger rendered from coverage.json")
    print("  threat-model.md STRIDE skeleton (fill the top 3 assets)")
    if args.mode in INTAKE_MODES:
        print("  questions.md    owner intake questions (ask the owner; record answers, never guess)")
    print("  raw/            scanner output")
    print("  .audit-state.json")
    print("")
    print("Next: python3 %s scan --offline" % AUDIT_PY.as_posix())
    return 0
