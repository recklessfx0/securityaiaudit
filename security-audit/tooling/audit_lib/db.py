"""audit_lib.db: static database lane (engines, caching, candidates).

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

def detect_caching(tree: Tree) -> list:
    checks = [
        ("Redis", ["package.json"], ["ioredis", "\"redis\""]),
        ("Valkey", ["package.json", "requirements.txt"], ["valkey"]),
        ("Memcached", ["package.json", "requirements.txt", "composer.json"], ["memcached", "pymemcache"]),
        ("HTTP/CDN cache", ["package.json", "composer.json", "nginx.conf"], ["cloudflare", "fastly", "varnish", "cache-control"]),
    ]
    hits = []
    for label, manifests, needles in checks:
        for manifest in manifests:
            if tree.has_file(manifest) and tree.contains(manifest, [re.escape(n) for n in needles]):
                hits.append(label)
                break
    for name, label in (("redis.conf", "Redis"), ("sentinel.conf", "Redis"), ("valkey.conf", "Valkey"), ("memcached.conf", "Memcached")):
        if tree.has_file(name):
            hits.append(label)
    return list(OrderedDict.fromkeys(hits))


def detect_database_engines(tree: Tree, index: dict) -> list:
    engines = []
    for rule in index.get("databases", []):
        if eval_condition(rule.get("match", {}), tree):
            engines.append({
                "id": rule["id"], "label": rule.get("label", rule["id"]),
                "path": rule["path"], "confidence": "high",
                "evidence": collect_evidence(rule.get("match", {}), tree)[:4],
            })
    return engines


def _db_candidate(cands, seen, engine, category, severity, title, why, rel, line, snippet, module):
    key = (title, rel, line)
    if key in seen:
        return
    seen.add(key)
    cands.append({
        "id": "DB-%03d" % (len(cands) + 1),
        "engine": engine or "mixed",
        "category": category,
        "severity_hint": severity,
        "title": title,
        "why": why,
        "file": rel,
        "line": line,
        "evidence": redact_matches(str(snippet)[:240]),
        "module": module,
        "status": "candidate",
    })


def db_scan(target: Path) -> dict:
    tree = Tree(target)
    index = load_modules_index()
    engines = detect_database_engines(tree, index)
    engine_ids = {e["id"] for e in engines}
    schema_files, config_files, code_files = [], [], []
    for pattern in DB_SCHEMA_PATTERNS:
        for rel in tree.matching_files(pattern, limit=500):
            if rel not in schema_files:
                schema_files.append(rel)
    for pattern in DB_CONFIG_NAMES:
        for rel in tree.matching_files(pattern, limit=100):
            if rel not in config_files:
                config_files.append(rel)
    for rel in tree.files:
        ext = rel.rsplit(".", 1)[-1].lower() if "." in rel else ""
        if ext in {"php", "py", "js", "jsx", "ts", "tsx", "rb", "java", "kt", "cs", "go", "rs"}:
            code_files.append(rel)
            if len(code_files) >= 5000:
                break
    candidates, seen = [], set()
    for rel in schema_files + config_files:
        path = target / rel
        if not is_text_file(path):
            continue
        text = read_text(path, limit=1_500_000)
        lower = text.lower()
        for cid, category, severity, rx, title, why, module in DB_LINE_CHECKS:
            for m in rx.finditer(text):
                line = text[:m.start()].count("\n") + 1
                snippet = text.splitlines()[line - 1] if line - 1 < len(text.splitlines()) else m.group(0)
                _db_candidate(candidates, seen, next((e["id"] for e in engines if e["path"] == module), ""),
                              category, severity, title, why, rel, line, snippet, module)
        # Statement-level table checks.
        for m in re.finditer(r"CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([\w.\"`]+)\s*\((.*?)\)\s*;", text, re.I | re.S):
            body = m.group(2)
            line = text[:m.start()].count("\n") + 1
            if "PRIMARY KEY" not in body.upper():
                _db_candidate(candidates, seen, "", "design", "High", "Table without a primary key",
                              "Tables need a primary key for identity, replication and safe updates.",
                              rel, line, m.group(0)[:200], "16-databases.md")
            if re.search(r"\b(?:price|amount|balance|total|cost|fee)\w*\b[^,]*\b(?:float|real|double)\b", body, re.I):
                _db_candidate(candidates, seen, "", "design", "Medium", "Floating-point money column",
                              "Use numeric/decimal or integer minor units for money.", rel, line, m.group(0)[:200], "16-databases.md")
            if re.search(r"\b(?:password|secret|token|ssn|card|iban)\b", body, re.I):
                _db_candidate(candidates, seen, "", "privacy", "Medium", "Sensitive column in table definition",
                              "Check encryption/tokenisation, masking, access control and retention.", rel, line, m.group(0)[:200], "15-privacy-compliance.md")
            if "ON DELETE CASCADE" in body.upper():
                _db_candidate(candidates, seen, "", "design", "Medium", "ON DELETE CASCADE in schema",
                              "Confirm cascading deletes cannot erase evidence or unrelated data.", rel, line, m.group(0)[:200], "16-databases.md")
        if "postgresql" in engine_ids or "postgres" in lower:
            for m in re.finditer(r"CREATE\s+(?:UNIQUE\s+)?INDEX\s+(?!CONCURRENTLY)([^;]+);", text, re.I):
                line = text[:m.start()].count("\n") + 1
                _db_candidate(candidates, seen, "postgresql", "migration-safety", "Medium",
                              "Non-concurrent index build in PostgreSQL migration",
                              "Can lock writes; use CREATE INDEX CONCURRENTLY on live tables.",
                              rel, line, m.group(0)[:200], "databases/postgresql.md")
        for m in re.finditer(r"ALTER\s+TABLE\s+[^;]+ADD\s+COLUMN\s+[^;]+NOT\s+NULL(?![^;]*DEFAULT)[^;]*;", text, re.I | re.S):
            line = text[:m.start()].count("\n") + 1
            _db_candidate(candidates, seen, "", "migration-safety", "High",
                          "ADD COLUMN NOT NULL without a default",
                          "Existing rows make the migration fail or rewrite/lock the table; use a backfill plan.",
                          rel, line, m.group(0)[:200], "16-databases.md")
        # File-specific config checks.
        for cid, category, severity, name, rx, title, why, module in DB_FILE_CHECKS:
            if rel.endswith(name):
                hit = False
                if rx is not None:
                    hit = bool(rx.search(text))
                elif name == "redis.conf":
                    hit = "requirepass" not in lower and "aclfile" not in lower and re.search(r"bind\s+0\.0\.0\.0|protected-mode\s+no", lower)
                elif name == "mongod.conf":
                    hit = "authorization: enabled" not in lower and "authorization: 'enabled'" not in lower and "authorization: \"enabled\"" not in lower
                if hit:
                    _db_candidate(candidates, seen, "", category, severity, title, why, rel, 1, text.splitlines()[0] if text.splitlines() else "", module)
    for rel in code_files:
        path = target / rel
        if not is_text_file(path):
            continue
        text = read_text(path, limit=1_000_000)
        for cid, category, severity, rx, title, why, module in DB_LINE_CHECKS:
            for m in rx.finditer(text):
                if category not in ("injection", "loading", "caching", "performance", "security"):
                    continue
                line = text[:m.start()].count("\n") + 1
                snippet = text.splitlines()[line - 1] if line - 1 < len(text.splitlines()) else m.group(0)
                _db_candidate(candidates, seen, "", category, severity, title, why, rel, line, snippet, module)
        if re.search(r"for\s+.+:\s*\n(?:\s+.+\n){0,3}\s+.*\.(?:query|find|fetch|execute)\s*\(", text):
            _db_candidate(candidates, seen, "", "loading", "Medium", "Possible N+1 query loop",
                          "A query inside a loop usually means N+1; batch/eager-load and verify query count.",
                          rel, 1, "loop with a query inside", "16-databases.md")
    # Cap and summarize.
    candidates = candidates[:500]
    counts = Counter(c["category"] for c in candidates)
    return {
        "schema": 1,
        "generated": iso_now(),
        "target": str(target),
        "engines": engines,
        "caching": detect_caching(tree),
        "schema_files": schema_files[:200],
        "config_files": config_files[:200],
        "candidates": candidates,
        "counts": dict(counts),
        "files_scanned": len(schema_files) + len(config_files) + len(code_files),
    }


def render_db_audit_md(report: dict) -> str:
    lines = ["# Database audit — static candidates", ""]
    lines.append("Target: `%s` · Generated: %s" % (report["target"], report["generated"]))
    lines.append("")
    lines.append("> These are **candidates**, not findings. Confirm each with REFUTE and record it with "
                 "`audit.py new-finding`; do not run destructive SQL.")
    lines.append("")
    lines.append("## Engines and caching")
    lines.append("")
    lines.append("- Engines: " + (", ".join(e["label"] for e in report["engines"]) or "none detected"))
    lines.append("- Caching: " + (", ".join(report.get("caching") or []) or "none detected"))
    lines.append("- Files: %d" % report["files_scanned"])
    lines.append("")
    lines.append("## Candidates")
    lines.append("")
    if report["candidates"]:
        lines.append("| ID | Category | Hint | Location | Check | Module |")
        lines.append("|---|---|---|---|---|---|")
        for c in report["candidates"]:
            lines.append("| %s | %s | %s | `%s:%s` | %s | `%s` |" % (
                c["id"], c["category"], c["severity_hint"], c["file"], c["line"], c["title"], c["module"]))
        lines.append("")
        lines.append("Evidence snippets are in `db-audit.json`. Review the surrounding schema/query/config before reporting.")
    else:
        lines.append("No static candidates found. This does not prove the database is safe; review the engine module and coverage.")
    lines.append("")
    return "\n".join(lines)


def cmd_db(args) -> int:
    target = resolve_target(args)
    out = find_report_dir(target, args.out)
    report = db_scan(target)
    out.mkdir(parents=True, exist_ok=True)
    protect_dir(out)
    save_json(out / "db-audit.json", report)
    write_text(out / "db-audit.md", render_db_audit_md(report))
    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 0
    print("Database audit candidates: %d" % len(report["candidates"]))
    print("Engines: " + (", ".join(e["label"] for e in report["engines"]) or "none detected"))
    print("Caching: " + (", ".join(report.get("caching") or []) or "none detected"))
    print("Files scanned: %d" % report["files_scanned"])
    print("Saved: %s" % (out / "db-audit.json"))
    print("Saved: %s" % (out / "db-audit.md"))
    print("")
    for c in report["candidates"][:20]:
        print("%s  %-20s %s:%s  %s" % (c["id"], c["category"], c["file"], c["line"], c["title"]))
    print("")
    print("These are hypotheses. REFUTE each one, then record with audit.py new-finding.")
    return 0
