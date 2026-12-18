"""audit_lib.detect: target tree walk, stack detection and module dispatch.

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
# target tree + module dispatch
# ---------------------------------------------------------------------------

class Tree:
    def __init__(self, root: Path):
        self.root = root
        self.files = []          # relative POSIX paths
        self.rel_set = set()
        self.basenames = Counter()
        self.dirs = set()
        self.by_ext = Counter()
        self.bytes = 0
        self.truncated = False
        self._content = {}
        self._walk()

    def _skip(self, rel_dir: str) -> bool:
        parts = rel_dir.split("/")
        if any(p in SKIP_DIRS for p in parts):
            return True
        # Never audit an installed copy of the pack itself.
        if (self.root / rel_dir / "00-methodology.md").exists() and "security-audit" in parts:
            return True
        return False

    def _walk(self):
        started = time.time()
        for dirpath, dirnames, filenames in os.walk(self.root):
            rel_dir = os.path.relpath(dirpath, self.root).replace("\\", "/")
            rel_dir = "" if rel_dir == "." else rel_dir
            dirnames[:] = sorted(d for d in dirnames if not self._skip((rel_dir + "/" + d).strip("/")))
            if rel_dir:
                self.dirs.add(rel_dir)
            for name in sorted(filenames):
                rel = (rel_dir + "/" + name).strip("/")
                if len(self.files) >= 200_000 or time.time() - started > 60:
                    self.truncated = True
                    return
                try:
                    size = (self.root / rel).stat().st_size
                except OSError:
                    size = 0
                self.files.append(rel)
                self.rel_set.add(rel.lower())
                self.basenames[name.lower()] += 1
                self.by_ext[name.rsplit(".", 1)[-1].lower() if "." in name else ""] += 1
                self.bytes += size

    def has_file(self, pattern: str) -> bool:
        p = pattern.replace("\\", "/")
        if "*" not in p and "?" not in p:
            return p.lower() in self.rel_set or p.lower() in self.basenames
        return any(glob_match(f, p) for f in self.files)

    def has_dir(self, pattern: str) -> bool:
        p = pattern.replace("\\", "/").rstrip("/")
        if "*" not in p and "?" not in p:
            return p.lower() in {d.lower() for d in self.dirs}
        return any(glob_match(d, p) for d in self.dirs)

    def matching_files(self, pattern: str, limit: int = 50):
        out = []
        for f in self.files:
            if glob_match(f, pattern):
                out.append(f)
                if len(out) >= limit:
                    break
        return out

    def contains(self, file_pattern: str, patterns) -> bool:
        rx = [re.compile(p, re.I) for p in patterns]
        for rel in self.matching_files(file_pattern, limit=20):
            path = self.root / rel
            if not is_text_file(path):
                continue
            text = self._content.get(rel)
            if text is None:
                text = read_text(path, limit=500_000)
                self._content[rel] = text
            if any(r.search(text) for r in rx):
                return True
        return False


def eval_condition(cond: dict, tree: Tree) -> bool:
    if not isinstance(cond, dict):
        return False
    if "any" in cond and not any(eval_condition(c, tree) for c in cond.get("any") or []):
        return False
    if "all" in cond and not all(eval_condition(c, tree) for c in cond.get("all") or []):
        return False
    if "ext_any" in cond:
        exts = [e.lower().lstrip(".") for e in cond.get("ext_any") or []]
        if not any(tree.by_ext.get(e, 0) for e in exts):
            return False
    if "files_any" in cond:
        if not any(tree.has_file(p) for p in cond.get("files_any") or []):
            return False
    if "files_all" in cond:
        if not all(tree.has_file(p) for p in cond.get("files_all") or []):
            return False
    if "dirs_any" in cond:
        if not any(tree.has_dir(p) for p in cond.get("dirs_any") or []):
            return False
    if "contains" in cond:
        for c in cond.get("contains") or []:
            if not tree.contains(c.get("file", "**/*"), c.get("patterns") or []):
                return False
    return True


def load_modules_index():
    data = load_json(PACK_DIR / "modules.json", {})
    if not data or "languages" not in data:
        raise SystemExit("error: security-audit/modules.json is missing or invalid")
    return data


def load_tools_index():
    data = load_json(PACK_DIR / TOOLS_INDEX, {})
    if not data or not isinstance(data.get("tools"), list):
        raise SystemExit("error: security-audit/tooling/tools.json is missing or invalid")
    return data


def current_platform() -> str:
    if os.name == "nt":
        return "windows"
    if sys.platform == "darwin":
        return "macos"
    return "linux"


def tool_supports_platform(tool: dict, platform: str) -> bool:
    return platform in (tool.get("platforms") or [])


def tool_installed(tool: dict) -> bool:
    binary = tool.get("binary")
    if not binary:
        return False
    if os.name == "nt" and binary == "Invoke-ScriptAnalyzer":
        return which("pwsh") is not None or which("powershell") is not None
    return which(binary) is not None


def language_matches(rule: dict, tree: Tree) -> bool:
    if rule.get("match_any"):
        return any(eval_condition(c, tree) for c in rule["match_any"])
    return (any(tree.by_ext.get(e.lower().lstrip("."), 0) for e in rule.get("ext_any") or [])
            or any(tree.has_file(p) for p in rule.get("files_any") or [])
            or any(tree.has_dir(p) for p in rule.get("dirs_any") or []))


def confidence_rank(c: str) -> int:
    return {"high": 0, "possible": 1, "hint": 2}.get(c, 1)


PROBE_EXTS = {"py", "js", "jsx", "ts", "tsx", "mjs", "cjs", "php", "phtml", "rb", "java", "kt",
              "kts", "cs", "go", "rs", "c", "h", "cc", "cpp", "hpp", "env", "json", "toml",
              "yaml", "yml", "ini", "conf", "config", "tf", "sh", "bash", "ps1"}


def code_probe(tree: Tree, pattern: str, exts=None, max_files: int = 400):
    """Fallback for tiny repos without manifests: does any code file mention this? Returns a path."""
    rx = re.compile(pattern, re.I)
    seen = 0
    for rel in tree.files:
        ext = rel.rsplit(".", 1)[-1].lower() if "." in rel else ""
        if exts and ext not in exts:
            continue
        path = tree.root / rel
        if not is_text_file(path):
            continue
        seen += 1
        if rx.search(read_text(path, limit=300_000)):
            return rel
        if seen >= max_files:
            break
    return None


def collect_evidence(cond: dict, tree: Tree, depth: int = 0) -> list:
    evidence = []
    if not isinstance(cond, dict) or depth > 4:
        return evidence
    for p in cond.get("files_any") or []:
        evidence.extend(tree.matching_files(p, limit=2))
    for p in cond.get("dirs_any") or []:
        evidence.extend([d for d in tree.dirs if glob_match(d, p)][:2])
    for c in cond.get("contains") or []:
        evidence.extend(tree.matching_files(c.get("file", "**/*"), limit=2))
    for key in ("any", "all"):
        for child in cond.get(key) or []:
            evidence.extend(collect_evidence(child, tree, depth + 1))
    return list(OrderedDict.fromkeys(evidence))


def detect_inventory(target: Path, mode: str = "standard", hotspots: bool = True) -> dict:
    index = load_modules_index()
    tree = Tree(target)
    languages, frameworks, matched_ids = [], [], set()

    for rule in index.get("languages", []):
        if language_matches(rule, tree):
            cond = {"any": rule["match_any"]} if rule.get("match_any") else {
                "ext_any": rule.get("ext_any"), "files_any": rule.get("files_any"), "dirs_any": rule.get("dirs_any")}
            evidence = collect_evidence(cond, tree)
            if not evidence:
                for e in rule.get("ext_any") or []:
                    evidence.extend(tree.matching_files("*." + e, limit=2))
            evidence = list(OrderedDict.fromkeys(evidence))[:4]
            languages.append({
                "id": rule["id"], "path": rule["path"], "label": rule.get("label", rule["id"]),
                "files": sum(tree.by_ext.get(e.lower().lstrip("."), 0) for e in rule.get("ext_any") or []),
                "evidence": evidence, "confidence": "high" if evidence else "possible",
            })
            matched_ids.add(rule["id"])

    for rule in index.get("frameworks", []):
        if not eval_condition(rule.get("match", {}), tree):
            continue
        if any(x in matched_ids for x in rule.get("exclude_if") or []):
            continue
        evidence = collect_evidence(rule.get("match", {}), tree)[:4]
        frameworks.append({
            "id": rule["id"], "path": rule["path"], "label": rule.get("label", rule["id"]),
            "confidence": rule.get("confidence", "possible"),
            "evidence": evidence,
        })
        matched_ids.add(rule["id"])

    # remove language matches excluded by a framework (e.g. C vs EnforceScript)
    excluded_langs = set()
    for rule in index.get("languages", []):
        if any(x in matched_ids for x in rule.get("exclude_if") or []):
            excluded_langs.add(rule["id"])
    languages = [x for x in languages if x["id"] not in excluded_langs]

    entrypoints = detect_entrypoints(target, tree)
    hotspots = compute_hotspots(tree, entrypoints) if hotspots else {
        "files": [], "scored": 0, "considered": 0, "truncated": False}
    probes = {}
    llm_file = code_probe(tree, r"\b(openai|anthropic|langchain|llama_index|google\.generativeai|cohere|mistralai|ollama|llm)\b|chat/completions|prompt\s*=", exts=PROBE_EXTS)
    if llm_file:
        probes["llm"] = llm_file
    crypto_file = code_probe(tree, r"(password_hash|password_verify|bcrypt|argon2|jsonwebtoken|jwt\.|session_start|setcookie|Authorization[:=]\s*['\"]?Bearer)", exts=PROBE_EXTS)
    if crypto_file:
        probes["crypto-secrets"] = crypto_file

    modules = []

    def add(path: str, why: str, confidence: str = "high"):
        if any(m["path"] == path for m in modules):
            return
        abs_path = PACK_DIR / path
        try:
            display = (PACK_DIR.relative_to(target) / path).as_posix()
        except ValueError:
            display = abs_path.as_posix()
        modules.append({"path": path, "display": display, "abs": abs_path.as_posix(),
                        "why": why, "confidence": confidence, "exists": abs_path.is_file()})

    for item in index.get("always", []):
        add(item["path"], item.get("why", "always"))
    for lang in languages:
        add(lang["path"], "detected language: " + lang["label"], lang["confidence"])
    for fw in frameworks:
        add(fw["path"], "detected framework: " + fw["label"], fw["confidence"])

    databases = []
    for rule in index.get("databases", []):
        if not eval_condition(rule.get("match", {}), tree):
            continue
        evidence = collect_evidence(rule.get("match", {}), tree)[:4]
        databases.append({
            "id": rule["id"], "path": rule["path"], "label": rule.get("label", rule["id"]),
            "confidence": rule.get("confidence", "high"), "evidence": evidence,
        })
        add(rule["path"], "detected database: " + rule.get("label", rule["id"]), rule.get("confidence", "high"))
    if databases:
        add("16-databases.md", "database audit: design, structure, loading, caching, security, operations")

    rule_hits = []
    for rule in index.get("rules", []):
        probe_hit = probes.get(rule["id"])
        if eval_condition(rule.get("match", {}), tree) or probe_hit:
            for p in rule.get("load", []):
                add(p, rule.get("why", rule["id"]))
            rule_hits.append({"id": rule["id"], "why": rule.get("why", rule["id"]),
                              "evidence": probe_hit or ""})
    if entrypoints["routes"] and not any(m["path"] == "05-api-security.md" for m in modules):
        add("05-api-security.md", "route definitions were extracted; verify API auth/schema/rate limits", "possible")
        rule_hits.append({"id": "api-routes", "why": "route definitions extracted", "evidence": entrypoints["routes"][0]["file"]})

    for item in index.get("finish", []):
        add(item["path"], item.get("why", "always finish with this"))

    component_hotspots = hotspot_component_scores(hotspots["files"])
    inventory = {
        "schema": INVENTORY_ID,
        "generated": iso_now(),
        "target": str(target),
        "mode": mode,
        "git": git_info(target),
        "stats": {
            "files": len(tree.files),
            "bytes": tree.bytes,
            "by_ext": [{"ext": e or "(none)", "files": n} for e, n in tree.by_ext.most_common(30)],
            "truncated": tree.truncated,
        },
        "languages": languages,
        "frameworks": frameworks,
        "databases": databases,
        "rules": rule_hits,
        "modules": modules,
        "conditional": index.get("conditional", []),
        "entrypoints": entrypoints,
        "manifests": [f for f in tree.files if any(glob_match(f, p) for p in MANIFEST_NAMES)],
        "ci_cd": [f for f in tree.files if any(glob_match(f, p) for p in CI_PATTERNS)],
        "risky_files": [f for f in tree.files if any(glob_match(f, p) for p in RISKY_FILE_PATTERNS)],
        "root_files": [f for f in tree.files if "/" not in f][:30],
        "data_stores": detect_data_stores(tree),
        "caching": detect_caching(tree),
        "trust_boundaries": detect_trust_boundaries(tree),
        "unknowns": detect_unknowns(tree, languages, frameworks),
        "components": [{"path": d, "files": sum(1 for f in tree.files if f.startswith(d + "/")),
                        "risk": component_risk(d, tree.files),
                        "hotspot": component_hotspots.get(d, 0)}
                       for d in sorted(tree.dirs) if "/" not in d][:60],
        "hotspots": hotspots["files"],
        "hotspot_stats": {"scored": hotspots["scored"], "considered": hotspots["considered"],
                          "kept": len(hotspots["files"]), "truncated": hotspots["truncated"]},
        "warnings": [],
    }
    if tree.truncated:
        inventory["warnings"].append("file walk truncated (repository too large); coverage must be risk-ranked, not exhaustive")
    elif hotspots["truncated"]:
        inventory["warnings"].append("hotspot ranking stopped after %d code files; files past that point are unranked"
                                     % HOTSPOT_MAX_FILES)
    if not inventory["entrypoints"]["files"] and not inventory["entrypoints"]["routes"]:
        inventory["warnings"].append("no obvious entry points detected; enumerate routes manually (see 01-recon-inventory.md)")
    if not inventory["git"]["is_git"]:
        inventory["warnings"].append("target is not a git work tree; history-based secret checks are unavailable")
    return inventory


def detect_entrypoints(target: Path, tree: Tree) -> dict:
    files = []
    for pattern in ENTRYPOINT_NAMES:
        for f in tree.matching_files(pattern, limit=5):
            if f not in files:
                files.append(f)
    routes = []
    code_exts = {"php", "js", "jsx", "ts", "tsx", "mjs", "cjs", "py", "java", "kt", "go", "rs", "cs"}
    scanned = 0
    for rel in tree.files:
        ext = rel.rsplit(".", 1)[-1].lower() if "." in rel else ""
        if ext not in code_exts:
            continue
        scanned += 1
        if scanned > 5000 or len(routes) >= 800:
            break
        path = target / rel
        if not is_text_file(path):
            continue
        text = read_text(path, limit=500_000)
        for line_no, line in enumerate(text.splitlines(), 1):
            if len(line) > 1000:
                continue
            for kind, rx in ROUTE_PATTERNS:
                m = rx.search(line)
                if not m:
                    continue
                groups = [g for g in m.groups() if g]
                if len(groups) >= 2:
                    verb, route = groups[-2], groups[-1]
                elif groups:
                    verb, route = "-", groups[-1]
                else:
                    continue
                if not str(route).startswith(("/", "http", "{", ":")) and kind not in ("java-mapping",):
                    continue
                routes.append({"file": rel, "line": line_no, "verb": str(verb).upper(), "path": str(route), "kind": kind})
                break
    # Next.js file-system routes
    for rel in tree.files:
        if re.search(r"(^|/)(pages/api|app/api)/.+\.(js|jsx|ts|tsx)$", rel):
            routes.append({"file": rel, "line": None, "verb": "-", "path": rel, "kind": "nextjs-file-route"})
    for r in routes:
        if r["file"] not in files:
            files.append(r["file"])
    return {"files": files[:60], "routes": routes[:800], "route_hints_scanned": scanned}
