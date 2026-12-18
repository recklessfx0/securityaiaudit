"""audit_lib.hotspots: deterministic hotspot ranking (files to read first).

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
# hotspot ranking: a deterministic "read these files first" list for large repositories
# ---------------------------------------------------------------------------

HOTSPOT_EXTS = {"py", "js", "jsx", "ts", "tsx", "mjs", "cjs", "vue", "svelte", "php", "phtml", "inc", "rb",
                "erb", "java", "kt", "kts", "scala", "cs", "go", "rs", "c", "h", "cc", "cpp", "cxx", "hpp",
                "swift", "dart", "ex", "exs", "pl", "pm", "lua", "sh", "bash", "ps1"}
HOTSPOT_MAX_FILES = 8000
HOTSPOT_MAX_BYTES = 1_000_000
HOTSPOT_KEEP = 50
HOTSPOT_COVERAGE_ROWS = 10
# Sinks that usually mean code execution, injection or deserialisation weigh most; hygiene sinks least.
HOTSPOT_SINK_HIGH = {
    "eval", "assert", "unserialize", "pickle.loads", "yaml.load", "shell_exec", "system", "popen", "proc_open",
    "os.system", "child_process", "runtime-exec", "dynamic-include", "py-shell-true", "py-exec", "js-code-exec",
    "go-exec", "php-exec", "sql-string-build", "nosql-operator-injection", "ssti", "xxe", "unsafe-deserialization",
    "php-variable-injection", "ldap-injection", "jwt-alg-none",
}
HOTSPOT_SINK_LOW = {"weak-hash", "weak-random", "rust-unsafe", "llm-tool-agency"}
HOTSPOT_SINK_CAP = 45
# (signal, regex, points per matching line, max lines counted)
HOTSPOT_SIGNALS = [
    ("auth", re.compile(
        r"\b(?:login|logout|authenticat\w*|authori[sz]\w*|is_?admin|has_?role|has_?permission|permission_required|"
        r"login_required|PreAuthorize|Authorize\]|session_start|password_verify|check_password|passport\.|csrf)\b|"
        r"\$_SESSION|\b(?:req|request)\.session\b|\bjwt\.(?:sign|verify)\b|middleware\s*\(\s*['\"]auth", re.I), 2, 6),
    ("crypto", re.compile(
        r"\b(?:password_hash|bcrypt|argon2\w*|scrypt|pbkdf2\w*|hashlib\.\w+|hmac|openssl_\w+|random_bytes|"
        r"SecureRandom|createCipher\w*|createHash|randomBytes|secrets\.token_\w+|Cipher\.getInstance|AES|RSA)\b|"
        r"crypto\.subtle", re.I), 2, 5),
    ("db", re.compile(
        r"\b(?:SELECT\s.+\sFROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\b|->(?:query|prepare|exec)\s*\(|"
        r"\b(?:cursor|execute|executemany|createQuery|createNativeQuery|whereRaw|selectRaw)\s*\(|\bDB::|"
        r"\b(?:knex|sequelize|prisma|mongoose|EntityManager|SqlCommand)\b|\bdb\.(?:Query|Exec|QueryRow)\s*\(", re.I), 2, 5),
    ("upload", re.compile(
        r"\$_FILES|\bmove_uploaded_file\b|\bmulter\b|\brequest\.files\b|\breq\.files?\b|\bUploadedFile\b|"
        r"\bMultipartFile\b|\bIFormFile\b|\bFormFile\s*\(|\bupload_to\b|\bFileStorage\b|\bbusboy\b|\bformidable\b"), 4, 4),
    ("input", re.compile(
        r"\$_(?:GET|POST|REQUEST|COOKIE|SERVER)\b|\breq\.(?:body|query|params|headers|cookies)\b|"
        r"\brequest\.(?:args|form|values|json|GET|POST|data|query_params|cookies|headers)\b|"
        r"\bgetParameter\s*\(|\bFormValue\s*\(|\bparams\[", re.I), 1, 6),
]


def hotspot_risk(score: int) -> str:
    # Calibrated on evals/seeded: two execution-class sinks plus request input land in "critical".
    if score >= 25:
        return "critical"
    if score >= 12:
        return "high"
    if score >= 5:
        return "medium"
    return "low"


def score_hotspot_text(rel: str, text: str, routes: int = 0, entrypoint: bool = False) -> dict:
    """Score one file. Pure function of (path, text, route count): same input, same score, on every platform."""
    ext = rel.rsplit(".", 1)[-1].lower() if "." in rel else ""
    line_starts = None

    def count_lines(rx, cap: int) -> int:
        # Lines (of at most 4000 chars) on which the rule matches, counted only up to the cap since points
        # stop there. Jump from whole-text match to match and confirm each on its own line, instead of
        # running every rule on every line: same count, a fraction of the regex calls on large repositories.
        nonlocal line_starts
        n, pos, size = 0, 0, len(text)
        while n < cap and pos < size:
            m = rx.search(text, pos)
            if not m:
                break
            if line_starts is None:
                line_starts = [0] + [i + 1 for i, ch in enumerate(text) if ch == "\n"]
            idx = bisect.bisect_right(line_starts, m.start()) - 1
            start = line_starts[idx]
            end = line_starts[idx + 1] - 1 if idx + 1 < len(line_starts) else size
            line = text[start:end].rstrip("\r")
            if len(line) <= 4000 and rx.search(line):
                n += 1
            pos = end + 1
        return n

    sink_lines = Counter()
    signal_lines = Counter()
    for name, rx in DANGEROUS_SINKS:
        allowed = SINK_LANG.get(name)
        if allowed is not None and ext not in allowed:
            continue
        n = count_lines(rx, 3)
        if n:
            sink_lines[name] = n
    for name, rx, _pts, cap in HOTSPOT_SIGNALS:
        n = count_lines(rx, cap)
        if n:
            signal_lines[name] = n

    def sink_weight(name: str) -> int:
        return 6 if name in HOTSPOT_SINK_HIGH else (1 if name in HOTSPOT_SINK_LOW else 3)

    breakdown = OrderedDict()
    breakdown["sinks"] = min(HOTSPOT_SINK_CAP, sum(min(n, 3) * sink_weight(s) for s, n in sink_lines.items()))
    breakdown["routes"] = min(routes, 10) * 3 + (4 if entrypoint else 0)
    for name, _rx, pts, cap in HOTSPOT_SIGNALS:
        breakdown[name] = min(signal_lines[name], cap) * pts
    content = sum(breakdown.values())
    if content <= 0:
        return {}
    path_rank = risk_rank(rel)
    breakdown["path"] = {"critical": 5, "high": 2}.get(path_rank, 0)
    score = sum(breakdown.values())
    test_path = is_test_path(rel)
    if test_path:
        score //= 3
        if score <= 0:
            return {}  # a weak signal in a test file is not worth a hotspot slot
    top_sinks = sorted(sink_lines, key=lambda s: (-sink_weight(s), -sink_lines[s], s))[:5]
    return {
        "path": rel, "score": score, "risk": hotspot_risk(score),
        "breakdown": dict(breakdown),
        "signals": {"sink_lines": sum(sink_lines.values()), "routes": routes, "entrypoint": entrypoint,
                    **{name: signal_lines[name] for name, _rx, _p, _c in HOTSPOT_SIGNALS}},
        "sinks": top_sinks, "test_path": test_path,
    }


def compute_hotspots(tree: Tree, entrypoints: dict, keep: int = HOTSPOT_KEEP) -> dict:
    """Rank code files by native risk signals so an agent spends its context window on the riskiest first.

    Hypotheses only: a high score says "read this early", never "this is vulnerable".
    """
    route_counts = Counter(r["file"] for r in entrypoints.get("routes", []))
    entry_files = set(entrypoints.get("files", []))
    jobs, truncated = [], False
    for rel in tree.files:
        ext = rel.rsplit(".", 1)[-1].lower() if "." in rel else ""
        if ext not in HOTSPOT_EXTS or re.search(r"\.min\.(?:js|css)$|\.bundle\.js$", rel, re.I):
            continue
        if len(jobs) >= HOTSPOT_MAX_FILES:
            truncated = True
            break
        try:
            if (tree.root / rel).stat().st_size > HOTSPOT_MAX_BYTES:
                continue
        except OSError:
            continue
        jobs.append((str(tree.root), rel, route_counts.get(rel, 0), rel in entry_files))
    results = None
    workers = min(os.cpu_count() or 1, 8)
    if len(jobs) >= HOTSPOT_PARALLEL_MIN and workers > 1:
        # Regex scoring is CPU-bound and per-file independent; the final sort makes the order deterministic
        # whatever the scheduling. Any failure to start processes (sandbox, frozen build) falls back to serial.
        try:
            from concurrent.futures import ProcessPoolExecutor
            with ProcessPoolExecutor(max_workers=workers) as pool:
                results = list(pool.map(_score_hotspot_job, jobs, chunksize=64))
        except Exception:
            results = None
    if results is None:
        results = [_score_hotspot_job(j) for j in jobs]
    considered = sum(1 for r in results if r is not None)
    scored = [r for r in results if r]
    scored.sort(key=lambda r: (-r["score"], r["path"]))
    return {"files": scored[:keep], "scored": len(scored), "considered": considered,
            "truncated": truncated or tree.truncated}


HOTSPOT_PARALLEL_MIN = 400


def _score_hotspot_job(job):
    """Worker: None = not a readable text file, {} = no signal, else the scored row. Top-level for pickling."""
    root, rel, routes, entrypoint = job
    path = Path(root) / rel
    if not is_text_file(path):
        return None
    text = read_text(path, limit=HOTSPOT_MAX_BYTES)
    if text and text.count("\n") < len(text) // 2000:   # minified / generated single-line blob
        return {}
    return score_hotspot_text(rel, text, routes, entrypoint)


def hotspot_component_scores(hotspots) -> dict:
    """Top-level directory -> highest hotspot score inside it."""
    best = {}
    for h in hotspots or []:
        top = h["path"].split("/", 1)[0] if "/" in h["path"] else ""
        if top and h["score"] > best.get(top, 0):
            best[top] = h["score"]
    return best


def hotspot_review_state(inv: dict, cov: dict, limit: int = 10) -> dict:
    """Hotspots from inventory.json, each matched to its most specific coverage.json row."""
    rows = [c for c in (cov or {}).get("components") or [] if isinstance(c, dict)]
    keyed = sorted(((coverage_key(c.get("path")), c) for c in rows), key=lambda kc: -len(kc[0]))
    out_rows, unreviewed = [], 0
    for h in (inv or {}).get("hotspots") or []:
        k = coverage_key(h.get("path"))
        row = next((c for key, c in keyed if key and (k == key or k.startswith(key + "/"))), None)
        status = normalize_coverage_status(row.get("status")) if row else ""
        reviewed = status in ("full", "skimmed", "out-of-scope")
        if not reviewed:
            unreviewed += 1
        out_rows.append({"path": h["path"], "score": h["score"], "risk": h.get("risk"), "sinks": h.get("sinks", []),
                         "status": status or "not-reviewed", "ledger_row": row.get("path") if row else None,
                         "reviewed": reviewed})
    todo = [r for r in out_rows if not r["reviewed"]]
    return {"total": len(out_rows), "unreviewed": unreviewed, "top_unreviewed": todo[:limit]}


def detect_data_stores(tree: Tree) -> list:
    hits = []
    checks = [
        ("MySQL / MariaDB", [("composer.json", r"mysql|mysqli|pdo_mysql"), ("package.json", r"mysql2?|mariadb"), ("requirements.txt", r"mysql")]),
        ("PostgreSQL", [("composer.json", r"pgsql|postgres"), ("package.json", r"\bpg\b|postgres"), ("requirements.txt", r"psycopg|asyncpg|postgres")]),
        ("SQLite", [("*.sqlite", ""), ("*.db", ""), ("composer.json", r"sqlite"), ("requirements.txt", r"sqlite")]),
        ("MongoDB", [("package.json", r"mongodb|mongoose"), ("requirements.txt", r"pymongo|motor"), ("composer.json", r"mongodb")]),
        ("Redis", [("package.json", r"ioredis|redis"), ("requirements.txt", r"redis"), ("composer.json", r"predis|redis")]),
        ("Elasticsearch / OpenSearch", [("package.json", r"elasticsearch|opensearch"), ("requirements.txt", r"elasticsearch|opensearch")]),
    ]
    for label, probes in checks:
        for pattern, rx in probes:
            if not tree.has_file(pattern):
                continue
            if not rx:
                hits.append(label)
                break
            if tree.contains(pattern, [rx]):
                hits.append(label)
                break
    return list(OrderedDict.fromkeys(hits))


def detect_trust_boundaries(tree: Tree) -> list:
    groups = [
        ("third-party payments", ["stripe", "paypal", "braintree", "adyen", "square"]),
        ("LLM provider", ["openai", "anthropic", "cohere", "mistral", "google-generativeai", "ollama"]),
        ("messaging / community platform", ["discord", "slack", "telegram", "twilio", "whatsapp"]),
        ("email / SMS", ["sendgrid", "mailgun", "postmark", "ses", "resend", "twilio"]),
        ("identity provider", ["auth0", "clerk", "firebase", "supabase", "keycloak", "okta", "oauth"]),
        ("cloud APIs", ["aws-sdk", "boto3", "@aws-sdk", "azure", "google-cloud", "cloudflare"]),
        ("object storage", ["s3", "minio", "gcs", "azure-storage", "cloudinary"]),
        ("webhooks / queues", ["webhook", "celery", "bullmq", "sidekiq", "rabbitmq", "kafka"]),
        ("database", ["mysql", "postgres", "mongo", "redis", "sqlite"]),
    ]
    hits = []
    for label, needles in groups:
        found = False
        for manifest in ["package.json", "composer.json", "requirements.txt", "pyproject.toml", "Gemfile", "go.mod", "pom.xml"]:
            if not tree.has_file(manifest):
                continue
            if tree.contains(manifest, [re.escape(n) for n in needles]):
                found = True
                break
        if found:
            hits.append(label)
    return hits


LANG_HINT_EXT = {
    "ex": "Elixir", "exs": "Elixir", "erl": "Erlang", "hrl": "Erlang", "dart": "Dart",
    "swift": "Swift", "scala": "Scala", "clj": "Clojure", "cljs": "ClojureScript",
    "lua": "Lua", "zig": "Zig", "nim": "Nim", "jl": "Julia", "r": "R", "m": "Objective-C",
    "mm": "Objective-C++", "fs": "F#", "fsx": "F#", "vb": "Visual Basic", "sol": "Solidity",
    "vy": "Vyper", "move": "Move", "cairo": "Cairo", "hx": "Haxe", "elm": "Elm",
    "cr": "Crystal", "d": "D", "pas": "Pascal", "asm": "Assembly",
}

ECOSYSTEM_MANIFESTS = {
    "mix.exs": "Elixir/Mix",
    "pubspec.yaml": "Dart/Flutter",
    "Package.swift": "Swift Package Manager",
    "build.sbt": "Scala/sbt",
    "dune-project": "OCaml/Dune",
    "shard.yml": "Crystal/Shards",
    "project.clj": "Clojure/Leiningen",
    "stack.yaml": "Haskell/Stack",
    "cabal.project": "Haskell/Cabal",
    "vcpkg.json": "C++/vcpkg",
    "conanfile.py": "C++/Conan",
}

FRAMEWORK_SIGNALS = {
    "phoenix": ("Phoenix (Elixir)", None),
    "ecto": ("Ecto (Elixir)", None),
    "rails": ("Ruby on Rails", "ruby-rails"),
    "sinatra": ("Sinatra", None),
    "hanami": ("Hanami", None),
    "laravel/framework": ("Laravel", "laravel"),
    "symfony/": ("Symfony", None),
    "cakephp": ("CakePHP", None),
    "codeigniter": ("CodeIgniter", None),
    "slim/slim": ("Slim", None),
    "drupal": ("Drupal", None),
    "joomla": ("Joomla", None),
    "magento": ("Magento", None),
    "shopware": ("Shopware", None),
    "django": ("Django", "django-flask-fastapi"),
    "flask": ("Flask", "django-flask-fastapi"),
    "fastapi": ("FastAPI", "django-flask-fastapi"),
    "pyramid": ("Pyramid", None),
    "tornado": ("Tornado", None),
    "sanic": ("Sanic", None),
    "litestar": ("Litestar", None),
    "gradio": ("Gradio", None),
    "streamlit": ("Streamlit", None),
    "\"express\"": ("Express", "nextjs-express-node"),
    "\"fastify\"": ("Fastify", "nextjs-express-node"),
    "\"@nestjs/core\"": ("NestJS", "nextjs-express-node"),
    "\"koa\"": ("Koa", None),
    "\"hapi\"": ("hapi", None),
    "\"next\"": ("Next.js", "nextjs-express-node"),
    "\"nuxt\"": ("Nuxt", None),
    "\"remix\"": ("Remix", None),
    "\"astro\"": ("Astro", None),
    "\"svelte\"": ("Svelte", None),
    "\"vue\"": ("Vue", None),
    "\"react\"": ("React", None),
    "\"@angular/core\"": ("Angular", None),
    "spring-boot": ("Spring Boot", "spring-boot"),
    "quarkus": ("Quarkus", None),
    "micronaut": ("Micronaut", None),
    "dropwizard": ("Dropwizard", None),
    "microsoft.aspnetcore": ("ASP.NET Core", None),
    "blazor": ("Blazor", None),
    "actix-web": ("Actix Web", None),
    "axum": ("Axum", None),
    "rocket": ("Rocket", None),
    "warp": ("Warp", None),
    "gin-gonic/gin": ("Gin", None),
    "labstack/echo": ("Echo", None),
    "gofiber/fiber": ("Fiber", None),
    "go-chi/chi": ("chi", None),
    "gorilla/mux": ("Gorilla Mux", None),
    "flutter": ("Flutter", None),
    "\"react-native\"": ("React Native", None),
    "\"expo\"": ("Expo", None),
    "\"electron\"": ("Electron", None),
    "discord": ("Discord bot", "discord-bots"),
    "woocommerce": ("WooCommerce", "wordpress-woocommerce"),
    "question2answer": ("Question2Answer", "question2answer-cms"),
}

MANIFEST_FILES = ["package.json", "composer.json", "requirements.txt", "pyproject.toml",
                  "Pipfile", "go.mod", "Cargo.toml", "Gemfile", "pom.xml", "build.gradle",
                  "build.gradle.kts", "mix.exs", "pubspec.yaml", "Package.swift", "build.sbt",
                  "project.clj", "shard.yml", "dune-project", "vcpkg.json", "conanfile.py"]


def detect_unknowns(tree: Tree, languages: list, frameworks: list) -> dict:
    """Find stacks the pack has no module for, so `learn` can propose one."""
    known_exts = set()
    for rule in load_modules_index().get("languages", []):
        for ext in rule.get("ext_any") or []:
            known_exts.add(ext.lower().lstrip("."))
    unknown_languages = []
    for ext, count in tree.by_ext.items():
        if not ext or ext in known_exts or ext not in LANG_HINT_EXT:
            continue
        if count:
            unknown_languages.append({"label": LANG_HINT_EXT[ext], "extension": ext, "files": count})
    unknown_manifests = []
    for manifest, label in ECOSYSTEM_MANIFESTS.items():
        if tree.has_file(manifest):
            unknown_manifests.append({"manifest": manifest, "label": label})
    detected_ids = {x.get("id") for x in frameworks}
    unknown_frameworks = []
    manifest_text = {}
    for manifest in MANIFEST_FILES:
        if tree.has_file(manifest):
            for rel in tree.matching_files(manifest, limit=3):
                manifest_text[rel] = read_text(tree.root / rel, limit=2_000_000).lower()
    for signal, (label, module_id) in FRAMEWORK_SIGNALS.items():
        if module_id and module_id in detected_ids:
            continue
        for rel, text in manifest_text.items():
            if signal.lower() in text:
                unknown_frameworks.append({"label": label, "signal": signal, "evidence": rel,
                                           "module": module_id})
                break
    # Deduplicate by label.
    unknown_frameworks = list({x["label"]: x for x in unknown_frameworks}.values())
    result = {}
    if unknown_languages:
        result["languages"] = unknown_languages
    if unknown_frameworks:
        result["frameworks"] = unknown_frameworks
    if unknown_manifests:
        result["manifests"] = unknown_manifests
    return result
