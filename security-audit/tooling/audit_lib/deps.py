"""audit_lib.deps: dependency inventory and opt-in known-vulnerability lookup.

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
# deps: known-vulnerability lookup (OSV.dev + CISA KEV + FIRST EPSS [+ ENISA EUVD])
# ---------------------------------------------------------------------------
# Offline by default: lockfiles are parsed locally into deps-inventory.json. Only with --online (after the
# owner agreed) are package *names and versions* sent to api.osv.dev; CVE ids go to api.first.org (EPSS) and,
# with --euvd, to ENISA. The KEV catalogue is downloaded whole, so it reveals nothing about the project.
# Source code, file paths and private/non-registry packages are never sent.

OSV_API = "https://api.osv.dev/v1"
KEV_FEED = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_API = "https://api.first.org/data/v1/epss"
EUVD_API = "https://euvdservices.enisa.europa.eu/api/enisaid"
HTTP_UA = "securityaiaudit/%s (+%s)" % (VERSION, OFFICIAL_REPO)
DEPS_INVENTORY = "deps-inventory.json"
VULN_JSON = "vuln-audit.json"
VULN_MD = "vuln-audit.md"


def http_json(url: str, payload=None, timeout: int = 30):
    """Single choke point for network access (tests replace it)."""
    import urllib.request
    data = None
    headers = {"User-Agent": HTTP_UA, "Accept": "application/json"}
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method="POST" if data else "GET")
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 (fixed https endpoints)
        return json.loads(resp.read().decode("utf-8"))


def pep503(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _line_of(lines, *needles, start: int = 0) -> int:
    for i in range(start, len(lines)):
        if all(n in lines[i] for n in needles):
            return i + 1
    return 0


def _dep(eco, name, version, rel, line, direct=None, dev=None, private=False, source=""):
    version = str(version or "").strip()
    if eco in ("Packagist", "Go") and re.match(r"^v\d", version):
        version = version[1:]  # OSV stores Go and Packagist versions without the "v"
    return {"ecosystem": eco, "name": name, "version": version, "file": rel, "line": line or None,
            "direct": direct, "dev": dev, "private": bool(private), "source": source}


def parse_npm_lock(text, rel):
    data = json.loads(text)
    lines = text.splitlines()
    out = []
    root = (data.get("packages") or {}).get("", {})
    direct = set(root.get("dependencies") or {}) | set(root.get("devDependencies") or {}) | \
        set(root.get("optionalDependencies") or {})
    pkgs = data.get("packages")
    if isinstance(pkgs, dict) and pkgs:
        for key, meta in pkgs.items():
            if not key or "node_modules/" not in key or not isinstance(meta, dict) or meta.get("link"):
                continue
            name = meta.get("name") or key.rsplit("node_modules/", 1)[-1]
            resolved = str(meta.get("resolved") or "")
            private = bool(resolved) and not resolved.startswith("https://registry.npmjs.org/")
            out.append(_dep("npm", name, meta.get("version"), rel, _line_of(lines, '"%s"' % key),
                            direct=(key == "node_modules/" + name and name in direct), dev=bool(meta.get("dev")),
                            private=private, source=resolved[:120]))
        return out

    def walk(deps, top):
        for name, meta in (deps or {}).items():
            if not isinstance(meta, dict):
                continue
            resolved = str(meta.get("resolved") or "")
            private = bool(resolved) and not resolved.startswith("https://registry.npmjs.org/")
            out.append(_dep("npm", name, meta.get("version"), rel, _line_of(lines, '"%s"' % name),
                            direct=top, dev=bool(meta.get("dev")), private=private, source=resolved[:120]))
            walk(meta.get("dependencies"), False)
    walk(data.get("dependencies"), True)
    return out


def parse_yarn_lock(text, rel):
    out = []
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        head = lines[i]
        if head and not head.startswith((" ", "#")) and head.rstrip().endswith(":"):
            first = head.split(",")[0].strip().strip('"').rstrip(":").strip('"')
            m = re.match(r"^(@?[^@]+)@", first)
            name = m.group(1) if m else ""
            version, resolved = "", ""
            j = i + 1
            while j < len(lines) and (lines[j].startswith(" ") or not lines[j].strip()):
                vm = re.match(r'^\s+version:?\s+"?([^"\s]+)"?', lines[j])
                rm = re.match(r'^\s+(?:resolved|resolution):?\s+"?([^"\s]+)"?', lines[j])
                if vm:
                    version = vm.group(1)
                if rm:
                    resolved = rm.group(1)
                j += 1
            if name and version and "workspace:" not in first and "link:" not in first:
                private = bool(resolved) and not re.search(r"registry\.(?:npmjs\.org|yarnpkg\.com)|@npm:", resolved)
                out.append(_dep("npm", name, version, rel, i + 1, private=private, source=resolved[:120]))
            i = j
        else:
            i += 1
    return out


def parse_pnpm_lock(text, rel):
    out, in_pk = [], False
    for n, line in enumerate(text.splitlines(), 1):
        if re.match(r"^(packages|snapshots):\s*$", line):
            in_pk = line.startswith("packages")
            continue
        if line and not line.startswith(" "):
            in_pk = False
        if not in_pk:
            continue
        m = re.match(r"^  '?/?(@?[^@/\s'(]+(?:/[^@\s'(]+)?)[@/](\d[^:'(\s]*)", line)
        if m:
            out.append(_dep("npm", m.group(1), m.group(2), rel, n))
    return out


def parse_composer_lock(text, rel):
    data = json.loads(text)
    lines = text.splitlines()
    out = []
    for key, dev in (("packages", False), ("packages-dev", True)):
        for p in data.get(key) or []:
            if not isinstance(p, dict) or not p.get("name"):
                continue
            src = str(((p.get("dist") or {}).get("url")) or ((p.get("source") or {}).get("url")) or "")
            private = (p.get("dist") or {}).get("type") == "path" or (src and not re.search(
                r"github\.com|gitlab\.com|bitbucket\.org|packagist\.org|codeload", src))
            out.append(_dep("Packagist", p["name"], str(p.get("version", "")).lstrip("v"), rel,
                            _line_of(lines, '"name": "%s"' % p["name"]), dev=dev, private=private, source=src[:120]))
    return out


def parse_requirements(text, rel):
    out = []
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        m = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*===?\s*([A-Za-z0-9.+!_-]+)", line)
        if m:
            out.append(_dep("PyPI", pep503(m.group(1)), m.group(2), rel, n, direct=True))
        elif re.match(r"^[A-Za-z0-9][A-Za-z0-9._-]*", line) and "://" not in line:
            name = pep503(re.match(r"^[A-Za-z0-9][A-Za-z0-9._-]*", line).group(0))
            out.append(_dep("PyPI", name, "", rel, n, direct=True))  # unpinned: recorded, not queryable
    return out


def parse_toml_packages(text, rel, eco):
    """poetry.lock / uv.lock / Cargo.lock: [[package]] blocks with name/version/source."""
    out = []
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        if lines[i].strip() == "[[package]]":
            start, name, version, source, j = i + 1, "", "", "", i + 1
            while j < len(lines) and not lines[j].startswith("[["):
                m = re.match(r'^(name|version)\s*=\s*"([^"]+)"', lines[j])
                if m:
                    if m.group(1) == "name" and not name:
                        name = m.group(2)
                    elif m.group(1) == "version" and not version:
                        version = m.group(2)
                sm = re.match(r'^source\s*=\s*(.+)$', lines[j])
                if sm:
                    source = sm.group(1)
                if lines[j].strip() == "[package.source]":  # poetry: source as a sub-table
                    k = j + 1
                    while k < len(lines) and lines[k].strip() and not lines[k].startswith("["):
                        source += " " + lines[k].strip()
                        k += 1
                j += 1
            if name and version:
                if eco == "crates.io":
                    private = not source or "crates.io" not in source
                    if not source:
                        i = j
                        continue  # workspace member, not a dependency
                else:
                    private = bool(re.search(r"(?:git|path|directory|editable|virtual|file)\s*=|"
                                             r"type\s*=\s*\"(?:git|directory|file|url|legacy)\"", source))
                out.append(_dep(eco, pep503(name) if eco == "PyPI" else name, version, rel, start,
                                private=private, source=source[:120]))
            i = j
        else:
            i += 1
    return out


def parse_pipfile_lock(text, rel):
    data = json.loads(text)
    lines = text.splitlines()
    out = []
    for key, dev in (("default", False), ("develop", True)):
        for name, meta in (data.get(key) or {}).items():
            v = str((meta or {}).get("version") or "")
            if v.startswith("=="):
                out.append(_dep("PyPI", pep503(name), v[2:], rel, _line_of(lines, '"%s"' % name), dev=dev))
    return out


def parse_go_mod(text, rel):
    out, block = [], False
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.split("//", 1)[0].strip()
        indirect = "// indirect" in raw
        if line.startswith("require ("):
            block = True
            continue
        if block and line == ")":
            block = False
            continue
        m = re.match(r"^(?:require\s+)?(\S+)\s+(v\S+)$", line) if (block or line.startswith("require ")) else None
        if m:
            out.append(_dep("Go", m.group(1), m.group(2), rel, n, direct=not indirect))
    return out


def parse_gemfile_lock(text, rel):
    out, in_specs, remote = [], False, ""
    for n, line in enumerate(text.splitlines(), 1):
        if re.match(r"^\S", line):
            in_specs = False
        rm = re.match(r"^\s+remote:\s+(\S+)", line)
        if rm:
            remote = rm.group(1)
        if line.strip() == "specs:":
            in_specs = True
            continue
        m = re.match(r"^    ([A-Za-z0-9_.-]+) \(([^)\s]+)\)\s*$", line) if in_specs else None
        if m:
            out.append(_dep("RubyGems", m.group(1), m.group(2).split("-")[0], rel, n,
                            private=not remote.startswith("https://rubygems.org"), source=remote[:120]))
    return out


def parse_nuget_lock(text, rel):
    data = json.loads(text)
    lines = text.splitlines()
    out, seen = [], set()
    for _fw, deps in (data.get("dependencies") or {}).items():
        for name, meta in (deps or {}).items():
            if not isinstance(meta, dict) or meta.get("type") == "Project":
                continue
            key = (name.lower(), meta.get("resolved"))
            if key in seen:
                continue
            seen.add(key)
            out.append(_dep("NuGet", name, meta.get("resolved"), rel, _line_of(lines, '"%s"' % name),
                            direct=meta.get("type") == "Direct"))
    return out


def parse_csproj(text, rel):
    out = []
    for n, line in enumerate(text.splitlines(), 1):
        m = re.search(r'<PackageReference\s+Include="([^"]+)"\s+Version="([^"$*\[\(]+)"', line)
        if m:
            out.append(_dep("NuGet", m.group(1), m.group(2), rel, n, direct=True))
    return out


def parse_pubspec_lock(text, rel):
    out, name, start = [], "", 0
    for n, line in enumerate(text.splitlines(), 1):
        m = re.match(r"^  ([a-z0-9_]+):\s*$", line)
        if m:
            name, start = m.group(1), n
            continue
        vm = re.match(r'^    version:\s*"([^"]+)"', line)
        if vm and name:
            out.append(_dep("Pub", name, vm.group(1), rel, start))
            name = ""
    return out


LOCKFILE_PARSERS = [
    ("package-lock.json", parse_npm_lock), ("npm-shrinkwrap.json", parse_npm_lock),
    ("yarn.lock", parse_yarn_lock), ("pnpm-lock.yaml", parse_pnpm_lock),
    ("composer.lock", parse_composer_lock),
    ("poetry.lock", lambda t, r: parse_toml_packages(t, r, "PyPI")),
    ("uv.lock", lambda t, r: parse_toml_packages(t, r, "PyPI")),
    ("Pipfile.lock", parse_pipfile_lock),
    ("requirements*.txt", parse_requirements),
    ("go.mod", parse_go_mod),
    ("Cargo.lock", lambda t, r: parse_toml_packages(t, r, "crates.io")),
    ("Gemfile.lock", parse_gemfile_lock),
    ("packages.lock.json", parse_nuget_lock), ("*.csproj", parse_csproj),
    ("pubspec.lock", parse_pubspec_lock),
]
UNPARSED_MANIFESTS = ["pom.xml", "build.gradle", "build.gradle.kts", "mix.lock", "Package.resolved", "conan.lock"]


def collect_dependencies(target: Path) -> dict:
    skip = skip_dirs_for(target)
    deps, files, errors, unparsed = [], [], [], []
    for dirpath, dirnames, filenames in os.walk(target):
        dirnames[:] = [d for d in dirnames if d not in skip]
        for fn in filenames:
            rel = os.path.relpath(os.path.join(dirpath, fn), target).replace("\\", "/")
            if rel.startswith(DEFAULT_OUT + "/"):
                continue
            if fn in UNPARSED_MANIFESTS:
                unparsed.append(rel)
                continue
            for pattern, parser in LOCKFILE_PARSERS:
                if fnmatch.fnmatch(fn, pattern):
                    try:
                        found = parser(read_text(Path(dirpath) / fn), rel)
                    except (ValueError, KeyError, TypeError, AttributeError) as exc:
                        errors.append("%s: %s" % (rel, exc))
                        break
                    files.append({"file": rel, "ecosystem": found[0]["ecosystem"] if found else "", "count": len(found)})
                    deps.extend(found)
                    break
    # A lockfile beats a manifest for the same ecosystem+dir: keep exact versions, drop unpinned duplicates.
    uniq, seen = [], set()
    for d in deps:
        key = (d["ecosystem"], d["name"].lower(), d["version"])
        if key in seen:
            continue
        seen.add(key)
        uniq.append(d)
    pinned = {(d["ecosystem"], d["name"].lower()) for d in uniq if d["version"]}
    uniq = [d for d in uniq if d["version"] or (d["ecosystem"], d["name"].lower()) not in pinned]
    return {"generated": iso_now(), "files": files, "unparsed_manifests": unparsed, "errors": errors,
            "dependencies": uniq,
            "counts": dict(Counter(d["ecosystem"] for d in uniq)),
            "unpinned": [d["name"] for d in uniq if not d["version"]],
            "private_skipped": [d["name"] for d in uniq if d["private"]]}


def _cache_get(cache: Path, key: str, max_age_h: float):
    p = cache / (hashlib.sha256(key.encode("utf-8")).hexdigest()[:24] + ".json")
    if p.is_file() and (time.time() - p.stat().st_mtime) < max_age_h * 3600:
        return load_json(p, None)
    return None


def _cache_put(cache: Path, key: str, value) -> None:
    cache.mkdir(parents=True, exist_ok=True)
    save_json(cache / (hashlib.sha256(key.encode("utf-8")).hexdigest()[:24] + ".json"), value)


def cvss3_base_score(vector: str):
    """CVSS v3.x base score from a vector (FIRST spec 3.1 §7.1). Returns None if not a v3 vector."""
    m = dict(x.split(":", 1) for x in vector.split("/")[1:] if ":" in x) if vector.startswith("CVSS:3") else {}
    try:
        av = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}[m["AV"]]
        ac = {"L": 0.77, "H": 0.44}[m["AC"]]
        ui = {"N": 0.85, "R": 0.62}[m["UI"]]
        scope_changed = m["S"] == "C"
        pr = {"N": 0.85, "L": 0.68 if scope_changed else 0.62, "H": 0.5 if scope_changed else 0.27}[m["PR"]]
        cia = [{"H": 0.56, "L": 0.22, "N": 0.0}[m[k]] for k in ("C", "I", "A")]
    except KeyError:
        return None
    iss = 1 - (1 - cia[0]) * (1 - cia[1]) * (1 - cia[2])
    impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if scope_changed else 6.42 * iss
    if impact <= 0:
        return 0.0
    expl = 8.22 * av * ac * pr * ui
    raw = min(1.08 * (impact + expl), 10) if scope_changed else min(impact + expl, 10)
    i = int(round(raw * 100000))
    return i / 100000.0 if i % 10000 == 0 else (int(i / 10000) + 1) / 10.0


GHSA_SEV = {"CRITICAL": 9.5, "HIGH": 8.0, "MODERATE": 5.5, "MEDIUM": 5.5, "LOW": 3.0}


def _version_key(v: str):
    parts = re.findall(r"\d+|[A-Za-z]+", v)
    return [(0, int(p)) if p.isdigit() else (-1, p) for p in parts]


def summarise_vuln(v: dict, dep: dict) -> dict:
    aliases = sorted(set([v.get("id", "")] + list(v.get("aliases") or [])))
    cves = [a for a in aliases if a.startswith("CVE-")]
    vector, score = "", None
    for s in v.get("severity") or []:
        if s.get("type") in ("CVSS_V3", "CVSS_V4"):
            vector = s.get("score", "")
            if s.get("type") == "CVSS_V3":
                score = cvss3_base_score(vector)
                break
    label = str((v.get("database_specific") or {}).get("severity") or "").upper()
    if score is None and label in GHSA_SEV:
        score = GHSA_SEV[label]
    fixed = set()
    for aff in v.get("affected") or []:
        pkg = aff.get("package") or {}
        if pkg.get("ecosystem") != dep["ecosystem"] or pkg.get("name", "").lower() not in (
                dep["name"].lower(), pep503(dep["name"])):
            continue
        for r in aff.get("ranges") or []:
            for ev in r.get("events") or []:
                if ev.get("fixed"):
                    fixed.add(ev["fixed"])
    cur = _version_key(dep["version"])
    newer = sorted((f for f in fixed if _version_key(f) > cur), key=_version_key)
    refs = [r.get("url") for r in (v.get("references") or []) if r.get("type") in ("ADVISORY", "FIX", "WEB")][:4]
    return {"id": v.get("id"), "aliases": aliases, "cves": cves, "summary": (v.get("summary") or v.get("details") or "")[:300],
            "cvss_vector": vector, "cvss_score": score, "severity_label": label, "fixed_versions": sorted(fixed, key=_version_key),
            "upgrade_to": newer[0] if newer else "", "references": refs,
            "osv_url": "https://osv.dev/vulnerability/%s" % v.get("id"),
            "published": v.get("published", ""), "kev": None, "epss": None, "euvd": None}


def merge_aliases(vulns: list) -> list:
    """GHSA-x, GO-y, PYSEC-z and CVE-n often describe one bug. Merge entries that share any alias, keeping the
    richest record (with a CVSS score) and the union of aliases/CVEs/fixes, so one bug is one row."""
    groups = []
    for v in vulns:
        ids = set(v["aliases"])
        hit = [g for g in groups if g["ids"] & ids]
        merged = {"ids": set(ids), "items": [v]}
        for g in hit:
            merged["ids"] |= g["ids"]
            merged["items"] += g["items"]
            groups.remove(g)
        groups.append(merged)
    out = []
    for g in groups:
        items = sorted(g["items"], key=lambda x: (x.get("cvss_score") is None, not x["id"].startswith("GHSA-"), x["id"]))
        best = dict(items[0])
        best["aliases"] = sorted(g["ids"])
        best["cves"] = sorted({c for x in items for c in x["cves"]})
        best["fixed_versions"] = sorted({f for x in items for f in x["fixed_versions"]}, key=_version_key)
        ups = [x["upgrade_to"] for x in items if x.get("upgrade_to")]
        best["upgrade_to"] = max(ups, key=_version_key) if ups else ""
        best["references"] = list(dict.fromkeys(r for x in items for r in x["references"]))[:6]
        if best.get("cvss_score") is None:
            best["severity_label"] = next((x["severity_label"] for x in items if x.get("severity_label")), "")
        best["merged_from"] = [x["id"] for x in items[1:]]
        out.append(best)
    return out


def import_sites(target: Path, dep: dict, limit: int = 3) -> list:
    """Cheap reachability hint: where is the package imported? (not proof the vulnerable code is called)."""
    name = dep["name"]
    if dep["ecosystem"] == "npm":
        rx = re.compile(r"""(?:require\(\s*|from\s+|import\s+|import\(\s*)['"]%s(?:/[^'"]*)?['"]""" % re.escape(name))
        exts = {"js", "jsx", "ts", "tsx", "mjs", "cjs", "vue", "svelte"}
    elif dep["ecosystem"] == "PyPI":
        mod = re.escape(name.replace("-", "_"))
        rx = re.compile(r"^\s*(?:import|from)\s+%s\b" % mod, re.I | re.M)
        exts = {"py"}
    elif dep["ecosystem"] == "Go":
        rx = re.compile(r'"%s(?:/[^"]*)?"' % re.escape(name))
        exts = {"go"}
    else:
        return None  # no import heuristic for this ecosystem
    hits = []
    skip = skip_dirs_for(target)
    for dirpath, dirnames, filenames in os.walk(target):
        dirnames[:] = [d for d in dirnames if d not in skip]
        for fn in filenames:
            if fn.rsplit(".", 1)[-1].lower() not in exts:
                continue
            p = Path(dirpath) / fn
            text = read_text(p, limit=500_000)
            m = rx.search(text)
            if m:
                hits.append("%s:%d" % (rel_posix(p, target), text.count("\n", 0, m.start()) + 1))
                if len(hits) >= limit:
                    return hits
    return hits


def suggest_priority(item: dict, dep: dict) -> str:
    v = item
    score = v.get("cvss_score") or 0
    epss = (v.get("epss") or {}).get("epss") or 0
    if v.get("kev"):
        p = 0
    elif score >= 9.0 or epss >= 0.5:
        p = 1
    elif score >= 7.0 or epss >= 0.1:
        p = 2 if dep.get("direct") is False else 1
    elif score >= 4.0:
        p = 2
    else:
        p = 3
    if dep.get("dev"):
        p += 1  # build/test-time only: lower one level (re-check if dev deps ship)
    return PRIORITIES[min(p, 4)]


def vuln_lookup(deps: list, cache: Path, max_age_h: float = 24, kev: bool = True, epss: bool = True,
                euvd: bool = False, log=print) -> dict:
    queryable = [d for d in deps if d["version"] and not d["private"]]
    sent = []
    results = {}
    batch = 500
    for i in range(0, len(queryable), batch):
        chunk = queryable[i:i + batch]
        queries = [{"package": {"name": d["name"], "ecosystem": d["ecosystem"]}, "version": d["version"]} for d in chunk]
        key = "osv-batch:" + json.dumps(queries, sort_keys=True)
        resp = _cache_get(cache, key, max_age_h)
        if resp is None:
            resp = http_json(OSV_API + "/querybatch", {"queries": queries})
            _cache_put(cache, key, resp)
            sent.extend("%s/%s@%s" % (d["ecosystem"], d["name"], d["version"]) for d in chunk)
        for d, r in zip(chunk, resp.get("results") or []):
            ids = [v.get("id") for v in (r or {}).get("vulns") or [] if v.get("id")]
            token = (r or {}).get("next_page_token")
            while token:
                more = http_json(OSV_API + "/query", {"package": {"name": d["name"], "ecosystem": d["ecosystem"]},
                                                      "version": d["version"], "page_token": token})
                ids += [v.get("id") for v in more.get("vulns") or [] if v.get("id")]
                token = more.get("next_page_token")
            if ids:
                results[(d["ecosystem"], d["name"], d["version"])] = (d, ids)
    from concurrent.futures import ThreadPoolExecutor

    def fetch_vuln(vid):
        v = _cache_get(cache, "osv-vuln:" + vid, max_age_h)
        if v is None:
            v = http_json("%s/vulns/%s" % (OSV_API, urllib.parse.quote(vid)))
            _cache_put(cache, "osv-vuln:" + vid, v)
        return vid, v

    wanted = sorted({vid for _, ids in results.values() for vid in ids})
    with ThreadPoolExecutor(max_workers=8) as pool:
        details = dict(pool.map(fetch_vuln, wanted))
    items = []
    for (_, _, _), (d, ids) in results.items():
        vulns = merge_aliases([summarise_vuln(details[x], d) for x in ids if not details[x].get("withdrawn")])
        if vulns:
            items.append({"dependency": d, "vulns": vulns})
    all_cves = sorted({c for it in items for v in it["vulns"] for c in v["cves"]})
    kev_index, kev_meta = {}, {}
    if kev and all_cves:
        feed = _cache_get(cache, "kev-feed", max_age_h)
        if feed is None:
            feed = http_json(KEV_FEED, timeout=60)
            _cache_put(cache, "kev-feed", feed)
        kev_meta = {"catalogVersion": feed.get("catalogVersion"), "dateReleased": feed.get("dateReleased")}
        kev_index = {x.get("cveID"): x for x in feed.get("vulnerabilities") or []}
    epss_index = {}
    if epss and all_cves:
        for i in range(0, len(all_cves), 100):
            part = all_cves[i:i + 100]
            key = "epss:" + ",".join(part)
            resp = _cache_get(cache, key, max_age_h)
            if resp is None:
                resp = http_json(EPSS_API + "?cve=" + ",".join(part))
                _cache_put(cache, key, resp)
            for row in resp.get("data") or []:
                epss_index[row.get("cve")] = {"epss": float(row.get("epss", 0)), "percentile": float(row.get("percentile", 0)),
                                              "date": row.get("date")}
    euvd_index = {}
    if euvd and all_cves:
        def fetch_euvd(cve):
            resp = _cache_get(cache, "euvd:" + cve, max_age_h * 7)
            if resp is None:
                try:
                    resp = http_json(EUVD_API + "?id=" + urllib.parse.quote(cve), timeout=20)
                except Exception:  # EUVD is best-effort; never fail the audit on it
                    resp = {}
                _cache_put(cache, "euvd:" + cve, resp)
            return cve, resp

        with ThreadPoolExecutor(max_workers=4) as pool:
            for cve, resp in pool.map(fetch_euvd, all_cves[:300]):
                if isinstance(resp, dict) and resp.get("id"):
                    euvd_index[cve] = {"id": resp.get("id"),
                                       "url": "https://euvd.enisa.europa.eu/vulnerability/%s" % resp.get("id")}
    for it in items:
        d = it["dependency"]
        for v in it["vulns"]:
            k = [kev_index[c] for c in v["cves"] if c in kev_index]
            if k:
                v["kev"] = {"cve": k[0].get("cveID"), "dateAdded": k[0].get("dateAdded"),
                            "dueDate": k[0].get("dueDate"),
                            "ransomware": k[0].get("knownRansomwareCampaignUse")}
            e = [epss_index[c] for c in v["cves"] if c in epss_index]
            if e:
                v["epss"] = max(e, key=lambda x: x["epss"])
            u = [euvd_index[c] for c in v["cves"] if c in euvd_index]
            if u:
                v["euvd"] = u[0]
            v["priority"] = suggest_priority(v, d)
        it["vulns"].sort(key=lambda v: (PRIORITIES.index(v["priority"]), -(v.get("cvss_score") or 0)))
        it["priority"] = it["vulns"][0]["priority"]
        fixes = [v["upgrade_to"] for v in it["vulns"] if v.get("upgrade_to")]
        it["upgrade_fixes_all"] = max(fixes, key=_version_key) if fixes else ""
        it["unfixed"] = [v["id"] for v in it["vulns"] if not v.get("upgrade_to")]
        it["kev"] = sorted({v["kev"]["cve"] for v in it["vulns"] if v.get("kev")})
    items.sort(key=lambda it: (PRIORITIES.index(it["priority"]), it["dependency"]["name"]))
    return {"items": items, "queried": len(queryable), "sent_now": sent, "kev": kev_meta,
            "sources": [s for s, on in (("osv.dev", True), ("cisa-kev", kev), ("first-epss", epss), ("enisa-euvd", euvd)) if on]}


def render_vuln_md(inv: dict, res: dict) -> str:
    L = ["# Known vulnerabilities in dependencies", "",
         "Generated %s by `audit.py deps --online`. Sources: %s. KEV catalogue: %s." % (
             iso_now(), ", ".join(res.get("sources") or []), (res.get("kev") or {}).get("catalogVersion") or "n/a"),
         "",
         "Every row is a **candidate**: the version is in an affected range, but `reachable` is unknown until "
         "you confirm the vulnerable function/feature is used (00-methodology §4.1, 09-supply-chain). Record "
         "confirmed ones with `audit.py new-finding` pointing at the lockfile line.", "",
         "Queried %d pinned public packages; %d unpinned and %d private/non-registry packages were not queried "
         "(coverage gap — say so in the report)." % (res.get("queried", 0), len(inv.get("unpinned") or []),
                                                    len(inv.get("private_skipped") or [])), ""]
    if not res.get("items"):
        L += ["No known vulnerabilities for the queried versions **within the databases above** (not proof of safety).", ""]
    if res.get("items"):
        L += ["## By package (upgrade plan)", "",
              "| Prio | Package | Version | Advisories | KEV | Upgrade to (fixes all known) | Still unfixed | Lockfile | Imported at |",
              "|---|---|---|---|---|---|---|---|---|"]
        for it in res["items"]:
            d = it["dependency"]
            L.append("| %s | %s/%s%s | %s | %d | %s | %s | %s | %s:%s | %s |" % (
                it["priority"], d["ecosystem"], md_escape(d["name"]), " (dev)" if d.get("dev") else "",
                md_escape(d["version"]), len(it["vulns"]), "**" + ", ".join(it.get("kev") or []) + "**" if it.get("kev") else "no",
                md_escape(it.get("upgrade_fixes_all") or "none"), ", ".join(it.get("unfixed") or []) or "—",
                d["file"], d.get("line") or "?",
                "unknown" if it.get("imported_at") is None else (", ".join(it["imported_at"]) or "not found by name")))
        L += ["", "## All advisories", ""]
    L += ["| Prio | Package | Version | Advisory | CVE / EUVD | CVSS | KEV | EPSS | Fix | Lockfile | Imported at |",
          "|---|---|---|---|---|---|---|---|---|---|---|"]
    for it in res.get("items") or []:
        d = it["dependency"]
        for v in it["vulns"]:
            ep = v.get("epss") or {}
            L.append("| %s | %s/%s%s | %s | [%s](%s) | %s | %s | %s | %s | %s | %s:%s | %s |" % (
                v["priority"], d["ecosystem"], md_escape(d["name"]), " (dev)" if d.get("dev") else "", md_escape(d["version"]),
                v["id"], v["osv_url"],
                (", ".join(v["cves"][:2]) or "—") + ((" · [%s](%s)" % (v["euvd"]["id"], v["euvd"]["url"])) if v.get("euvd") else ""),
                ("%.1f" % v["cvss_score"]) if v.get("cvss_score") is not None else (v.get("severity_label") or "—"),
                ("**yes** (due %s)" % v["kev"].get("dueDate")) if v.get("kev") else "no",
                ("%.1f%% (p%.0f)" % (ep["epss"] * 100, ep["percentile"] * 100)) if ep else "—",
                md_escape(v.get("upgrade_to") or ", ".join(v.get("fixed_versions") or []) or "none yet"),
                d["file"], d.get("line") or "?",
                "unknown" if it.get("imported_at") is None else (", ".join(it["imported_at"]) or "not found by name")))
    L += ["", "## Telling the project author", "",
          "- Your own project: fix in priority order; KEV rows first (they are exploited in the wild).",
          "- Someone else's project: **never open a public issue with vulnerability details.** Use the project's "
          "`SECURITY.md` contact or GitHub private vulnerability reporting, give them the table rows that apply, and "
          "agree on a disclosure date (90 days is the common default).",
          "- Ongoing monitoring: enable Dependabot/Renovate alerts, or watch the products in OpenCVE.", ""]
    return "\n".join(L)


def cmd_deps(args) -> int:
    target = resolve_target(args)
    out = find_report_dir(target, args.out)
    out.mkdir(parents=True, exist_ok=True)
    protect_dir(out)
    inv = collect_dependencies(target)
    if args.prod_only:
        inv["dependencies"] = [d for d in inv["dependencies"] if not d.get("dev")]
    if args.include_private:
        for d in inv["dependencies"]:
            d["private"] = False
    save_json(out / DEPS_INVENTORY, inv)
    queryable = [d for d in inv["dependencies"] if d["version"] and not d["private"]]
    if not args.online:
        if args.json:
            print(json.dumps({"inventory": inv, "would_send": len(queryable)}, indent=2, ensure_ascii=False))
            return 0
        print("Dependencies: %d from %d file(s)  %s" % (len(inv["dependencies"]), len(inv["files"]),
                                                      "  ".join("%s:%d" % kv for kv in sorted(inv["counts"].items()))))
        if inv["unparsed_manifests"]:
            print("Not parsed (use osv-scanner/trivy with consent): " + ", ".join(inv["unparsed_manifests"][:8]))
        if inv["unpinned"]:
            print("Unpinned (no lockfile version, cannot be checked): %d" % len(inv["unpinned"]))
        print("Private/non-registry (never sent): %d" % len(inv["private_skipped"]))
        print("Saved: %s" % (out / DEPS_INVENTORY))
        print("")
        print("Known-vulnerability lookup is OFF (offline default). With the owner's consent it would send:")
        print("  - %d package name+version pairs -> api.osv.dev (OSV: GitHub Advisories, PyPI, npm, Go, RustSec, ...)" % len(queryable))
        print("  - CVE ids only -> api.first.org (EPSS)      - nothing -> cisa.gov (KEV catalogue is downloaded whole)")
        print("  - with --euvd: CVE ids only -> euvdservices.enisa.europa.eu")
        print("No source code, paths or private package names are sent. After approval run:")
        print("  audit.py deps <target> --online")
        return 0
    raw = out / "raw"
    raw.mkdir(parents=True, exist_ok=True)
    try:
        res = vuln_lookup(inv["dependencies"], raw / "vulndb-cache",
                          max_age_h=args.max_age, kev=not args.no_kev, epss=not args.no_epss, euvd=args.euvd)
    except (OSError, ValueError) as exc:  # URLError/HTTPError/timeout are OSError; bad JSON is ValueError
        print("error: vulnerability lookup failed: %s (nothing was recorded; retry or use osv-scanner)" % exc,
              file=sys.stderr)
        return 3
    for it in res["items"]:
        it["imported_at"] = import_sites(target, it["dependency"])
    save_json(raw / "_vulndb_consent.json", {"approved_at": iso_now(), "endpoints": res["sources"],
                                              "packages_sent": res["sent_now"], "note": "--online given by the operator"})
    report = {"generated": iso_now(), "target": str(target), "sources": res["sources"], "kev": res["kev"],
              "queried": res["queried"], "unpinned": inv["unpinned"], "private_skipped": inv["private_skipped"],
              "items": res["items"]}
    save_json(out / VULN_JSON, report)
    write_text(out / VULN_MD, render_vuln_md(inv, res))
    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 0
    n = sum(len(it["vulns"]) for it in res["items"])
    kevn = sum(1 for it in res["items"] for v in it["vulns"] if v.get("kev"))
    print("Queried %d packages: %d vulnerable package(s), %d advisories, %d in CISA KEV" % (
        res["queried"], len(res["items"]), n, kevn))
    for it in res["items"][:25]:
        d, v = it["dependency"], it["vulns"][0]
        print("  %-4s %s/%s@%s  %d advisories%s  upgrade to: %s  (%s:%s)" % (
            it["priority"], d["ecosystem"], d["name"], d["version"], len(it["vulns"]),
            " [KEV: %s]" % ", ".join(it["kev"]) if it.get("kev") else "", it.get("upgrade_fixes_all") or "no fix yet",
            d["file"], d.get("line") or "?"))
    print("Saved: %s" % (out / VULN_MD))
    print("Next: check reachability for each row, then record confirmed ones with audit.py new-finding.")
    return 0
