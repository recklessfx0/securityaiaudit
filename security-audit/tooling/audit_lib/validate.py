"""audit_lib.validate: findings schema validation and evidence checks.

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
# findings: schema validation + evidence checks
# ---------------------------------------------------------------------------

def compile_schema():
    return load_json(PACK_DIR / "templates" / "findings.schema.json", {})


def validate_schema(instance, schema, path="$"):
    errors = []
    if not isinstance(schema, dict):
        return errors
    t = schema.get("type")
    if t == "object":
        if not isinstance(instance, dict):
            return ["%s: expected object" % path]
        for key in schema.get("required", []):
            if key not in instance:
                errors.append("%s: missing required field '%s'" % (path, key))
        props = schema.get("properties", {}) or {}
        for key, val in instance.items():
            if key in props:
                errors += validate_schema(val, props[key], path + "." + key)
            elif schema.get("additionalProperties") is False:
                errors.append("%s: unexpected field '%s'" % (path, key))
    elif t == "array":
        if not isinstance(instance, list):
            return ["%s: expected array" % path]
        if schema.get("minItems") and len(instance) < schema["minItems"]:
            errors.append("%s: needs at least %d item(s)" % (path, schema["minItems"]))
        if "items" in schema:
            for i, item in enumerate(instance):
                errors += validate_schema(item, schema["items"], "%s[%d]" % (path, i))
    elif t == "string":
        if not isinstance(instance, str):
            return ["%s: expected string" % path]
        if schema.get("minLength") and len(instance) < schema["minLength"]:
            errors.append("%s: shorter than %d chars" % (path, schema["minLength"]))
        if schema.get("pattern") and not re.search(schema["pattern"], instance):
            errors.append("%s: does not match %s" % (path, schema["pattern"]))
    elif t == "integer":
        if not isinstance(instance, int) or isinstance(instance, bool):
            return ["%s: expected integer" % path]
        if schema.get("minimum") is not None and instance < schema["minimum"]:
            errors.append("%s: below minimum %s" % (path, schema["minimum"]))
        if schema.get("maximum") is not None and instance > schema["maximum"]:
            errors.append("%s: above maximum %s" % (path, schema["maximum"]))
    elif t == "number":
        if not isinstance(instance, (int, float)) or isinstance(instance, bool):
            return ["%s: expected number" % path]
        if schema.get("minimum") is not None and instance < schema["minimum"]:
            errors.append("%s: below minimum %s" % (path, schema["minimum"]))
        if schema.get("maximum") is not None and instance > schema["maximum"]:
            errors.append("%s: above maximum %s" % (path, schema["maximum"]))
    elif t == "boolean":
        if not isinstance(instance, bool):
            return ["%s: expected boolean" % path]
    if "enum" in schema and instance not in schema["enum"]:
        errors.append("%s: %r not in %s" % (path, instance, schema["enum"]))
    if "const" in schema and instance != schema["const"]:
        errors.append("%s: expected %r" % (path, schema["const"]))
    return errors


def norm_ws(value: str) -> str:
    return re.sub(r"\s+", " ", str(value)).strip()


TEST_PATH = re.compile(r"(?:^|/)(?:tests?|__tests__|spec|specs|fixtures?|testdata|examples?|samples?|mocks?)/|"
                       r"(?:^|/)(?:test_[^/]*|[^/]*_test\.\w+|[^/]*\.(?:test|spec)\.\w+|conftest\.py)$", re.I)


def is_test_path(rel: str) -> bool:
    return bool(TEST_PATH.search(rel.replace("\\", "/")))


def source_line(path: Path, line: int) -> str:
    try:
        lines = read_text(path).splitlines()
    except OSError:
        return ""
    if 1 <= line <= len(lines):
        return redact_matches(lines[line - 1].strip())[:200]
    return ""


_BASENAME_CACHE = {}


def target_basenames(target: Path) -> dict:
    key = str(target)
    if key not in _BASENAME_CACHE:
        idx = {}
        skip = skip_dirs_for(target)
        for dirpath, dirnames, filenames in os.walk(target):
            dirnames[:] = [d for d in dirnames if d not in skip]
            for n in filenames:
                idx.setdefault(n.lower(), []).append(Path(dirpath) / n)
        _BASENAME_CACHE[key] = idx
    return _BASENAME_CACHE[key]


def snippet_anchor(path: Path, line, snippet: str, window: int = 3):
    """Return (ok, found_line). The snippet must appear within +/-window lines of the cited line."""
    want = norm_ws(snippet)
    if not want:
        return True, line
    try:
        lines = read_text(path).splitlines()
    except OSError:
        return False, None
    def hit(i):
        raw_line = lines[i]
        return want in norm_ws(raw_line) or want in norm_ws(redact_matches(raw_line))
    if isinstance(line, int) and not isinstance(line, bool):
        for i in range(max(0, line - 1 - window), min(len(lines), line + window)):
            if hit(i):
                return True, i + 1
    for i in range(len(lines)):
        if hit(i):
            return False, i + 1
    return False, None


def count_lines(path: Path) -> int:
    try:
        with open(path, "rb") as fh:
            return sum(1 for _ in fh)
    except OSError:
        return -1


def resolve_report_target(out: Path, data: dict, cli_target: Path) -> Path:
    meta_target = (data.get("meta") or {}).get("target")
    if meta_target:
        p = Path(meta_target).expanduser()
        if p.is_absolute() and p.is_dir():
            return p.resolve()
        candidate = (out.parent / p).resolve()
        if candidate.is_dir():
            return candidate
        candidate = (out / p).resolve()
        if candidate.is_dir():
            return candidate
    return cli_target


def check_finding(f: dict, idx: int, target: Path, out: Path) -> tuple:
    errors, warnings = [], []
    fid = f.get("id", "#%d" % idx)
    locs = f.get("locations") or []
    if not isinstance(locs, list):
        errors.append("%s: locations must be an array" % fid)
        locs = []
    if not locs:
        errors.append("%s: locations is empty (evidence standard requires file:line)" % fid)
    seen_loc = set()
    target_res = target.resolve()
    for i, loc in enumerate(locs):
        if not isinstance(loc, dict):
            errors.append("%s.locations[%d]: expected object" % (fid, i))
            continue
        file = loc.get("file")
        if not file:
            errors.append("%s.locations[%d]: missing file" % (fid, i))
            continue
        p = Path(file)
        resolved = (p if p.is_absolute() else (target_res / p)).resolve()
        try:
            inside = os.path.commonpath([str(resolved), str(target_res)]) == str(target_res)
        except ValueError:
            inside = False
        if not inside:
            errors.append("%s.locations[%d]: %s is outside the target (%s)" % (fid, i, file, target_res))
            continue
        if not resolved.is_file():
            errors.append("%s.locations[%d]: file does not exist: %s" % (fid, i, file))
            continue
        line = loc.get("line")
        if line is not None:
            if not isinstance(line, int) or isinstance(line, bool):
                errors.append("%s.locations[%d]: line is not an integer" % (fid, i))
            else:
                n = count_lines(resolved)
                if n >= 0 and (line < 1 or line > n):
                    errors.append("%s.locations[%d]: line %d out of range (file has %d lines)" % (fid, i, line, n))
        else:
            warnings.append("%s.locations[%d]: no line number; anchor the evidence to a line" % (fid, i))
        snippet = loc.get("snippet")
        if isinstance(snippet, str) and snippet.strip():
            ok, found = snippet_anchor(resolved, line, snippet)
            if not ok:
                if found:
                    errors.append("%s.locations[%d]: snippet is at line %d, not near cited line %s (stale evidence; "
                                  "re-check and update the line)" % (fid, i, found, line))
                else:
                    errors.append("%s.locations[%d]: snippet not found in %s (hallucinated or stale evidence)"
                                  % (fid, i, file))
        elif isinstance(line, int) and not isinstance(line, bool):
            warnings.append("%s.locations[%d]: no snippet; add the cited code so drift/hallucination is detectable "
                            "(new-finding fills it automatically)" % (fid, i))
        key = (str(resolved), loc.get("line"))
        if key in seen_loc:
            warnings.append("%s: duplicate location %s:%s" % (fid, file, loc.get("line")))
        seen_loc.add(key)
        if "security-audit" in resolved.parts and "security-audit" not in target_res.parts:
            warnings.append("%s: location points into the audit pack, which is out of scope" % fid)

    for key in ["title", "impact", "fix"]:
        val = f.get(key)
        if isinstance(val, str) and len(val.strip()) < 12:
            warnings.append("%s: '%s' is too short to be actionable" % (fid, key))
    trace = f.get("trace") or []
    if not trace:
        warnings.append("%s: no source->sink trace" % fid)
    else:
        if not any((":" in str(t) and re.search(r":\d+", str(t))) for t in trace):
            warnings.append("%s: trace entries should cite file:line" % fid)
        for t in trace:
            for m in re.finditer(r"([\w./\\-]+\.[A-Za-z0-9]{1,6}):(\d+)", str(t)):
                tp = (target_res / m.group(1)).resolve()
                try:
                    inside = os.path.commonpath([str(tp), str(target_res)]) == str(target_res)
                except ValueError:
                    inside = False
                if not inside:
                    continue
                if not tp.is_file():
                    cands = target_basenames(target_res).get(Path(m.group(1)).name.lower(), [])
                    if not cands:
                        warnings.append("%s: trace cites %s, which does not exist in the target" % (fid, m.group(0)))
                        continue
                    if len(cands) > 1:
                        continue  # ambiguous basename: can't range-check, don't guess
                    tp = cands[0]
                if tp.is_file():
                    n = count_lines(tp)
                    if n >= 0 and not 1 <= int(m.group(2)) <= n:
                        warnings.append("%s: trace cites %s but the file has %d lines" % (fid, m.group(0), n))
    if not str(f.get("refutation_attempted") or "").strip():
        warnings.append("%s: 'refutation_attempted' is empty (Pass B is mandatory)" % fid)
    if f.get("status") == "Confirmed" and not str(f.get("poc") or "").strip():
        warnings.append("%s: Confirmed without a PoC or tool evidence" % fid)
    if f.get("status") in ("Probable", "Possible") and not str(f.get("validation_plan") or "").strip():
        warnings.append("%s: %s without a validation_plan (the local/staging check that would confirm or disprove it)"
                        % (fid, f.get("status")))
    if f.get("priority") in ("P0", "P1") and f.get("status") == "Possible":
        warnings.append("%s: P0/P1 with status Possible (inflated severity, or finish the trace)" % fid)
    cvss = f.get("cvss4") or {}
    if not isinstance(cvss, dict):
        errors.append("%s: cvss4 must be an object" % fid)
        cvss = {}
    vector = cvss.get("vector")
    if vector:
        if not vector.startswith("CVSS:4.0/"):
            errors.append("%s: CVSS vector must start with CVSS:4.0/" % fid)
        else:
            metrics = vector.split("/")[1:]
            allowed = {"AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA",
                       "E", "CR", "IR", "AR", "MAV", "MAC", "MAT", "MPR", "MUI", "MVC", "MVI",
                       "MVA", "MSC", "MSI", "MSA", "S", "AU", "R", "V", "RE", "U"}
            for metric in metrics:
                key = metric.split(":")[0]
                if key not in allowed:
                    errors.append("%s: unknown CVSS metric %r" % (fid, key))
            if len(metrics) < 11:
                warnings.append("%s: CVSS vector looks incomplete (base metrics are 11)" % fid)
    score = cvss.get("score")
    if score is not None:
        if not isinstance(score, (int, float)) or isinstance(score, bool) or not 0 <= score <= 10:
            errors.append("%s: CVSS score must be 0..10" % fid)
        else:
            pr = f.get("priority")
            if score >= 9.0 and pr not in ("P0", "P1"):
                warnings.append("%s: CVSS %.1f but priority %s" % (fid, score, pr))
            if score < 4.0 and pr in ("P0", "P1"):
                warnings.append("%s: CVSS %.1f but priority %s" % (fid, score, pr))
    for cwe in f.get("cwe") or []:
        if not re.fullmatch(r"CWE-\d+", str(cwe)):
            errors.append("%s: bad CWE id %r" % (fid, cwe))
    for a in f.get("owasp_top10_2025") or []:
        if a not in OWASP_IDS:
            errors.append("%s: bad OWASP Top 10:2025 id %r" % (fid, a))
    if not f.get("owasp_top10_2025"):
        warnings.append("%s: no OWASP Top 10:2025 mapping (use A01..A10 or explain why none fits)" % fid)
    for v in f.get("asvs") or []:
        if not re.fullmatch(r"V\d{1,2}(?:\.\d+)*", str(v)):
            warnings.append("%s: ASVS value %r should look like V8 or V8.2.1" % (fid, v))
    if (f.get("status") == "Confirmed") and f.get("confidence") not in ("High", "Medium"):
        warnings.append("%s: Confirmed with confidence %r" % (fid, f.get("confidence")))
    md_path = out / "findings" / (str(fid) + ".md")
    if not md_path.is_file():
        warnings.append("%s: findings/%s.md is missing (run render)" % (fid, fid))

    blob = json.dumps(f, ensure_ascii=False)
    for label, rx in SECRET_PATTERNS:
        for m in rx.finditer(blob):
            val = m.group(0)
            if SECRET_PLACEHOLDER.search(val):
                continue
            if label == "generic-secret":
                warnings.append("%s: possible secret value in the report; redact to first4...last2" % fid)
            else:
                errors.append("%s: unredacted %s in the report; use first4...last2" % (fid, label))
            break
    return errors, warnings


def validate_findings(data: dict, target: Path, out: Path, strict: bool = False) -> dict:
    errors, warnings = [], []
    schema = compile_schema()
    if schema:
        errors += validate_schema(data, schema)
    if not isinstance(data, dict):
        return {"errors": ["findings.json: top level must be an object"], "warnings": [],
                "counts": {}, "status_counts": {}, "findings": 0, "ok": False, "verdict": "FAIL"}
    meta = data.get("meta")
    if not isinstance(meta, dict):
        errors.append("findings.json: missing 'meta' object")
        meta = {}
    for key in ["project", "date", "mode", "commit"]:
        if not str(meta.get(key) or "").strip():
            errors.append("meta.%s is required" % key)
    if meta.get("mode") and meta["mode"] not in MODES:
        errors.append("meta.mode %r not in %s" % (meta["mode"], MODES))
    if meta.get("date") and not re.fullmatch(r"\d{4}-\d{2}-\d{2}", str(meta["date"])):
        errors.append("meta.date must be YYYY-MM-DD")
    if meta.get("status") and meta["status"] not in ("draft", "final"):
        errors.append("meta.status must be draft or final")
    if meta.get("status") == "final" and not (meta.get("executive_summary") or "").strip():
        warnings.append("meta.status is final but executive_summary is empty")
    if meta.get("status") == "final" and not (meta.get("residual_risk") or "").strip():
        warnings.append("meta.status is final but residual_risk is empty")
    if meta.get("status") == "final" and not (meta.get("positive_observations") or []):
        warnings.append("meta.status is final but no positive observations were recorded")
    if meta.get("status") == "final" and not (data.get("findings") or []):
        warnings.append("meta.status is final but there are zero findings; confirm the coverage ledger and positive observations")
    if meta.get("mode") in ("standard", "deep") and not (out / "threat-model.md").is_file():
        warnings.append("threat-model.md is missing for mode %r (STRIDE pass on the top 3 assets)" % meta.get("mode"))
    elif meta.get("mode") in ("standard", "deep") and (out / "threat-model.md").is_file() and "<system>" in read_text(out / "threat-model.md"):
        warnings.append("threat-model.md still contains the template placeholder <system>")
    if meta.get("status") == "final" and meta.get("mode") in INTAKE_MODES:
        intake = intake_state(out, meta.get("mode"))
        if intake and not intake["exists"]:
            warnings.append("meta.status is final but questions.md (owner intake) is missing")
        elif intake and intake["open"]:
            warnings.append("meta.status is final but owner intake questions %s are unanswered; record the answer, "
                            "or \"unknown\" if the owner does not know" % ", ".join(intake["open"]))

    findings = data.get("findings")
    if not isinstance(findings, list):
        errors.append("findings must be a list")
        findings = []
    ids = Counter()
    triples = Counter()
    for i, f in enumerate(findings):
        if not isinstance(f, dict):
            errors.append("findings[%d]: expected object" % i)
            continue
        fid = f.get("id", "#%d" % i)
        ids[fid] += 1
        e, w = check_finding(f, i, target, out)
        errors += e
        warnings += w
        loc0 = (f.get("locations") or [{}])[0]
        triples[(f.get("title", "").strip().lower(), loc0.get("file"), loc0.get("line"))] += 1
    for fid, n in ids.items():
        if n > 1:
            errors.append("duplicate finding id %s (%d times)" % (fid, n))
    e, w = check_rejected(data, findings, target)
    errors += e
    warnings += w
    e, w = check_patches(data, findings, target, out)
    errors += e
    warnings += w
    cmp_ = compare_findings(data, target)
    if cmp_:
        for r in cmp_["items"]:
            if r["class"] == "MISSING":
                warnings.append("baseline %s (%s at %s:%s) is not re-reported but %s; re-record it with "
                                "new-finding or refute it with reject" % (
                                    r.get("baseline_id"), r.get("title"), r.get("file"), r.get("line") or "?",
                                    r.get("evidence")))
        for r in cmp_["reopened"]:
            warnings.append("baseline refutation %s at %s:%s was re-opened (%s); re-check it and record a new "
                            "reject or a finding" % (r.get("baseline_id"), r.get("file"), r.get("line") or "?",
                                                     r.get("why")))
    e, w = check_spot_check(data, findings, meta)
    errors += e
    warnings += w
    for key, n in triples.items():
        if n > 1:
            warnings.append("possible duplicate: %d findings share title+location %r" % (n, key))

    coverage = out / "coverage.md"
    cov_json = load_coverage(out)
    if (out / COVERAGE_JSON).is_file() and cov_json is None:
        errors.append("coverage.json is not a valid JSON object")
    if cov_json is not None:
        e, w = coverage_problems(cov_json)
        errors += e
        warnings += w
        if coverage.is_file() and "fill in after the audit" in read_text(coverage):
            warnings.append("coverage.md still contains the placeholder reviewed-coverage statement")
    elif coverage.is_file():
        cov = read_text(coverage)
        reviewed = len(re.findall(r"\|\s*(full|skimmed)\s*\|", cov))
        if reviewed == 0:
            warnings.append("coverage.md has no component marked full or skimmed")
        if "fill in after the audit" in cov:
            warnings.append("coverage.md still contains the placeholder reviewed-coverage statement")
    else:
        warnings.append("coverage.md is missing")
    report = out / "REPORT.md"
    findings_json = out / "findings.json"
    if not report.is_file():
        warnings.append("REPORT.md is missing (run render)")
    elif findings_json.is_file() and report.stat().st_mtime + 1 < findings_json.stat().st_mtime:
        warnings.append("REPORT.md is older than findings.json (run render)")

    counts = {p: sum(1 for f in findings if isinstance(f, dict) and f.get("priority") == p) for p in PRIORITIES}
    status_counts = {s: sum(1 for f in findings if isinstance(f, dict) and f.get("status") == s) for s in STATUSES}
    ok = not errors and not (strict and warnings)
    return {"errors": errors, "warnings": warnings, "counts": counts,
            "status_counts": status_counts, "findings": len(findings),
            "ok": ok, "verdict": "PASS" if ok else "FAIL"}


def cmd_validate(args) -> int:
    target = resolve_target(args)
    out = find_report_dir(target, args.out)
    findings_path = Path(args.findings).resolve() if args.findings else (out / "findings.json")
    data = load_json(findings_path, None)
    if data is None:
        print("error: cannot read %s" % findings_path, file=sys.stderr)
        return 2
    target = resolve_report_target(out, data if isinstance(data, dict) else {}, target)
    result = validate_findings(data, target, out, strict=args.strict)
    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
    else:
        for w in result["warnings"]:
            print("WARN:  " + w)
        for e in result["errors"]:
            print("ERROR: " + e)
        print("validate: %d finding(s), %d error(s), %d warning(s)" % (
            result["findings"], len(result["errors"]), len(result["warnings"])))
        if result["errors"]:
            print("VERDICT: FAIL")
        elif not result["ok"]:
            print("VERDICT: FAIL (--strict: %d warning(s) treated as errors)" % len(result["warnings"]))
        else:
            print("VERDICT: PASS" + (" (strict)" if args.strict else ""))
    return 0 if result["ok"] else 1
