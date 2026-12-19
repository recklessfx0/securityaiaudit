"""audit_lib.scan: built-in native sweeps, scan plan, consent and the scan command.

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

# Single-line comment markers per extension. A dangerous-sink match on a line that is only a comment
# ("// TODO: drop eval()", "# os.system(cmd) was removed") is noise for the native sweep. Secrets, authz and
# config hints are still reported on comment lines (a key in a comment is still a leaked key).
LINE_COMMENT_PREFIXES = {}
for _exts, _prefixes in (
        (("js", "jsx", "mjs", "cjs", "ts", "tsx", "java", "kt", "kts", "go", "c", "h", "cc", "cpp", "hpp", "cs",
          "swift", "scala", "rs", "dart", "groovy", "gradle", "vue", "svelte"), ("//",)),
        (("php",), ("//", "#")),
        (("py", "rb", "sh", "bash", "zsh", "pl", "pm", "r", "ps1", "psm1", "tf", "yml", "yaml", "toml",
          "dockerfile", "mk"), ("#",)),
        (("sql", "lua", "hs"), ("--",)),
):
    for _e in _exts:
        LINE_COMMENT_PREFIXES[_e] = _prefixes


def is_comment_line(ext: str, line: str) -> bool:
    prefixes = LINE_COMMENT_PREFIXES.get(ext)
    if not prefixes:
        return False
    stripped = line.lstrip()
    if ext == "php" and stripped.startswith("#["):
        return False  # PHP 8 attribute, not a comment
    if stripped.startswith("#!"):
        return False  # shebang
    return stripped.startswith(prefixes)


def native_scan(target: Path, raw: Path) -> dict:
    files = []
    vscode_tasks = []
    skip = skip_dirs_for(target)
    for dirpath, dirnames, filenames in os.walk(target):
        # .vscode/ is skipped as editor noise, but tasks.json can run a command when the folder is opened.
        tasks = Path(dirpath) / ".vscode" / "tasks.json"
        if ".vscode" in dirnames and tasks.is_file() and is_text_file(tasks):
            vscode_tasks.append(os.path.relpath(tasks, target).replace("\\", "/"))
        dirnames[:] = [d for d in dirnames if d not in skip]
        for n in filenames:
            p = Path(dirpath) / n
            rel = os.path.relpath(p, target).replace("\\", "/")
            if rel.startswith(DEFAULT_OUT + "/") or "/" + DEFAULT_OUT + "/" in rel:
                continue
            if is_text_file(p):
                files.append(rel)
                if len(files) >= 20000:
                    break
        if len(files) >= 20000:
            break

    buckets = {
        "grep-dangerous-sinks.txt": [],
        "grep-secret-patterns.txt": [],
        "grep-php-taint-hints.txt": [],
        "grep-authz-hints.txt": [],
        "grep-config-hints.txt": [],
        "grep-ai-injection.txt": [],
        TROJAN_BUCKET: trojan_scan(target, files, vscode_tasks),
    }
    counts = Counter({TROJAN_BUCKET: len(buckets[TROJAN_BUCKET])} if buckets[TROJAN_BUCKET] else {})
    php_taint = re.compile(r"\$_+(?:GET|POST|REQUEST|COOKIE|FILES)\b")
    # Keep the specific rule name in the output: "[dangerous-sink:eval]" tells the auditor which
    # refutation checklist (00-methodology §4.1) applies; a bare "[dangerous-sink]" did not.
    sinks = [("dangerous-sink:" + n, rx, "grep-dangerous-sinks.txt", n) for n, rx in DANGEROUS_SINKS]
    sinks += [("authz-hint:" + n, rx, "grep-authz-hints.txt", n) for n, rx in AUTHZ_HINTS]
    sinks += [("config-hint:" + n, rx, "grep-config-hints.txt", n) for n, rx in CONFIG_HINTS]
    seen = set()
    comment_skips = 0
    for rel in files:
        path = target / rel
        try:
            text = read_text(path, limit=1_000_000)
        except OSError:
            continue
        ext = rel.rsplit(".", 1)[-1].lower() if "." in rel else ""
        base = rel.rsplit("/", 1)[-1]
        # Test/fixture paths are still reported (tests leak real keys too) but tagged for triage.
        tag = " {test-path}" if is_test_path(rel) else ""
        is_agent_file = any(glob_match(rel, p) or glob_match(base, p) for p in AGENT_INSTRUCTION_FILES)
        if is_agent_file:
            buckets["grep-ai-injection.txt"].append(
                "%s:1: [agent-instruction-file] review as code: AI tools load this file as instructions" % rel)
            counts["grep-ai-injection.txt"] += 1
        line_starts = None
        for line_no, line in enumerate(text.splitlines(), 1):
            for name, rx, sev in HIDDEN_UNICODE:
                probe = line[1:] if (line_no == 1 and line.startswith("\ufeff")) else line
                hits = rx.findall(probe)
                if hits:
                    cps = sorted({"U+%04X" % ord(c) for c in hits})
                    buckets["grep-ai-injection.txt"].append("%s:%d: [hidden-unicode:%s/%s] %d char(s): %s" % (
                        rel, line_no, name, sev, len(hits), " ".join(cps[:8])))
                    counts["grep-ai-injection.txt"] += 1
            if AGENT_INJECTION.search(line):
                buckets["grep-ai-injection.txt"].append("%s:%d: [prompt-injection-text] %s" % (
                    rel, line_no, redact_matches(line.strip()[:220])))
                counts["grep-ai-injection.txt"] += 1
            if len(line) > 4000:
                continue
            comment = is_comment_line(ext, line)
            for label, rx, bucket, short in sinks:
                allowed = SINK_LANG.get(short)
                if allowed is not None and ext not in allowed:
                    continue
                if not rx.search(line):
                    continue
                if comment and bucket == "grep-dangerous-sinks.txt":
                    comment_skips += 1
                    continue
                key = (bucket, rel, line_no, label)
                if key in seen:
                    continue
                seen.add(key)
                snippet = redact_matches(line.strip()[:220])
                buckets[bucket].append("%s:%d: [%s]%s %s" % (rel, line_no, label, tag, snippet))
                counts[bucket] += 1
            if ext == "php" and php_taint.search(line) and re.search(
                    r"(query|exec|include|require|echo|print|system|file_|header|eval|unserialize)", line, re.I):
                buckets["grep-php-taint-hints.txt"].append("%s:%d: %s" % (rel, line_no, line.strip()[:220]))
                counts["grep-php-taint-hints.txt"] += 1
        for name, rx in SECRET_PATTERNS:
            for m in rx.finditer(text):
                val = m.group(0)
                if SECRET_PLACEHOLDER.search(val):
                    continue
                key = ("secret", rel, name, val)
                if key in seen:
                    continue
                seen.add(key)
                if line_starts is None:
                    line_starts = [0] + [i + 1 for i, ch in enumerate(text) if ch == "\n"]
                line_no = bisect.bisect_right(line_starts, m.start())
                start = max(0, m.start() - 20)
                end = min(len(text), m.end() + 20)
                context = text[start:end].replace("\n", " ")[:200]
                buckets["grep-secret-patterns.txt"].append(
                    "%s:%d: [%s]%s ...%s..." % (rel, line_no, name, tag, redact_matches(context)))
                counts["grep-secret-patterns.txt"] += 1

    for name, lines in buckets.items():
        write_text(raw / name, "\n".join(lines[:2000]) + ("\n" if lines else ""))
    commit_lines, notes = git_integrity(target)
    write_text(raw / GIT_INTEGRITY_FILE, "\n".join(notes + commit_lines) + "\n")
    if commit_lines:
        counts[GIT_INTEGRITY_FILE] = len(commit_lines)
    write_text(raw / "inventory.txt", "\n".join(
        ["files by extension:"] +
        ["%6d  .%s" % (n, e or "(none)") for e, n in Counter(
            f.rsplit(".", 1)[-1].lower() if "." in f else "" for f in files).most_common(30)]) + "\n")
    risky = [f for f in files if any(glob_match(f, p) for p in RISKY_FILE_PATTERNS)]
    write_text(raw / "risky-files.txt", "\n".join(risky[:500]) + ("\n" if risky else ""))
    return {"files_scanned": len(files), "findings": dict(counts),
            "outputs": [k for k, v in buckets.items() if v] + ([GIT_INTEGRITY_FILE] if commit_lines else []), "risky_files": len(risky),
            "comment_sink_lines_skipped": comment_skips}


COMMON_TOOLS = ["gitleaks", "trufflehog", "semgrep", "osv-scanner", "trivy", "syft",
                "bandit", "checkov", "hadolint", "shellcheck", "actionlint", "zizmor"]


def build_scan_plan(target: Path, pack: Path, raw: Path, offline: bool) -> dict:
    """Describe installed/applicable tools and the optional tools that are not installed."""
    index = load_tools_index()
    catalog = {t["id"]: t for t in index.get("tools", [])}
    specs = tool_specs(target, pack, raw, offline)
    entries = []
    seen_ids = set()
    for spec in specs:
        base = spec["name"].split(":")[0]
        if base in seen_ids:
            continue
        seen_ids.add(base)
        meta = catalog.get(base, {})
        entries.append({
            "id": base,
            "name": meta.get("name", base),
            "category": meta.get("category", "other"),
            "description": meta.get("description", ""),
            "risk": meta.get("risk", "read-only"),
            "network": meta.get("network", spec.get("network", False)),
            "output": meta.get("output", spec.get("out", "")),
            "installed": True,
            "applicable": True,
            "command": meta.get("command", " ".join(spec.get("cmd", []))),
        })
    auto_ids = [t["id"] for t in index.get("tools", []) if t.get("auto")]
    present = {e["id"] for e in entries}
    not_installed, not_applicable = [], []
    for tid in auto_ids:
        if tid in present:
            continue
        meta = catalog.get(tid, {})
        if tool_installed(meta):
            not_applicable.append({"id": tid, "name": meta.get("name", tid), "reason": "installed but not applicable to this target"})
        else:
            not_installed.append({"id": tid, "name": meta.get("name", tid), "reason": "not installed"})
    return {
        "target": str(target),
        "offline": offline,
        "entries": entries,
        "not_installed": not_installed,
        "not_applicable": not_applicable,
        "auto_ids": auto_ids,
        "consent": index.get("consent", {}),
    }


def print_scan_plan(plan: dict) -> None:
    print("External tools are optional. Nothing below is installed or run automatically.")
    print("")
    if plan["entries"]:
        print("Installed and applicable (approval required):")
        for e in plan["entries"]:
            net = "network" if e["network"] and not plan["offline"] else ("offline-safe" if not e["network"] else "network blocked")
            print("  %-22s %-12s %-10s %s" % (e["id"], e["category"], e["risk"], net))
            if e.get("description"):
                print("      " + e["description"])
    else:
        print("No applicable external tools are installed. The built-in sweeps can still run.")
    if plan["not_installed"]:
        print("")
        print("Optional tools not installed:")
        print("  " + ", ".join(x["id"] for x in plan["not_installed"]))
    if plan.get("not_applicable"):
        print("")
        print("Installed but not applicable to this target:")
        print("  " + ", ".join(x["id"] for x in plan["not_applicable"]))
    print("")
    print("Built-in sweeps (native-grep, risky-file inventory, secrets/sink hints) always run and need no external tool.")
    print("Known CVEs in dependencies without installing anything: audit.py deps <target> (offline inventory),")
    print("  then, with the owner's consent, audit.py deps <target> --online  (OSV.dev + CISA KEV + FIRST EPSS).")
    print("After the owner approves, run:")
    if plan["entries"]:
        print("  audit.py scan <target> --run --tools %s" % ",".join(e["id"] for e in plan["entries"][:8]))
    print("  audit.py scan <target> --run --yes       # approve all applicable tools")
    print("  audit.py scan <target> --native-only     # no external tools")


def write_consent(raw: Path, mode: str, approved, declined, not_installed, offline: bool, note: str = "") -> dict:
    record = {
        "generated": iso_now(),
        "mode": mode,
        "approved": sorted(set(approved)),
        "declined": sorted(set(declined)),
        "not_installed": sorted(set(not_installed)),
        "network_allowed": not offline,
        "native_sweeps": True,
        "note": note,
    }
    save_json(raw / "_consent.json", record)
    return record


def cmd_scan(args) -> int:
    target = resolve_target(args)
    out = find_report_dir(target, args.out)
    raw = out / "raw"
    pack = find_pack()
    offline = bool(args.offline)
    plan = build_scan_plan(target, pack, raw, offline)

    if args.plan:
        plan["playbook"] = playbook_hints(target, out)
        if args.json:
            print(json.dumps(plan, indent=2, ensure_ascii=False))
        else:
            print_scan_plan(plan)
            print_playbook(plan["playbook"])
        return 0

    raw.mkdir(parents=True, exist_ok=True)
    protect_dir(out)
    protect_dir(raw)

    if args.native_only and (args.run or args.yes or args.tools or args.only):
        print("error: --native-only cannot be combined with --run/--yes/--tools/--only", file=sys.stderr)
        return 2

    wanted = {x.strip() for x in (args.tools or args.only or "").split(",") if x.strip()}
    run_external = not args.native_only and (args.run or args.yes or bool(wanted))
    selected = []
    if run_external:
        specs = plan["entries"]
        if wanted:
            selected = [e for e in specs if e["id"] in wanted or e["id"].split(":")[0] in wanted]
            missing = sorted(wanted - {e["id"] for e in selected} - {e["id"].split(":")[0] for e in selected})
            if missing:
                print("note: requested tool(s) not installed or not applicable: %s" % ", ".join(missing))
        elif args.run and not args.yes:
            if sys.stdin.isatty():
                print_scan_plan(plan)
                try:
                    answer = input("Run these external tools? [y/N] ").strip().lower()
                except EOFError:
                    answer = ""
                if answer not in ("y", "yes"):
                    run_external = False
                else:
                    selected = list(specs)
            else:
                print("No --tools and no --yes in a non-interactive session; external tools were not run.", file=sys.stderr)
                print_scan_plan(plan)
                run_external = False
        else:
            selected = list(specs)
    else:
        specs = plan["entries"]

    tool_timeouts = {}
    for item in args.tool_timeout or []:
        m = re.fullmatch(r"\s*([\w:.-]+)\s*=\s*(\d+)\s*", item)
        if not m or int(m.group(2)) < 1:
            print("error: --tool-timeout expects ID=SECONDS, got %r" % item, file=sys.stderr)
            return 2
        tool_timeouts[m.group(1)] = int(m.group(2))
    if args.timeout < 1:
        print("error: --timeout must be at least 1 second", file=sys.stderr)
        return 2
    rows = []
    approved = []
    cache = None
    if run_external:
        all_specs = tool_specs(target, pack, raw, offline)
        if not args.no_cache and selected:
            cache = {"files_sha256": target_fingerprint(target), "max_age_h": args.cache_max_age}
        for entry in selected:
            matches = [s for s in all_specs if s["name"] == entry["id"] or s["name"].split(":")[0] == entry["id"]]
            if not matches:
                continue
            approved.append(entry["id"])
            for spec in matches:
                if offline and spec.get("network"):
                    spec["offline"] = True
                limit = tool_timeouts.get(spec["name"], tool_timeouts.get(spec["name"].split(":")[0], args.timeout))
                print("[scan] %s (timeout %ds)" % (spec["name"], limit), file=sys.stderr if args.json else sys.stdout,
                      flush=True)
                row = run_tool_cached(spec, target, raw, limit, cache)
                if row.get("class") not in TOOL_RAN_CLASSES and row.get("class") != "skipped":
                    print("[scan] %s: %s" % (spec["name"], row["result"]), file=sys.stderr, flush=True)
                elif row.get("cache") == "hit":
                    print("[scan] %s: cache hit" % spec["name"], file=sys.stderr if args.json else sys.stdout, flush=True)
                rows.append(row)
    declined = [e["id"] for e in specs if e["id"] not in approved]
    if run_external and not selected:
        print("note: no approved external tool is available/applicable; running native sweeps only.", file=sys.stderr)
        run_external = False
    if args.native_only:
        mode = "native-only"
        note = "explicit --native-only"
    elif run_external:
        mode = "external"
        note = "--tools" if wanted else ("--yes" if args.yes else "interactive approval")
    else:
        mode = "native-only"
        note = "external tools not approved"
    consent = write_consent(raw, mode, approved, declined,
                            [x["id"] for x in plan["not_installed"]], offline, note)

    exclusions = self_exclusions(target)
    filtered_self = 0
    filtered_self += filter_gitleaks(raw / "gitleaks.json", exclusions)
    filtered_self += filter_trufflehog(raw / "trufflehog.json", exclusions)
    for name in plan["auto_ids"]:
        if any(r["tool"].split(":")[0] == name for r in rows):
            continue
        meta = {t["id"]: t for t in load_tools_index().get("tools", [])}.get(name, {})
        binary = meta.get("binary", name)
        if any(e["id"] == name for e in plan["entries"]) or which(binary):
            if args.native_only:
                reason = "skipped: --native-only"
            elif not run_external:
                reason = "skipped: awaiting consent"
            else:
                reason = "skipped: not selected"
            rows.append({"tool": name, "result": reason, "class": "skipped",
                         "version": probe_version([binary]) if which(binary) else "-", "output": "-", "note": ""})
        else:
            rows.append({"tool": name, "result": "skipped: not installed", "class": "not-installed",
                         "version": "-", "output": "-", "note": ""})
    native = native_scan(target, raw)
    native["redacted_files"] = redact_raw_outputs(raw)
    rows.append({"tool": "native-grep", "result": "ran", "class": "ok", "version": "built-in",
                 "output": "grep-*.txt, git-integrity.txt, risky-files.txt, inventory.txt",
                 "note": "%d files; %d hits; %d raw file(s) re-redacted%s" % (
                     native["files_scanned"], sum(native["findings"].values()), native["redacted_files"],
                     ("; filtered %d self-finding(s)" % filtered_self) if filtered_self else "")})
    tsv = ["tool\tresult\tversion\toutput\tnote\tclass\texit_code\tduration_s\tcache"]
    for r in rows:
        tsv.append("\t".join(str(x).replace("\t", " ") for x in (
            r["tool"], r["result"], r["version"], r["output"], r["note"], r.get("class", ""),
            "" if r.get("exit_code") is None else r.get("exit_code"), r.get("duration_s", ""), r.get("cache", ""))))
    write_text(raw / "_tools.tsv", "\n".join(tsv) + "\n")
    failed = [{"tool": r["tool"], "class": r.get("class"), "result": r["result"]} for r in rows
              if r.get("class") in ("timeout", "missing-config", "nonzero-exit", "error")]
    scan = {"generated": iso_now(), "target": str(target), "offline": offline,
            "tools": rows, "failed": failed, "cache": {"enabled": cache is not None,
                                                       "max_age_h": args.cache_max_age,
                                                       "hits": sum(1 for r in rows if r.get("cache") == "hit")},
            "native": native, "files": native["files_scanned"],
            "filtered_self_findings": filtered_self, "consent": consent}
    save_json(raw / "_scan.json", scan)
    if args.update_coverage:
        if render_coverage_from_scan(out):
            print("[scan] updated coverage.md tool table")
        else:
            print("[scan] note: coverage.md missing tools markers; table not updated", file=sys.stderr)
    if args.json:
        print(json.dumps(scan, indent=2, ensure_ascii=False))
        return 0
    print("")
    print("%-26s %-10s %s" % ("TOOL", "RESULT", "OUTPUT"))
    for r in rows:
        print("%-26s %-10s %s" % (r["tool"], r["result"], r["output"]))
    print("")
    print("Native sweeps: %d files, %d hits" % (native["files_scanned"], sum(native["findings"].values())))
    if not run_external:
        print("External tools: none run (optional; consent required). Built-in native sweeps completed.")
        print("Plan: audit.py scan <target> --plan   •   After approval: --run --tools <ids>")
    else:
        print("External tools approved: %s" % (", ".join(approved) or "none"))
    if filtered_self:
        print("Filtered %d scanner finding(s) that pointed at the pack/reports themselves (out of scope)." % filtered_self)
    print("Raw output: %s" % raw)
    print("Next: read raw/ (scanner output is hypotheses, not findings), then record candidates.")
    return 0
