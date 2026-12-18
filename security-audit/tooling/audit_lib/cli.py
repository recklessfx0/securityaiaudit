"""audit_lib.cli: argument parser and main().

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
# CLI
# ---------------------------------------------------------------------------

def add_common(p):
    p.add_argument("target", nargs="?", default=".", help="project directory to audit (default: .)")
    p.add_argument("--out", default=None, help="report directory (default: <target>/%s)" % DEFAULT_OUT)
    p.add_argument("--json", action="store_true", help="machine-readable output")


def build_parser():
    parser = argparse.ArgumentParser(
        prog="audit.py",
        description="Executable toolkit for the security-audit pack (Python 3.8+, stdlib only).",
        epilog="Start with `modules` and `tools`, then `init`, `scan --plan`, `new-finding`, `validate`, `finish`, `learn`.")
    parser.add_argument("--version", action="version", version="audit.py " + VERSION)
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("doctor", help="1-second local health check: Python, git, pack integrity, scanners, MCP")
    p.add_argument("target", nargs="?", default=".", help="project directory (default: .)")
    p.add_argument("--json", action="store_true", help="machine-readable output")
    p.set_defaults(func=cmd_doctor)

    p = sub.add_parser("detect", help="detect stack, entry points and modules to load")
    add_common(p)
    p.add_argument("--mode", default="standard", choices=MODES)
    p.add_argument("--write", action="store_true", help="write inventory.json/inventory.md")
    p.set_defaults(func=cmd_detect)

    p = sub.add_parser("modules", help="print only the modules this target needs")
    add_common(p)
    p.add_argument("--mode", default="standard", choices=MODES)
    p.set_defaults(func=cmd_modules)

    p = sub.add_parser("tools", help="list the optional cross-platform tool catalog")
    p.add_argument("--json", action="store_true", help="machine-readable catalog")
    p.add_argument("--markdown", action="store_true", help="markdown table for docs")
    p.add_argument("--consent", action="store_true", help="print the consent guidance")
    p.add_argument("--category", default="", help="filter by category")
    p.add_argument("--auto-only", action="store_true", help="only tools wired into scan")
    p.add_argument("--installed", action="store_true", help="only tools installed on this machine")
    p.add_argument("--all-platforms", action="store_true", help="do not filter by the current OS")
    p.set_defaults(func=cmd_tools)

    p = sub.add_parser("db", help="static database audit: schema, migrations, queries, config, caching")
    add_common(p)
    p.set_defaults(func=cmd_db)

    p = sub.add_parser("deps", help="dependency inventory; with --online (consent) look up known CVEs in OSV + KEV + EPSS")
    add_common(p)
    p.add_argument("--online", action="store_true",
                   help="query OSV.dev/CISA KEV/FIRST EPSS (sends package names+versions; ask the owner first)")
    p.add_argument("--euvd", action="store_true", help="also map CVEs to ENISA EUVD ids (sends CVE ids)")
    p.add_argument("--no-kev", action="store_true", help="skip the CISA KEV catalogue")
    p.add_argument("--no-epss", action="store_true", help="skip FIRST EPSS scores")
    p.add_argument("--prod-only", action="store_true", help="ignore dev dependencies")
    p.add_argument("--include-private", action="store_true",
                   help="also send non-registry/private package names (off by default: they can leak internal names)")
    p.add_argument("--max-age", type=float, default=24, help="cache lifetime in hours (default 24)")
    p.set_defaults(func=cmd_deps)

    p = sub.add_parser("init", help="scaffold the report directory (idempotent)")
    add_common(p)
    p.add_argument("--mode", default="standard", choices=MODES)
    p.add_argument("--force", action="store_true", help="back up findings.json and replace generated files")
    p.set_defaults(func=cmd_init)

    p = sub.add_parser("scan", help="run built-in sweeps and, with consent, installed scanners")
    add_common(p)
    p.add_argument("--offline", action="store_true", default=True, help="skip every network step (default: on)")
    p.add_argument("--online", dest="offline", action="store_false", help="allow tools that call package registries/advisory services")
    p.add_argument("--native-only", action="store_true", help="only built-in regex sweeps (fast, no external tools)")
    p.add_argument("--plan", action="store_true", help="show the optional tool plan and exit (no execution)")
    p.add_argument("--run", action="store_true", help="run approved applicable tools; prompts in a TTY")
    p.add_argument("--yes", action="store_true", help="explicitly approve all applicable external tools")
    p.add_argument("--tools", default="", help="comma-separated tool ids to approve and run")
    p.add_argument("--only", default="", help="alias of --tools")
    p.add_argument("--timeout", type=int, default=300, help="per-tool timeout in seconds (default 300)")
    p.add_argument("--tool-timeout", action="append", default=[], metavar="ID=SECONDS",
                   help="override the timeout for one tool, e.g. semgrep=900 (repeatable)")
    p.add_argument("--no-cache", action="store_true",
                   help="always re-run approved tools (default: replay a cached result for the same tool version, "
                        "files and command)")
    p.add_argument("--cache-max-age", type=float, default=24, help="scanner cache lifetime in hours (default 24)")
    p.add_argument("--update-coverage", action="store_true", help="replace the tool table in coverage.md")
    p.set_defaults(func=cmd_scan)

    p = sub.add_parser("probe", help="opt-in, read-only TLS + HTTP header check of an owner-authorised URL")
    add_common(p)
    p.add_argument("--authorized-url", required=True, help="http(s) URL the owner authorised (staging/localhost)")
    p.add_argument("--authorized-by", default="", help="who authorised it (recorded in raw/_probe_consent.json)")
    p.add_argument("--window", default="", help="authorised testing window, e.g. '2026-12-18 10:00-12:00 UTC'")
    p.add_argument("--yes", action="store_true", help="the owner has authorised this URL now (required when not interactive)")
    p.add_argument("--timeout", type=float, default=10, help="per-connection timeout in seconds (default 10)")
    p.add_argument("--no-http-redirect-check", action="store_true", help="skip the plain-HTTP redirect request")
    p.add_argument("--allow-link-local", action="store_true",
                   help="allow link-local / cloud metadata hosts (169.254.0.0/16, fe80::/10, metadata.google.internal, ...)")
    p.set_defaults(func=cmd_probe)

    p = sub.add_parser("new-finding", help="append one finding and render its Markdown")
    add_common(p)
    p.add_argument("--title", required=True)
    p.add_argument("--summary", default="")
    p.add_argument("--priority", default="P2", choices=PRIORITIES)
    p.add_argument("--status", default="Probable", choices=STATUSES)
    p.add_argument("--confidence", default="Medium", choices=["High", "Medium", "Low"])
    p.add_argument("--cwe", action="append", required=True, help="CWE-### (repeatable; required)")
    p.add_argument("--owasp", action="append", default=[], help="A01..A10 (repeatable)")
    p.add_argument("--asvs", action="append", default=[], help="V8 / V8.2.1 (repeatable)")
    p.add_argument("--extra-id", action="append", default=[], help="API/LLM/ASI id (repeatable)")
    p.add_argument("--file", required=True, help="path relative to target")
    p.add_argument("--line", type=int, default=None)
    p.add_argument("--symbol", default="")
    p.add_argument("--snippet", default="",
                   help="exact code at --line (default: read from the file); validate flags drift/hallucination")
    p.add_argument("--component", default="")
    p.add_argument("--exposure", default="")
    p.add_argument("--trace", action="append", default=[], help="trace step (repeatable)")
    p.add_argument("--preconditions", default="")
    p.add_argument("--tool-evidence", default="")
    p.add_argument("--refutation", default="")
    p.add_argument("--impact", default="")
    p.add_argument("--poc", default="")
    p.add_argument("--fix", default="")
    p.add_argument("--regression-test", default="")
    p.add_argument("--patch", default="", help="unified diff that fixes it; must apply cleanly to the target "
                                              "(copied to patches/F-###.patch)")
    p.add_argument("--reference", action="append", default=[])
    p.add_argument("--cvss-vector", default="")
    p.add_argument("--cvss-score", type=float, default=None)
    p.add_argument("--validation-plan", default="",
                   help="the local/staging check that would confirm or disprove it (recommended unless Confirmed)")
    p.set_defaults(func=cmd_new_finding)

    p = sub.add_parser("spotcheck", help="pre-final semantic spot-check: sample findings, record pass/fail")
    add_common(p)
    p.add_argument("--record", action="append", default=[], metavar="F-###", help="finding id to record (repeatable)")
    p.add_argument("--result", default=None, choices=["pass", "fail"])
    p.add_argument("--note", default="", help="what was checked / what is wrong (required for fail)")
    p.add_argument("--reviewer", default="", help="verifier | critic | self | name")
    p.add_argument("--all", action="store_true", help="sample every finding, not only P0/P1 + %d" % SPOT_CHECK_OTHERS)
    p.set_defaults(func=cmd_spotcheck)

    p = sub.add_parser("reject", help="record a candidate that Pass B disproved, so resumed audits skip it")
    add_common(p)
    p.add_argument("--candidate", default="", help="what it looked like, e.g. 'string-built SQL in lookup()'")
    p.add_argument("--file", default="", help="path relative to target")
    p.add_argument("--line", type=int, default=None)
    p.add_argument("--rule", default="", help="sweep/scanner rule that raised it, e.g. dangerous-sink:sql-string-build")
    p.add_argument("--cwe", action="append", default=[], help="CWE-### the candidate was about (repeatable)")
    p.add_argument("--reason", default="", help="why it is not exploitable (the refutation)")
    p.add_argument("--reviewer", default="", help="hunter | verifier | critic | name")
    p.add_argument("--list", action="store_true", help="list refuted candidates")
    p.set_defaults(func=cmd_reject)

    p = sub.add_parser("patch", help="attach a fix diff to a finding, or check that every attached patch applies")
    add_common(p)
    p.add_argument("--finding", default="", help="F-### to attach the patch to")
    p.add_argument("--file", default="", help="unified diff (git diff / diff -u) relative to the target")
    p.set_defaults(func=cmd_patch)

    p = sub.add_parser("compare", help="classify findings against a previous audit (NEW/PERSISTENT/REGRESSED/FIXED/...)")
    add_common(p)
    p.add_argument("--baseline", default="", help="previous audit's findings.json or report directory "
                                                  "(omit to re-show the recorded comparison)")
    p.add_argument("--carry-over", action="store_true",
                   help="import the baseline's refuted candidates whose cited code is unchanged; re-open the rest")
    p.set_defaults(func=cmd_compare)

    p = sub.add_parser("validate", help="schema + evidence checks on findings.json")
    add_common(p)
    p.add_argument("--findings", default=None, help="path to findings.json")
    p.add_argument("--strict", action="store_true", help="treat warnings as errors")
    p.set_defaults(func=cmd_validate)

    p = sub.add_parser("render", help="generate REPORT.md and findings/F-###.md")
    add_common(p)
    p.add_argument("--no-report", action="store_true", help="only render finding Markdown")
    p.add_argument("--html", action="store_true", help="also write REPORT.html (single self-contained file)")
    p.set_defaults(func=cmd_render)

    p = sub.add_parser("diff", help="scope to a PR/commit and list likely callers")
    add_common(p)
    p.add_argument("--base", default="HEAD", help="git base (default HEAD; use origin/main for a PR)")
    p.set_defaults(func=cmd_diff)

    p = sub.add_parser("learn", help="record audit learnings and propose upstream improvements")
    add_common(p)
    p.add_argument("--from-report", action="store_true", help="extract unknown stacks/tools from the report")
    p.add_argument("--framework", action="append", default=[], help="new/unknown framework (repeatable)")
    p.add_argument("--language", action="append", default=[], help="new/unknown language (repeatable)")
    p.add_argument("--tool", action="append", default=[], help="new/unknown tool (repeatable)")
    p.add_argument("--approach", action="append", default=[], help="better approach or check (repeatable)")
    p.add_argument("--note", action="append", default=[], help="free-form observation (repeatable)")
    p.add_argument("--review", default=None, help="review feedback file (JSON or text)")
    p.add_argument("--list", action="store_true", help="list recorded learnings and exit")
    p.add_argument("--report", action="store_true", help="print/prepare upstream issue reports")
    p.add_argument("--dry-run", action="store_true", help="only print issue URLs; never post")
    p.add_argument("--yes", action="store_true", help="explicitly allow creating issues via gh")
    p.set_defaults(func=cmd_learn)

    p = sub.add_parser("finish", help="validate, learn, render, and save the final report package")
    add_common(p)
    p.add_argument("--no-learn", action="store_true", help="do not extract learning proposals")
    p.add_argument("--force", action="store_true", help="render even if validation has errors")
    p.add_argument("--html", action="store_true", help="also write REPORT.html (single self-contained file)")
    p.set_defaults(func=cmd_finish)

    p = sub.add_parser("coverage", help="show or update the coverage ledger (coverage.json -> coverage.md)")
    add_common(p)
    p.add_argument("--set", action="append", default=[], metavar="PATH",
                   help="component path to update (repeatable); unknown paths are added when --status is given")
    p.add_argument("--status", default=None, help="full | skimmed | not-reviewed | out-of-scope")
    p.add_argument("--reason", default=None, help="why (required for not-reviewed / out-of-scope)")
    p.add_argument("--reviewer", default=None, help="who reviewed it, e.g. hunter, verifier, critic, a model name")
    p.add_argument("--pass", dest="pass_", default=None, help="which pass, e.g. A, B, spot-check")
    p.add_argument("--notes", default=None, help="free-form notes")
    p.set_defaults(func=cmd_coverage)

    p = sub.add_parser("status", help="show progress and the next command")
    add_common(p)
    p.set_defaults(func=cmd_status)

    p = sub.add_parser("selftest", help="run the bundled tooling tests")
    p.set_defaults(func=cmd_selftest)
    return parser


def main(argv=None) -> int:
    try:
        sys.stdout.reconfigure(encoding="utf-8")  # type: ignore[attr-defined]
    except Exception:
        pass
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
        return 130
    except SystemExit:
        raise
    except Exception as exc:
        print("error: %s" % exc, file=sys.stderr)
        if os.environ.get("AUDIT_DEBUG"):
            traceback.print_exc()
        return 2
