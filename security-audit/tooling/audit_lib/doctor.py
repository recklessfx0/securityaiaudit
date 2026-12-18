"""audit_lib.doctor: environment health check and selftest.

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

DOCTOR_PACK_FILES = ["00-methodology.md", "SKILL.md", "modules.json", "playbook.json", "tooling/tools.json",
                     "tooling/audit_lib/__init__.py",
                     "templates/findings.schema.json", "templates/coverage.schema.json", "templates/report.md",
                     "templates/finding.md"]


def doctor_checks(target: Path) -> list:
    """Fast local health check: no network, no writes, no external scanner is run (only looked up on PATH)."""
    checks = []

    def add(cid, status, detail, hint=""):
        checks.append({"id": cid, "status": status, "detail": detail, "hint": hint})

    v = sys.version_info
    add("python", "ok" if v >= (3, 8) else "fail", "Python %d.%d.%d (%s) on %s" % (
        v[0], v[1], v[2], sys.executable, current_platform()),
        "" if v >= (3, 8) else "install Python 3.8 or newer")
    enc = (getattr(sys.stdout, "encoding", "") or "").lower()
    add("encoding", "ok" if "utf" in enc else "warn", "stdout encoding %s" % (enc or "unknown"),
        "" if "utf" in enc else "set PYTHONIOENCODING=utf-8 so reports with non-ASCII text print cleanly")
    git = which("git")
    if git:
        try:
            gv = subprocess.run(["git", "--version"], capture_output=True, text=True, timeout=10).stdout.strip()
        except (OSError, subprocess.SubprocessError):
            gv = ""
        add("git", "ok" if gv else "warn", gv or "git found at %s but did not run" % git)
    else:
        add("git", "warn", "git not found", "needed only for `diff`, `compare` provenance and `learn --report`")

    # pack integrity
    missing = [f for f in DOCTOR_PACK_FILES if not (PACK_DIR / f).is_file()]
    broken = []
    for f in DOCTOR_PACK_FILES:
        if f.endswith(".json") and f not in missing and load_json(PACK_DIR / f, None) is None:
            broken.append(f)
    modules = load_json(PACK_DIR / "modules.json", {}) or {}
    refs = set()

    def collect(node):
        if isinstance(node, dict):
            for k, val in node.items():
                if k == "description":
                    continue
                collect(val)
        elif isinstance(node, list):
            for val in node:
                collect(val)
        elif isinstance(node, str) and node.endswith(".md") and "/" in node or (
                isinstance(node, str) and re.fullmatch(r"\d\d-[\w-]+\.md", node)):
            refs.add(node)
    collect(modules)
    dangling = sorted(r for r in refs if not (PACK_DIR / r).is_file())
    problems = ["missing " + f for f in missing] + ["invalid JSON " + f for f in broken] + \
        ["modules.json points at missing " + r for r in dangling[:5]]
    add("pack", "fail" if problems else "ok",
        ("; ".join(problems) if problems else "%s (audit.py %s, %d modules referenced)" % (PACK_DIR, VERSION, len(refs))),
        "reinstall the pack (INSTALL.sh / INSTALL.ps1) or run tooling/check-pack.py in a clone" if problems else "")

    # optional scanners: looked up on PATH only
    try:
        tools = [t for t in load_json(PACK_DIR / TOOLS_INDEX, {}).get("tools", []) if isinstance(t, dict)]
    except AttributeError:
        tools = []
    plat = current_platform()
    usable = [t for t in tools if tool_supports_platform(t, plat)]
    installed = sorted(t["id"] for t in usable if tool_installed(t))
    add("scanners", "info", "%d of %d optional scanners for %s on PATH%s" % (
        len(installed), len(usable), plat, (": " + ", ".join(installed[:12]) + (" ..." if len(installed) > 12 else ""))
        if installed else ""), "none are required: `scan --native-only` works without any" if not installed else "")

    # MCP server (shipped in a clone / global install, not in per-project installs)
    mcp = PACK_ROOT / "integrations" / "mcp" / "audit_mcp.py"
    if not mcp.is_file():
        add("mcp", "info", "integrations/mcp/audit_mcp.py not installed next to the pack",
            "optional: only needed to expose audit.py as MCP tools")
    else:
        try:
            src = mcp.read_text(encoding="utf-8")
            compile(src, str(mcp), "exec")
            m = re.search(r'^SERVER_VERSION = "([^"]+)"', src, re.M)
            sv = m.group(1) if m else "?"
            if sv == VERSION:
                add("mcp", "ok", "%s compiles (server %s)" % (mcp, sv))
            else:
                add("mcp", "warn", "%s compiles, but SERVER_VERSION %s != audit.py %s" % (mcp, sv, VERSION),
                    "update both from the same pack release")
        except (OSError, SyntaxError, UnicodeDecodeError) as e:
            add("mcp", "fail", "%s does not load: %s" % (mcp, str(e)[:120]), "reinstall integrations/mcp")

    # target
    if not target.is_dir():
        add("target", "fail", "%s is not a directory" % target)
    else:
        out = target / DEFAULT_OUT
        if (out / "findings.json").is_file():
            add("target", "ok", "%s: audit in progress (%s)" % (target, DEFAULT_OUT), "resume with `audit.py status`")
        elif os.access(str(target), os.W_OK):
            add("target", "ok", "%s: writable, no audit yet" % target, "start with `audit.py modules` then `init`")
        else:
            add("target", "warn", "%s is not writable" % target, "pass --out to write the report elsewhere")
    return checks


def cmd_doctor(args) -> int:
    target = Path(args.target).expanduser().resolve()
    started = time.time()
    checks = doctor_checks(target)
    elapsed = round(time.time() - started, 2)
    failed = [c for c in checks if c["status"] == "fail"]
    if args.json:
        print(json.dumps({"version": VERSION, "ok": not failed, "seconds": elapsed, "checks": checks},
                         indent=2, ensure_ascii=False))
    else:
        for c in checks:
            print("  %-5s %-9s %s" % (c["status"].upper(), c["id"], c["detail"]))
            if c["hint"] and c["status"] != "ok":
                print("  %-5s %-9s -> %s" % ("", "", c["hint"]))
        print("")
        print("%s (%.2fs)" % ("Ready" if not failed else "%d problem(s) need fixing" % len(failed), elapsed))
    return 1 if failed else 0


def cmd_selftest(args) -> int:
    tests = PACK_DIR / "tooling" / "test_audit.py"
    if not tests.is_file():
        print("error: %s not found" % tests, file=sys.stderr)
        return 2
    return subprocess.call([sys.executable, str(tests)])
