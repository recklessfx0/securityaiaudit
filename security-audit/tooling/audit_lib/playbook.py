"""audit_lib.playbook: playbook.json next-step hints.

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
# playbook: deterministic next-step hints (playbook.json)
# ---------------------------------------------------------------------------

PLAYBOOK_FILE = "playbook.json"


def load_playbook() -> dict:
    data = load_json(PACK_DIR / PLAYBOOK_FILE, {}) or {}
    return data if isinstance(data, dict) else {}


def playbook_evidence(cond: dict, tree: Tree, depth: int = 0) -> list:
    """Files that make `cond` true: only matching branches, and for `contains` only files whose text matches."""
    if not isinstance(cond, dict) or depth > 4 or not eval_condition(cond, tree):
        return []
    ev = []
    for p in cond.get("files_any") or []:
        ev.extend(tree.matching_files(p, limit=2))
    for p in cond.get("dirs_any") or []:
        ev.extend(sorted(d for d in tree.dirs if glob_match(d, p))[:2])
    for c in cond.get("contains") or []:
        rx = [re.compile(x, re.I) for x in c.get("patterns") or []]
        for rel in tree.matching_files(c.get("file", "**/*"), limit=20):
            path = tree.root / rel
            if is_text_file(path) and any(r.search(read_text(path, limit=500_000)) for r in rx):
                ev.append(rel)
                if len(ev) >= 4:
                    break
    for key in ("any", "all"):
        for child in cond.get(key) or []:
            ev.extend(playbook_evidence(child, tree, depth + 1))
    return list(OrderedDict.fromkeys(ev))


def playbook_hints(target: Path, out: Path = None, tree: Tree = None) -> list:
    """Map what the target contains to read-only checks, modules, consent-gated tools and audit.py commands.

    Deterministic: same files -> same hints in playbook.json order. Hints never run anything."""
    rules = load_playbook().get("rules") or []
    if not rules:
        return []
    tree = tree or Tree(target)
    catalog = {t["id"]: t for t in load_tools_index().get("tools", [])}
    hints = []
    for rule in rules:
        if not isinstance(rule, dict) or not eval_condition(rule.get("match") or {}, tree):
            continue
        tools = []
        for tid in rule.get("tools") or []:
            meta = catalog.get(tid, {})
            tools.append({"id": tid, "installed": bool(meta) and tool_installed(meta),
                          "network": bool(meta.get("network")), "risk": meta.get("risk", "read-only"),
                          "consent": True})
        commands = []
        for c in rule.get("commands") or []:
            done_if = c.get("done_if")
            commands.append({"run": c["run"].replace("<target>", str(target)),
                             "consent": bool(c.get("consent")),
                             "done": bool(out and done_if and (out / done_if).is_file())})
        hints.append({"id": rule["id"], "why": rule.get("why", ""),
                      "evidence": playbook_evidence(rule.get("match") or {}, tree)[:5],
                      "checks": list(rule.get("checks") or []), "modules": list(rule.get("modules") or []),
                      "tools": tools, "commands": commands})
    return hints


def print_playbook(hints: list) -> None:
    if not hints:
        return
    print("")
    print("Suggested next checks (playbook.json; read-only — tools and online steps still need the owner's consent):")
    for h in hints:
        print("  [%s] %s  (%s)" % (h["id"], h["why"], ", ".join(h["evidence"][:3]) or "-"))
        print("      modules: %s" % ", ".join(h["modules"]))
        for c in h["checks"][:3]:
            print("      - " + c)
        if h["tools"]:
            print("      tools (consent): %s" % ", ".join(
                "%s%s" % (t["id"], "" if t["installed"] else " (not installed)") for t in h["tools"]))
        for c in h["commands"]:
            print("      %s %s%s" % ("[done]" if c["done"] else "  ->", c["run"], "  (ask the owner first)" if c["consent"] else ""))
