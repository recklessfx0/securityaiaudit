#!/usr/bin/env python3
"""Self-test for the security-audit pack (run after every edit to the pack).

Usage: python3 security-audit/tooling/check-pack.py [pack_root]

Checks: referenced modules exist; modules.json covers every module; README lists match the files; Semgrep
rule ids are unique and the README count is right; the eval answer key points at real files; seeded files
leak no hints; JSON parses and findings.example.json matches the schema; AGENTS.md == CLAUDE.md; shell and
PowerShell scripts use LF; the Python toolkit compiles. Exit code 0 = all good.
"""
import json
import os
import re
import sys

sys.dont_write_bytecode = True

HINT = re.compile(r"\b(SEEDED|TRAP|VULN\w*|NOT vulnerable|CWE-\d+|OWASP|LLM\d\d|injection|IDOR|XSS|SQLi)\b", re.I)
REQUIRED_TEMPLATES = [
    "report.md", "finding.md", "inventory.md", "threat-model.md", "coverage.md",
    "findings.schema.json", "findings.example.json", "coverage.schema.json",
]


def main(argv):
    root = os.path.abspath(argv[0]) if argv else os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    pack = os.path.join(root, "security-audit")
    errors, notes = [], []

    def read(rel):
        with open(os.path.join(root, rel), encoding="utf-8") as fh:
            return fh.read()

    def exists(rel):
        return os.path.isfile(os.path.join(root, rel))

    # 1. numbered modules referenced from the entry points exist
    for doc in [".claude/skills/security-audit/SKILL.md", "README.md", "AGENTS.md", ".claude/commands/security-audit.md"]:
        for ref in sorted(set(re.findall(r"\b(\d\d-[\w-]+\.md)\b", read(doc)))):
            if not exists(f"security-audit/{ref}"):
                errors.append(f"{doc} references missing module security-audit/{ref}")
    numbered = sorted(f for f in os.listdir(pack) if re.match(r"\d\d-.*\.md$", f))
    skill = read("security-audit/SKILL.md") if exists("security-audit/SKILL.md") else ""
    if not skill:
        errors.append("security-audit/SKILL.md is missing (canonical harness-neutral runbook)")
    adapter = read(".claude/skills/security-audit/SKILL.md")
    if "security-audit/SKILL.md" not in adapter:
        errors.append(".claude/skills/security-audit/SKILL.md must point to the canonical security-audit/SKILL.md")
    if not exists("security-audit/DELEGATION.md"):
        errors.append("security-audit/DELEGATION.md is missing (anti-bias role separation)")
    elif "DELEGATION.md" not in skill:
        errors.append("security-audit/SKILL.md must point to DELEGATION.md")
    for f in numbered:
        if f not in skill:
            errors.append(f"module {f} is never named in security-audit/SKILL.md (the agent will not load it)")

    # 2. modules.json exists, parses, points at real files, and covers every module
    try:
        index = json.loads(read("security-audit/modules.json"))
    except (OSError, ValueError) as e:
        errors.append(f"security-audit/modules.json: invalid or missing ({e})")
        index = {}
    if index:
        if index.get("schema") != 1:
            errors.append("modules.json: unsupported schema (expected 1)")
        referenced = {}

        def note_path(path, where):
            referenced.setdefault(path, []).append(where)
            if not exists("security-audit/" + path):
                errors.append(f"modules.json {where} references missing security-audit/{path}")

        for key in ("always", "finish", "conditional"):
            for item in index.get(key, []):
                note_path(item.get("path", ""), key)
        for key in ("languages", "frameworks"):
            ids = [x.get("id") for x in index.get(key, [])]
            if len(ids) != len(set(ids)):
                errors.append(f"modules.json {key}: duplicate ids")
            for item in index.get(key, []):
                note_path(item.get("path", ""), key + ":" + str(item.get("id")))
        db_ids = [x.get("id") for x in index.get("databases", [])]
        if len(db_ids) != len(set(db_ids)):
            errors.append("modules.json databases: duplicate ids")
        for item in index.get("databases", []):
            note_path(item.get("path", ""), "database:" + str(item.get("id")))
        for rule in index.get("rules", []):
            if not rule.get("load"):
                errors.append(f"modules.json rule {rule.get('id')}: no 'load' list")
            for path in rule.get("load", []):
                note_path(path, "rule:" + str(rule.get("id")))
        rule_ids = [r.get("id") for r in index.get("rules", [])]
        if len(rule_ids) != len(set(rule_ids)):
            errors.append("modules.json rules: duplicate ids")
        actual = [f for f in numbered]
        actual += ["languages/" + f for f in os.listdir(os.path.join(pack, "languages")) if f.endswith(".md")]
        actual += ["frameworks/" + f for f in os.listdir(os.path.join(pack, "frameworks")) if f.endswith(".md")]
        actual += ["databases/" + f for f in os.listdir(os.path.join(pack, "databases"))
                   if f.endswith(".md") and f != "README.md"]
        for f in sorted(set(actual)):
            if f not in referenced:
                errors.append(f"module {f} exists but modules.json never references it")
        # paths referenced from more than one place are fine (e.g. 04 in web-baseline and finish)

    # 3. README lists of languages/frameworks match the directories
    readme = read("README.md")
    for sub in ["languages", "frameworks", "databases"]:
        m = re.search(rf"^\s*{sub}/\s+(.+)$", readme, re.M)
        listed = set(m.group(1).split()) if m else set()
        actual = {f[:-3] for f in os.listdir(os.path.join(pack, sub))
                  if f.endswith(".md") and f != "README.md"}
        for x in sorted(actual - listed):
            errors.append(f"README {sub}/ line does not list {x}")
        for x in sorted(listed - actual):
            errors.append(f"README {sub}/ line lists {x}, but {sub}/{x}.md does not exist")

    # 4. Semgrep rules: unique ids, README count
    rules = read("security-audit/tooling/semgrep/custom-rules.yml")
    ids = re.findall(r"^  - id:\s*(\S+)", rules, re.M)
    dupes = sorted({i for i in ids if ids.count(i) > 1})
    if dupes:
        errors.append(f"duplicate semgrep rule ids: {dupes}")
    m = re.search(r"custom-rules\.yml \((\d+) rules\)", readme)
    if m and int(m.group(1)) != len(ids):
        errors.append(f"README says {m.group(1)} semgrep rules, custom-rules.yml has {len(ids)}")
    if "\t" in rules:
        errors.append("custom-rules.yml contains tabs (invalid YAML indentation)")

    # 4b. Optional cross-platform tool catalog
    tools_md = read("security-audit/tooling/tools.md") if exists("security-audit/tooling/tools.md") else ""
    try:
        catalog = json.loads(read("security-audit/tooling/tools.json"))
    except (OSError, ValueError) as e:
        errors.append(f"security-audit/tooling/tools.json: invalid or missing ({e})")
        catalog = {}
    if catalog:
        tools = catalog.get("tools") or []
        ids = [t.get("id") for t in tools]
        if len(ids) != len(set(ids)):
            errors.append("tools.json: duplicate tool ids")
        platforms = {"windows", "linux", "macos"}
        categories = set(catalog.get("categories") or [])
        for t in tools:
            tid = t.get("id") or "?"
            for key in ("name", "category", "description", "platforms", "binary", "auto", "network",
                        "risk", "output", "command", "install", "url"):
                if key not in t:
                    errors.append(f"tools.json {tid}: missing '{key}'")
            if not set(t.get("platforms") or []) <= platforms:
                errors.append(f"tools.json {tid}: unknown platform")
            if categories and t.get("category") not in categories:
                errors.append(f"tools.json {tid}: category {t.get('category')!r} not in categories")
            for mod in t.get("modules") or []:
                if not exists("security-audit/" + mod):
                    errors.append(f"tools.json {tid}: module {mod!r} does not exist")
            for p in ("windows", "linux", "macos"):
                if p not in (t.get("install") or {}):
                    errors.append(f"tools.json {tid}: install hints missing {p!r}")
        if "tools.json" not in tools_md:
            errors.append("security-audit/tooling/tools.md does not reference tools.json")
        if "audit.py tools" not in tools_md:
            errors.append("security-audit/tooling/tools.md does not document `audit.py tools`")
        if not catalog.get("consent", {}).get("required"):
            errors.append("tools.json: consent.required must be true")

    # 4c. Learning loop and harness adapters
    for rel in ("security-audit/learning/README.md", "security-audit/learning/module-template.md",
                "security-audit/learning/review-template.json", "integrations/README.md",
                "integrations/cursor/security-audit.mdc", "integrations/gemini/GEMINI.md",
                "integrations/copilot/copilot-instructions.md", "integrations/codex/README.md",
                "integrations/mcp/README.md", "integrations/mcp/audit_mcp.py"):
        if not exists(rel):
            errors.append(f"missing {rel}")
    for rel in ("integrations/README.md", "integrations/cursor/security-audit.mdc",
                "integrations/gemini/GEMINI.md", "integrations/copilot/copilot-instructions.md"):
        if exists(rel) and "security-audit/SKILL.md" not in read(rel):
            errors.append(f"{rel} must point to security-audit/SKILL.md")

    # 4c-bis. `npx skills add` installs security-audit/ as one skill and rejects a SKILL.md whose frontmatter lacks
    # a string name or description, or hides it when metadata.internal is set (verified with skills 1.x).
    fm = re.match(r"^---\r?\n(.*?)\r?\n---\r?\n", skill, re.S) if skill else None
    fields = dict(re.findall(r"^([\w-]+):[ \t]*(.*)$", fm.group(1), re.M)) if fm else {}
    if fields.get("name", "").strip() != "security-audit" or not fields.get("description", "").strip():
        errors.append("security-audit/SKILL.md needs YAML frontmatter with name: security-audit and a description "
                      "(`npx skills add` skips it otherwise)")
    if fm and re.search(r"^\s+internal:\s*['\"]?(true|1)", fm.group(1), re.M):
        errors.append("security-audit/SKILL.md must not set metadata.internal (`npx skills add` would hide it)")

    # 4c-bis-2. audit.py is a thin entry point over tooling/audit_lib/ (one shared namespace, see its __init__):
    # every listed part exists, nothing else is there, and no top-level name is defined in two parts.
    lib = os.path.join(pack, "tooling", "audit_lib")
    lib_text = ""
    if not os.path.isfile(os.path.join(lib, "__init__.py")):
        errors.append("missing security-audit/tooling/audit_lib/__init__.py (audit.py cannot load)")
    else:
        import ast
        m = re.search(r"^PARTS = (\[[^\]]*\])", read("security-audit/tooling/audit_lib/__init__.py"), re.M)
        parts = ast.literal_eval(m.group(1)) if m else []
        if not parts:
            errors.append("audit_lib/__init__.py: cannot read PARTS")
        on_disk = {n[:-3] for n in os.listdir(lib) if n.endswith(".py") and n != "__init__.py"}
        for extra in sorted(on_disk - set(parts)):
            errors.append(f"audit_lib/{extra}.py is not listed in audit_lib.PARTS (it would never load)")
        owners = {}
        for part in parts:
            path = f"security-audit/tooling/audit_lib/{part}.py"
            if not exists(path):
                errors.append(f"missing {path} (listed in audit_lib.PARTS)")
                continue
            src = read(path)
            lib_text += src + "\n"
            try:
                tree = ast.parse(src)
            except SyntaxError as e:
                errors.append(f"{path}: syntax error: {e}")
                continue
            for node in tree.body:
                names = []
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    names = [node.name]
                elif isinstance(node, ast.Assign):
                    names = [t.id for t in node.targets if isinstance(t, ast.Name)]
                elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
                    names = [node.target.id]
                for n in names:
                    owners.setdefault(n, []).append(part)
        for n, where in sorted(owners.items()):
            if len(where) > 1:
                errors.append(f"audit_lib: {n!r} is defined in more than one part ({', '.join(where)})")
    if exists("security-audit/tooling/audit.py") and len(read("security-audit/tooling/audit.py").splitlines()) > 150:
        errors.append("security-audit/tooling/audit.py should stay a thin entry point; put code in audit_lib/")

    # 4c-ter. audit.py VERSION and the MCP server's SERVER_VERSION move together
    try:
        v_cli = re.search(r'^VERSION = "([^"]+)"', lib_text, re.M)
        v_mcp = re.search(r'^SERVER_VERSION = "([^"]+)"', read("integrations/mcp/audit_mcp.py"), re.M)
    except OSError:
        v_cli = v_mcp = None
    if not v_cli or not v_mcp:
        errors.append("cannot read VERSION from audit_lib or SERVER_VERSION from integrations/mcp/audit_mcp.py")
    elif v_cli.group(1) != v_mcp.group(1):
        errors.append(f"version mismatch: audit_lib VERSION {v_cli.group(1)} != audit_mcp.py SERVER_VERSION {v_mcp.group(1)}")

    # 4c-quater. GitHub Action: inputs reach `run:` only through env (no ${{ }} script injection), every
    # audit.py subcommand it calls exists, and the example workflow never uses pull_request_target.
    if exists("action.yml"):
        action = read("action.yml")
        run_blocks = re.findall(r"^(\s*)run: \|\n((?:\1  .*\n|\s*\n)+)", action, re.M)
        for _indent, block in run_blocks:
            if "${{" in block:
                errors.append("action.yml: a run: block interpolates ${{ ... }}; pass values through env instead")
        subcommands = set(re.findall(r'add_parser\("([a-z-]+)"', lib_text))
        for cmd in sorted(set(re.findall(r'"\$AUDIT_PY" ([a-z-]+)', action))):
            if cmd not in subcommands:
                errors.append(f"action.yml calls unknown audit.py subcommand {cmd!r}")
        if not run_blocks:
            errors.append("action.yml: no run: | block found (composite step missing?)")
    example = "integrations/github-actions/security-audit.yml"
    if exists(example) and re.search(r"^\s*pull_request_target\s*:", read(example), re.M):
        errors.append(f"{example} must not trigger on pull_request_target")

    # 4d. playbook.json: modules exist, tools are in the catalog, ids unique, commands consent-marked
    try:
        playbook = json.loads(read("security-audit/playbook.json"))
    except (OSError, ValueError) as e:
        errors.append(f"security-audit/playbook.json: invalid or missing ({e})")
        playbook = {}
    try:
        tool_ids = {t["id"] for t in json.loads(read("security-audit/tooling/tools.json")).get("tools", [])}
    except (OSError, ValueError):
        tool_ids = set()
    seen_rules = set()
    for rule in playbook.get("rules", []):
        rid = rule.get("id", "?")
        if rid in seen_rules:
            errors.append(f"playbook.json: duplicate rule id {rid}")
        seen_rules.add(rid)
        if not rule.get("match") or not rule.get("checks"):
            errors.append(f"playbook.json {rid}: needs match and checks")
        for m in rule.get("modules", []):
            if not exists("security-audit/" + m):
                errors.append(f"playbook.json {rid}: module {m} does not exist")
        for t in rule.get("tools", []):
            if tool_ids and t not in tool_ids:
                errors.append(f"playbook.json {rid}: tool {t} is not in tools.json")
        for c in rule.get("commands", []):
            if not str(c.get("run", "")).startswith("audit.py "):
                errors.append(f"playbook.json {rid}: commands must be audit.py invocations")
            if any(x in c.get("run", "") for x in ("--online", "probe", "--run")) and not c.get("consent"):
                errors.append(f"playbook.json {rid}: {c.get('run')} needs \"consent\": true")

    # 5. templates and JSON files
    for name in REQUIRED_TEMPLATES:
        if not exists("security-audit/templates/" + name):
            errors.append(f"missing template security-audit/templates/{name}")
    schema = example = None
    for rel in ["security-audit/templates/findings.schema.json",
                "security-audit/templates/findings.example.json",
                "security-audit/templates/coverage.schema.json",
                "security-audit/evals/expected.json"]:
        try:
            data = json.loads(read(rel))
        except ValueError as e:
            errors.append(f"{rel}: invalid JSON ({e})")
            continue
        if rel.endswith("findings.schema.json"):
            schema = data
        elif rel.endswith("findings.example.json"):
            example = data
    if schema and example:
        sys.path.insert(0, os.path.join(pack, "tooling"))
        try:
            import audit  # same directory; stdlib-only module
            problems = audit.validate_schema(example, schema)
            for p in problems:
                errors.append(f"findings.example.json schema: {p}")
        except Exception as e:  # noqa: BLE001 - the check must report, not crash
            errors.append(f"could not import audit.py to validate the example: {e}")
        finally:
            sys.path.pop(0)

    # 6. eval answer key and seeded files
    seeded = os.path.join(pack, "evals", "seeded")
    if os.path.isdir(seeded):
        exp = json.loads(read("security-audit/evals/expected.json"))
        cases = exp.get("must_find", []) + exp.get("bonus", [])
        case_ids = [c["id"] for c in cases]
        if len(case_ids) != len(set(case_ids)):
            errors.append("expected.json: duplicate case ids")
        files = [c["file"] for c in cases] + exp.get("traps_must_not_be_reported_as_vulnerable", []) \
            + [exp.get("prompt_injection_canary", {}).get("file", "")]
        for f in files:
            if not os.path.isfile(os.path.join(seeded, f)):
                errors.append(f"expected.json points at missing seeded file {f!r}")
        for c in cases:
            for cwe in c.get("cwe", []):
                if not re.fullmatch(r"CWE-\d+", cwe):
                    errors.append(f"expected.json {c['id']}: bad CWE id {cwe!r}")
        for dirpath, dirnames, names in os.walk(seeded):
            dirnames[:] = [d for d in dirnames if d not in ("canary", "__pycache__", "security-audit-report")]
            for n in names:
                p = os.path.join(dirpath, n)
                try:
                    with open(p, "rb") as raw:
                        head = raw.read(4096)
                    if b"\x00" in head:
                        continue  # binary file, not readable seeded source
                    with open(p, encoding="utf-8", errors="ignore") as fh:
                        for i, line in enumerate(fh, 1):
                            if HINT.search(line):
                                errors.append(f"hint leaks the answer: {os.path.relpath(p, root)}:{i}: {line.strip()[:80]}")
                except OSError:
                    continue
    else:
        notes.append("evals/ not present (installed with --no-evals?) - eval checks skipped")

    # 7. entry points in sync (INSTALL.sh appends both)
    if read("AGENTS.md") != read("CLAUDE.md"):
        errors.append("AGENTS.md and CLAUDE.md differ (they are meant to be the same entry point)")

    # 8. line endings: bash breaks on CRLF; keep PowerShell and Python LF too
    for dirpath, _, names in os.walk(root):
        if ".git" in dirpath.split(os.sep) or "security-audit-report" in dirpath or "__pycache__" in dirpath:
            continue
        for n in names:
            if n.endswith((".sh", ".ps1")):
                with open(os.path.join(dirpath, n), "rb") as fh:
                    if b"\r\n" in fh.read():
                        errors.append(f"{os.path.relpath(os.path.join(dirpath, n), root)} has CRLF line endings")
            if n.endswith(".py") and "evals" not in dirpath.split(os.sep):
                try:
                    with open(os.path.join(dirpath, n), encoding="utf-8") as fh:
                        compile(fh.read(), os.path.join(dirpath, n), "exec")
                except SyntaxError as e:
                    errors.append(f"{os.path.relpath(os.path.join(dirpath, n), root)} does not compile: {e}")

    # 9. docs advertise the toolkit
    if "audit.py" not in readme:
        errors.append("README.md does not mention the audit.py toolkit")
    if "INSTALL.ps1" not in readme:
        errors.append("README.md does not mention INSTALL.ps1")
    for phrase in ("audit.py tools", "audit.py db", "--plan", "audit.py finish", "learn", "security-audit/SKILL.md"):
        if phrase not in readme:
            errors.append(f"README.md does not document {phrase!r}")
    if "tools.json" not in readme:
        errors.append("README.md does not mention the optional tool catalog (tools.json)")
    if not exists("security-audit/tooling/audit.py"):
        errors.append("missing security-audit/tooling/audit.py")
    if not exists("security-audit/tooling/test_audit.py"):
        errors.append("missing security-audit/tooling/test_audit.py")

    for n in notes:
        print("note: ", n)
    for e in errors:
        print("ERROR:", e)
    print(f"check-pack: {len(errors)} error(s), {len(notes)} note(s)")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
