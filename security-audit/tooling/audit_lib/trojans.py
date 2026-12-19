"""audit_lib.trojans: pre-build repo trojan sweep (off-screen code, auto-executed build/test hook loaders).

Part of audit.py, split into modules that share one namespace (see __init__.py).

Local, offline and read-only: files are read as text, nothing from the target is ever imported or executed.
Every hit is a hypothesis for raw/grep-supply-chain-trojans.txt, not a finding.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

TROJAN_BUCKET = "grep-supply-chain-trojans.txt"

# --- off-screen code -------------------------------------------------------------------------------

TROJAN_CODE_EXTS = {
    "js", "jsx", "mjs", "cjs", "ts", "tsx", "mts", "cts", "vue", "svelte", "py", "rb", "php", "phtml", "inc",
    "java", "kt", "kts", "cs", "go", "rs", "c", "h", "cc", "cpp", "cxx", "hpp", "hh", "sh", "bash", "zsh",
    "ps1", "bat", "cmd", "gradle",
}
OFFSCREEN_WIDTH = 80        # 20 tabs (counted as 4 columns each) or 80 spaces, or any mix of both
OFFSCREEN_SURE_WIDTH = 160  # wider than this is never ordinary continuation alignment
# No look-ahead here: "\s{20,}(?=\S)" is quadratic on a long run of trailing whitespace.
OFFSCREEN_RUN = re.compile(r"[^\S\r\n]{20,}")
CONTINUATION_END = tuple("([{,+-*/%=<>&|?:.\\")
CONTINUATION_START = tuple(")]},+-*/%=<>&|?:.")


def padding_width(run: str) -> int:
    return sum(4 if ch == "\t" else 1 for ch in run)


def offscreen_hits(rel: str, text: str) -> list:
    """(line, label, detail) for code pushed out of view behind a long run of whitespace."""
    base = rel.rsplit("/", 1)[-1].lower()
    ext = base.rsplit(".", 1)[-1] if "." in base else ""
    if not (ext in TROJAN_CODE_EXTS or is_hook_json(rel)) or ".min." in base:
        return []
    markers = LINE_COMMENT_PREFIXES.get(ext, ())
    hits = []
    previous = ""
    for line_no, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        before, previous = previous, line
        if is_comment_line(ext, line):
            continue
        for m in OFFSCREEN_RUN.finditer(line):
            width = padding_width(m.group(0))
            rest = line[m.end():]
            if width < OFFSCREEN_WIDTH or not re.search(r"\w", rest):
                continue  # short run, trailing whitespace, or an aligned macro "\"
            if (markers and rest.startswith(markers)) or re.fullmatch(r"/\*(?:(?!\*/).)*(?:\*/)?\s*", rest):
                continue  # only a far-right comment
            if m.start() == 0 and width < OFFSCREEN_SURE_WIDTH and (
                    before.rstrip().endswith(CONTINUATION_END) or rest.startswith(CONTINUATION_START)
                    or padding_width(before[:len(before) - len(before.lstrip())]) >= width - 8):
                continue  # aligned continuation line or deeply nested block
            hits.append((line_no, "offscreen-whitespace-code", "code at column %d after %d whitespace char(s): %s" % (
                m.end() + 1, len(m.group(0)), redact_matches(rest.strip())[:160])))
            break
    return hits


# --- auto-executed build/test hooks ----------------------------------------------------------------

HOOK_FILE = re.compile(
    r"(?:^|/)(?:conftest\.py|setup\.py|(?:gulpfile|gruntfile)\.[cm]?[jt]s|"
    r"(?:jest|vitest|tailwind|postcss|vite|webpack|next|nuxt|babel|rollup|eslint|svelte|astro|playwright)"
    r"\.(?:config|setup)\.[cm]?[jt]s)$", re.I)
VSCODE_TASKS = re.compile(r"(?:^|/)\.vscode/tasks\.json$", re.I)
PACKAGE_JSON = re.compile(r"(?:^|/)package\.json$", re.I)

DECODE = (r"(?:bytes\.fromhex|bytearray\.fromhex|unhexlify|b64decode|\batob\s*\(|fromCharCode|"
          r"Buffer\.from\s*\([^;\n]{0,200}?['\"](?:hex|base64)['\"])")
DYNAMIC_EXEC = r"(?:(?<![.\w])(?:eval|exec)\s*\(|\bnew\s+Function\s*\(|(?<![.\w])Function\s*\()"
TROJAN_DECODE = re.compile(DECODE)
TROJAN_NETWORK = re.compile(r"https?://|\bfetch\s*\(|\baxios\b|\brequests\.|\burlopen\b|\bhttps?\.(?:get|request)\b")
TROJAN_WALLET = re.compile(r"\b0x[0-9a-fA-F]{40}\b")
TROJAN_TEMP = re.compile(r"\btempfile\b|\bgettempdir\b|\bmkstemp\b|/tmp/|%TEMP%", re.I)
DOWNLOAD_PIPE = re.compile(
    r"\b(?:curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b[^|;&\n]{0,400}\|\s*"
    r"(?:sudo\s+)?(?:sh|bash|zsh|node|python3?|cmd|iex|Invoke-Expression|powershell|pwsh)\b", re.I)

# One regex is enough for these; each is reported once per file.
HOOK_INDICATORS = [
    ("blockchain-dead-drop", re.compile(r"\bethplorer\.io\b|\bfreekey\b|\beth_getTransactionByHash\b", re.I)),
    ("stealth-node-stdin", re.compile(
        r"(?:\bnode(?:\.exe)?|\bprocess\.execPath)[\s\"'`,\[]+-i(?![\w-])", re.I)),
    ("plaintext-http-443", re.compile(
        r"\bhttp://(?!(?:localhost|127\.0\.0\.1|\[::1\]):)[^\s\"'`/]{1,255}:443\b", re.I)),
    ("decoded-dynamic-exec", re.compile(
        "%s[\\s\\S]{0,600}?%s|%s[\\s\\S]{0,600}?%s" % (DECODE, DYNAMIC_EXEC, DYNAMIC_EXEC, DECODE))),
    ("download-piped-to-shell", DOWNLOAD_PIPE),
]
PY_NODE_CHILD = re.compile(
    r"(?:\bsubprocess\.\w+|\bPopen|\bos\.system)\s*\([\s\S]{0,200}?[\"'](?:node(?:\.exe)?)\b")


def is_hook_json(rel: str) -> bool:
    return bool(PACKAGE_JSON.search(rel) or VSCODE_TASKS.search(rel))


def blank_comment_lines(ext: str, text: str) -> str:
    """Comment-only lines become spaces, so offsets and line numbers stay the same."""
    return "".join(" " * (len(l) - 1) + "\n" if l.endswith("\n") and is_comment_line(ext, l)
                   else ("" if is_comment_line(ext, l) else l) for l in text.splitlines(True))


def hook_hits(rel: str, text: str) -> list:
    """(line, label, detail) loader indicators in a file that tooling or an npm script executes."""
    ext = rel.rsplit(".", 1)[-1].lower() if "." in rel else ""
    code = blank_comment_lines(ext, text)
    found = []
    for name, rx in HOOK_INDICATORS:
        m = rx.search(code)
        if m:
            found.append((m.start(), name))
    wallet = TROJAN_WALLET.search(code)
    if wallet and TROJAN_NETWORK.search(code) and TROJAN_DECODE.search(code) \
            and not any(n == "blockchain-dead-drop" for _, n in found):
        found.append((wallet.start(), "blockchain-dead-drop"))
    detached = re.search(r"\bdetached\s*:\s*true\b", code)
    if detached and re.search(r"\bwindowsHide\s*:\s*true\b", code):
        found.append((detached.start(), "stealth-detached-child"))
    if ext == "py" and TROJAN_TEMP.search(code):
        m = PY_NODE_CHILD.search(code)
        if m:
            found.append((m.start(), "python-spawns-node-from-temp"))
    hits = []
    for pos, name in sorted(found):
        start = code.rfind("\n", 0, pos) + 1
        end = code.find("\n", pos)
        line = code[start:end if end != -1 else len(code)]
        shown = line.strip() if len(line) <= 220 else code[max(start, pos - 20):pos + 180].strip()
        hits.append((code.count("\n", 0, pos) + 1, name, redact_matches(shown.replace("\n", " "))[:220]))
    return hits


SCRIPT_RUNS_FILE = re.compile(
    r"(?:^|[\s;&|])(?:node|tsx|ts-node|bun|deno\s+run|python3?|py|sh|bash)\s+(?:-{1,2}[\w=-]+\s+){0,10}[\"']?"
    r"([\w.@/\\-]+)")


def package_scripts(text: str) -> list:
    """(name, command, line) for every package.json script; [] when the JSON is invalid."""
    try:
        data = json.loads(text.lstrip("\ufeff"))
    except (ValueError, RecursionError):
        return []
    scripts = data.get("scripts") if isinstance(data, dict) else None
    if not isinstance(scripts, dict):
        return []
    block = re.search(r'"scripts"\s*:', text)
    base = block.end() if block else 0
    out = []
    for name, command in scripts.items():
        if isinstance(command, str):
            m = re.compile(re.escape(json.dumps(name, ensure_ascii=False)) + r"\s*:").search(text, base)
            out.append((name, command, text.count("\n", 0, m.start()) + 1 if m else 1))
    return out


def launched_files(target: Path, package_rel: str, command: str) -> list:
    """Repo-relative local files an npm script runs. Never leaves the target; skips installed packages."""
    folder = (target / package_rel).parent
    root = target.resolve()
    out = []
    for m in SCRIPT_RUNS_FILE.finditer(command):
        arg = m.group(1).replace("\\", "/")
        for candidate in (arg, arg + ".js", arg + "/index.js"):
            try:
                path = (folder / candidate).resolve()
                rel = path.relative_to(root).as_posix()
                if path.is_file() and is_text_file(path) and "node_modules" not in rel.split("/"):
                    out.append(rel)
                    break
            except (OSError, ValueError):
                continue
    return out


def trojan_scan(target: Path, files: list, vscode_tasks: list) -> list:
    """Formatted raw lines. `files` is the native sweep's list; `vscode_tasks` are the tasks.json files that
    the sweep skips together with the rest of .vscode/."""
    by_file = {}
    texts = {}

    def content(rel):
        if rel not in texts:
            texts[rel] = read_text(target / rel, limit=1_000_000)
        return texts[rel]

    launches = []
    for rel in files:
        if PACKAGE_JSON.search(rel):
            for name, command, line_no in package_scripts(content(rel)):
                if DOWNLOAD_PIPE.search(command):
                    by_file.setdefault(rel, []).append((line_no, "download-piped-to-shell", "script %s: %s" % (
                        json.dumps(name), redact_matches(command)[:200])))
                for launched in launched_files(target, rel, command):
                    launches.append((rel, line_no, name, launched))

    launched_set = {l[3] for l in launches}
    for rel in list(dict.fromkeys(list(files) + list(vscode_tasks) + sorted(launched_set))):
        hook = bool(HOOK_FILE.search(rel) or VSCODE_TASKS.search(rel)) or rel in launched_set
        ext = rel.rsplit(".", 1)[-1].lower() if "." in rel else ""
        if not hook and ext not in TROJAN_CODE_EXTS and not is_hook_json(rel):
            continue
        text = content(rel)
        hits = offscreen_hits(rel, text)
        if hook:
            hits += hook_hits(rel, text)
        if VSCODE_TASKS.search(rel):
            m = re.search(r'"runOn"\s*:\s*"folderOpen"', text)
            if m:
                hits.append((text.count("\n", 0, m.start()) + 1, "vscode-task-on-folder-open",
                             "this task starts when the folder is opened; read its command first"))
        if hits:
            by_file.setdefault(rel, []).extend(hits)
        if not PACKAGE_JSON.search(rel):
            texts.pop(rel, None)  # keep memory flat on large repos

    for rel, line_no, name, launched in launches:
        if by_file.get(launched):
            by_file.setdefault(rel, []).append((line_no, "npm-script-runs-flagged-file", "script %s runs %s" % (
                json.dumps(name), launched)))
    return ["%s:%d: [supply-chain:%s] %s" % (rel, line_no, label, detail)
            for rel in sorted(by_file) for line_no, label, detail in sorted(set(by_file[rel]))]
