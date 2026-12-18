"""audit_lib.tools: optional external scanners: specs, bounded runs, cache, redaction.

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
# scanning
# ---------------------------------------------------------------------------

def skip_dirs_for(target: Path) -> set:
    skip = set(SKIP_DIRS)
    if (target / "security-audit" / "00-methodology.md").is_file():
        skip.add("security-audit")
    return skip


def self_exclusions(target: Path) -> list:
    """Directories that are never audit targets: the pack, generated reports and agent tooling."""
    ex = [DEFAULT_OUT]
    if (target / "security-audit" / "00-methodology.md").is_file():
        ex.append("security-audit")
    ex += [".claude", ".agents", ".cursor", ".codex", ".gemini"]
    return ex


def tree_summary(target: Path):
    """One walk for scanner applicability: extensions, Dockerfiles, shell scripts."""
    exts, dockerfiles, shells = set(), [], []
    skip = skip_dirs_for(target)
    count = 0
    for dirpath, dirnames, filenames in os.walk(target):
        dirnames[:] = [d for d in dirnames if d not in skip]
        for n in filenames:
            rel = os.path.relpath(os.path.join(dirpath, n), target).replace("\\", "/")
            ext = n.rsplit(".", 1)[-1].lower() if "." in n else ""
            if ext:
                exts.add(ext)
            if n.lower() == "dockerfile" or n.lower().startswith("dockerfile."):
                dockerfiles.append(rel)
            if ext in ("sh", "bash"):
                shells.append(rel)
            count += 1
            if count >= 20000:
                return exts, dockerfiles, shells
    return exts, dockerfiles, shells


def tool_specs(target: Path, pack: Path, raw: Path, offline: bool):
    specs = []
    is_git = git_info(target).get("is_git")
    exts, dockerfiles, shells = tree_summary(target)

    def add(name, cmd, out, version_cmd=None, network=False, needs_git=False, note="", stdout_out=True):
        specs.append({"name": name, "cmd": cmd, "out": out, "version_cmd": version_cmd or cmd,
                      "network": network, "needs_git": needs_git, "note": note, "stdout_out": stdout_out})

    if which("gitleaks"):
        cmd = ["gitleaks", "detect", "--source", ".", "--no-banner", "--redact",
               "--report-format", "json", "--report-path", str(raw / "gitleaks.json")]
        if is_git:
            cmd += ["--log-opts", "--all"]
        else:
            cmd += ["--no-git"]
        add("gitleaks", cmd, "gitleaks.json", note="secret scan; redacted", stdout_out=False)

    if which("trufflehog"):
        if is_git:
            add("trufflehog", ["trufflehog", "git", target.as_uri(), "--no-update",
                               "--no-verification", "--json"], "trufflehog.json",
                note="verified? no: --no-verification", stdout_out=True)
        else:
            add("trufflehog", ["trufflehog", "filesystem", target.as_posix(), "--no-update",
                               "--no-verification", "--json"], "trufflehog.json",
                note="verified? no: --no-verification", stdout_out=True)

    if which("semgrep"):
        cmd = ["semgrep", "scan", "--metrics=off", "--quiet", "--sarif", "--output", str(raw / "semgrep.sarif")]
        if not offline:
            cmd += ["--config", "p/security-audit", "--config", "p/owasp-top-ten"]
        if (pack / "tooling" / "semgrep" / "custom-rules.yml").is_file():
            cmd += ["--config", str(pack / "tooling" / "semgrep" / "custom-rules.yml")]
        for d in self_exclusions(target):
            cmd += ["--exclude", d]
        cmd += ["."]
        add("semgrep", cmd, "semgrep.sarif", network=not offline, note="SAST; SARIF", stdout_out=False)

    if which("osv-scanner"):
        add("osv-scanner", ["osv-scanner", "--recursive", "--format", "json", "."], "osv.json",
            network=True, note="dependency advisories")
    if which("trivy"):
        cmd = ["trivy", "fs", "--scanners", "vuln,misconfig", "--format", "json", "--output", str(raw / "trivy.json")]
        if offline:
            cmd += ["--skip-db-update", "--offline-scan"]
        for d in self_exclusions(target):
            cmd += ["--skip-dirs", d]
        add("trivy", cmd, "trivy.json", network=not offline, note="SCA + misconfig (secrets: gitleaks/native)", stdout_out=False)
    if which("syft"):
        add("syft", ["syft", ".", "-o", "cyclonedx-json"], "sbom.cdx.json", note="SBOM")
    if (target / "composer.lock").is_file() and which("composer"):
        add("composer-audit", ["composer", "audit", "--format=json"], "composer-audit.json", network=True)
    if (target / "package-lock.json").is_file() and which("npm"):
        add("npm-audit", ["npm", "audit", "--omit=dev", "--json"], "npm-audit.json", network=True)
    if (target / "pnpm-lock.yaml").is_file() and which("pnpm"):
        add("pnpm-audit", ["pnpm", "audit", "--json"], "pnpm-audit.json", network=True)
    if (target / "yarn.lock").is_file() and which("yarn"):
        add("yarn-audit", ["yarn", "npm", "audit", "--json"], "yarn-audit.json", network=True)
    if ((target / "requirements.txt").is_file() or (target / "pyproject.toml").is_file()) and which("pip-audit"):
        add("pip-audit", ["pip-audit", "-f", "json"], "pip-audit.json", network=True)
    if (target / "go.mod").is_file() and which("govulncheck"):
        add("govulncheck", ["govulncheck", "./..."], "govulncheck.txt", network=True, note="text output")
    if (target / "Cargo.lock").is_file() and which("cargo-audit"):
        add("cargo-audit", ["cargo", "audit", "--json"], "cargo-audit.json", network=True)
    if (target / "Gemfile.lock").is_file() and which("bundler-audit"):
        add("bundler-audit", ["bundler-audit", "check"], "bundler-audit.txt", note="uses local advisory DB")

    if which("bandit") and "py" in exts:
        add("bandit", ["bandit", "-r", ".", "-ll", "-f", "json", "-x", ",".join(self_exclusions(target))], "bandit.json")
    if which("sqlfluff") and "sql" in exts:
        add("sqlfluff", ["sqlfluff", "lint", ".", "--format", "json"], "sqlfluff.json", note="SQL lint; dialect defaults to ansi unless configured")
    php_bin = which("php")
    for candidate in [target / "vendor" / "bin" / "psalm", target / "vendor" / "bin" / "phpstan"]:
        if not candidate.is_file():
            continue
        if os.name == "nt" and not php_bin:
            continue
        prefix = [php_bin, str(candidate)] if (os.name == "nt" and php_bin) else [str(candidate)]
        if candidate.name == "psalm":
            add("psalm", prefix + ["--taint-analysis", "--output-format=json", "--no-progress"], "psalm.json")
        else:
            add("phpstan", prefix + ["analyse", "--level=max", "--error-format=json", "--no-progress"], "phpstan.json")
    if (target / "Gemfile").is_file() and which("brakeman"):
        add("brakeman", ["brakeman", "-q", "-A", "-f", "json", "-o", str(raw / "brakeman.json")], "brakeman.json", stdout_out=False)
    if (target / "go.mod").is_file() and which("gosec"):
        add("gosec", ["gosec", "-fmt=json", "-out", str(raw / "gosec.json"), "./..."], "gosec.json", stdout_out=False)
    if shells and which("shellcheck"):
        add("shellcheck", ["shellcheck", "-f", "json1"] + shells[:150], "shellcheck.json",
            note="first 150 shell files")
    if which("checkov"):
        cmd = ["checkov", "-d", ".", "--quiet", "-o", "json"]
        for d in self_exclusions(target):
            cmd += ["--skip-path", d]
        add("checkov", cmd, "checkov.json", network=True, note="IaC")
    if which("hadolint"):
        for f in dockerfiles[:20]:
            add("hadolint:" + f, ["hadolint", "-f", "json", f], "hadolint-" + re.sub(r"\W+", "_", f) + ".json", stdout_out=True)
    if (target / ".github" / "workflows").is_dir():
        if which("zizmor"):
            add("zizmor", ["zizmor", "--format", "json", ".github/workflows"], "zizmor.json")
        if which("actionlint"):
            add("actionlint", ["actionlint"], "actionlint.txt", note="text output")
    return specs


def probe_version(cmd) -> str:
    if not cmd:
        return "-"
    exe = cmd[0]
    if not (which(exe) or Path(exe).is_file()):
        return "-"
    try:
        p = subprocess.run([exe, "--version"], capture_output=True, text=True, timeout=10)
        line = (p.stdout or p.stderr or "").strip().splitlines()
        return (line[0] if line else "-")[:80]
    except (OSError, subprocess.SubprocessError):
        return "-"


TOOL_CLASSES = ("ok", "findings", "cached", "timeout", "missing-config", "nonzero-exit", "not-installed",
                "skipped", "error")
TOOL_RAN_CLASSES = ("ok", "findings", "cached")
MISSING_CONFIG = re.compile(
    r"(no such file or directory:?\s*\S*\.(?:ya?ml|toml|json|ini|cfg|conf)\b"
    r"|config(?:uration)?(?: file)? (?:was )?not found|(?:cannot|could not|unable to) (?:find|load|read|open) "
    r"(?:the |a |any )?(?:\S+ )?config|missing (?:required )?(?:\S+ )?config|no (?:\S+ )?config(?:uration)? (?:file )?"
    r"(?:was )?found|please (?:create|provide|specify) (?:a |an )?(?:\S+ )?config|not a git repository"
    r"|go\.mod file not found|no (?:lock ?file|lockfile|manifest)s? (?:was )?found|could not find (?:a )?(?:lock ?file|lockfile|manifest))",
    re.I)


def _popen_group_kwargs() -> dict:
    """Start the tool in its own process group so a timeout can stop everything it spawned."""
    if os.name == "nt":
        return {"creationflags": getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)}
    return {"start_new_session": True}


def kill_process_tree(proc) -> None:
    """Terminate a tool and its children: killpg on POSIX, taskkill /T on Windows, then kill() as a fallback."""
    try:
        if os.name == "nt":
            try:
                subprocess.run(["taskkill", "/F", "/T", "/PID", str(proc.pid)], capture_output=True, timeout=20)
            except (OSError, subprocess.SubprocessError):
                pass
        else:
            import signal
            for sig, wait in ((signal.SIGTERM, 5), (signal.SIGKILL, 5)):
                try:
                    os.killpg(proc.pid, sig)
                except OSError:
                    break
                try:
                    proc.wait(timeout=wait)
                    break
                except subprocess.TimeoutExpired:
                    continue
    finally:
        try:
            if proc.poll() is None:
                proc.kill()
            proc.wait(timeout=10)
        except (OSError, subprocess.SubprocessError):
            pass


def run_bounded(cmd, cwd: str, stdout, stderr, timeout: int):
    """(returncode, timed_out). A timeout kills the whole process tree; output already written is kept."""
    proc = subprocess.Popen(cmd, cwd=cwd, stdout=stdout, stderr=stderr, stdin=subprocess.DEVNULL,
                            **_popen_group_kwargs())
    try:
        return proc.wait(timeout=timeout), False
    except subprocess.TimeoutExpired:
        kill_process_tree(proc)
        return None, True


def _output_has_results(path: Path) -> bool:
    try:
        if not path.is_file() or path.stat().st_size == 0:
            return False
    except OSError:
        return False
    if path.suffix.lower() not in (".json", ".sarif"):
        return True
    text = read_text(path, limit=20_000_000).strip()
    if not text:
        return False
    try:
        json.loads(text)
        return True
    except ValueError:
        try:  # JSON lines (trufflehog and friends)
            json.loads(text.splitlines()[0])
            return True
        except (ValueError, IndexError):
            return False


def classify_tool_run(outfile: Path, console: Path, returncode, timed_out: bool) -> str:
    if timed_out:
        return "timeout"
    if returncode == 0:
        return "ok"
    if _output_has_results(outfile):
        return "findings"  # most scanners exit non-zero when they report something
    log = read_text(console, limit=200_000) if console.is_file() else ""
    if MISSING_CONFIG.search(log):
        return "missing-config"
    return "nonzero-exit"


def tool_result_text(cls: str, row: dict) -> str:
    if cls == "ok":
        return "ran"
    if cls == "findings":
        return "ran (non-zero exit with output: findings)"
    if cls == "timeout":
        return "failed: timeout after %ss%s" % (row.get("timeout_s"), " (partial output kept)" if row.get("partial") else "")
    if cls == "missing-config":
        return "failed: missing config (exit %s; see %s)" % (row.get("exit_code"), row.get("console"))
    if cls == "nonzero-exit":
        return "failed: exit %s without usable output (see %s)" % (row.get("exit_code"), row.get("console"))
    return row.get("result", cls)


def run_tool(spec: dict, target: Path, raw: Path, timeout: int, version: str = None) -> dict:
    result = {"tool": spec["name"], "result": "skipped", "class": "skipped", "version": "-", "output": spec["out"],
              "note": spec["note"]}
    if spec.get("network") and spec.get("offline"):
        result["result"] = "skipped: needs network"
        return result
    if spec.get("needs_git") and not git_info(target).get("is_git"):
        result["result"] = "skipped: not a git work tree"
        return result
    exe = spec["cmd"][0]
    if not (which(exe) or Path(exe).is_file()):
        result["result"], result["class"] = "skipped: not installed", "not-installed"
        return result
    result["version"] = version if version is not None else probe_version(spec["version_cmd"])
    outfile = raw / spec["out"]
    outfile.parent.mkdir(parents=True, exist_ok=True)
    console = raw / (re.sub(r"\W+", "_", spec["name"]) + ".console.log")
    result["console"] = console.name
    result["timeout_s"] = timeout
    started = time.time()
    try:
        with open(console, "w", encoding="utf-8", errors="ignore") as cerr:
            if spec.get("stdout_out", True):
                with open(outfile, "w", encoding="utf-8", errors="ignore") as cout:
                    rc, timed_out = run_bounded(spec["cmd"], str(target), cout, cerr, timeout)
            else:
                rc, timed_out = run_bounded(spec["cmd"], str(target), cerr, cerr, timeout)
        result["exit_code"] = rc
        cls = classify_tool_run(outfile, console, rc, timed_out)
        if cls == "timeout":
            result["partial"] = _output_has_results(outfile) or (console.is_file() and console.stat().st_size > 0)
        result["class"] = cls
        result["result"] = tool_result_text(cls, result)
    except OSError as exc:
        result["class"], result["result"] = "error", "failed: error: %s" % exc
    result["duration_s"] = round(time.time() - started, 1)
    if spec["name"] == "trufflehog" and outfile.is_file() and outfile.stat().st_size:
        redact_trufflehog(outfile)
    for path in (outfile, console):  # redact now: cached copies and partial output must never hold secrets
        redact_raw_file(path)
    return result


# --- content-hash cache for consented scanners (raw/_cache.json + raw/_cache/<key>/) -------------
CACHE_INDEX = "_cache.json"
CACHE_DIR = "_cache"
CACHE_KEEP_PER_TOOL = 5


def target_fingerprint(target: Path) -> str:
    """SHA-256 over every file a scanner could read (paths + contents) plus git HEAD; excludes reports and the pack."""
    import stat
    h = hashlib.sha256()
    skip = skip_dirs_for(target)
    excluded = {e.strip("/").lower() for e in self_exclusions(target)}
    files = []
    for dirpath, dirnames, names in os.walk(target):
        rel_dir = os.path.relpath(dirpath, target).replace("\\", "/")
        rel_dir = "" if rel_dir == "." else rel_dir
        dirnames[:] = sorted(d for d in dirnames if d not in skip and
                             ((rel_dir + "/" + d) if rel_dir else d).lower() not in excluded)
        for n in names:
            files.append(((rel_dir + "/" + n) if rel_dir else n, os.path.join(dirpath, n)))
    for rel, full in sorted(files):
        h.update(rel.encode("utf-8", "surrogateescape") + b"\0")
        try:
            if os.path.islink(full):
                h.update(b"link:" + os.readlink(full).encode("utf-8", "surrogateescape"))
            else:
                st = os.stat(full)
                if not stat.S_ISREG(st.st_mode):
                    h.update(b"<non-regular>")
                elif st.st_size > 20_000_000:
                    h.update(("large:%d:%d" % (st.st_size, st.st_mtime_ns)).encode("utf-8"))
                else:
                    with open(full, "rb") as fh:
                        for chunk in iter(lambda: fh.read(1 << 20), b""):
                            h.update(chunk)
        except OSError:
            h.update(b"<unreadable>")
        h.update(b"\0")
    gi = git_info(target)
    h.update(("git:" + str(gi.get("commit") or "")).encode("utf-8"))
    return h.hexdigest()


def tool_cache_key(spec: dict, version: str, files_sha256: str, target: Path, raw: Path) -> str:
    argv = [str(a).replace(str(raw), "<raw>").replace(str(target), "<target>") for a in spec["cmd"]]
    blob = json.dumps([spec["name"], version, files_sha256, argv], ensure_ascii=False)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def _cache_age_hours(stored: str) -> float:
    try:
        return (datetime.now(timezone.utc) - datetime.fromisoformat(stored)).total_seconds() / 3600.0
    except (TypeError, ValueError):
        return float("inf")


def run_tool_cached(spec: dict, target: Path, raw: Path, timeout: int, cache: dict = None) -> dict:
    """run_tool, but replay a fresh cached result for the same tool/version/files/command."""
    if not cache:
        return run_tool(spec, target, raw, timeout)
    exe = spec["cmd"][0]
    if (spec.get("network") and spec.get("offline")) or not (which(exe) or Path(exe).is_file()):
        return run_tool(spec, target, raw, timeout)
    version = probe_version(spec["version_cmd"])
    key = tool_cache_key(spec, version, cache["files_sha256"], target, raw)
    index_path = raw / CACHE_INDEX
    index = load_json(index_path, {}) or {}
    entries = index.get("entries") if isinstance(index.get("entries"), dict) else {}
    entry = entries.get(key)
    slot = raw / CACHE_DIR / key[:24]
    console_name = re.sub(r"\W+", "_", spec["name"]) + ".console.log"
    if (isinstance(entry, dict) and _cache_age_hours(entry.get("stored")) <= cache.get("max_age_h", 24)
            and (slot / spec["out"]).is_file()):
        shutil.copy2(slot / spec["out"], raw / spec["out"])
        if (slot / console_name).is_file():
            shutil.copy2(slot / console_name, raw / console_name)
        row = {"tool": spec["name"], "class": "cached", "version": version, "output": spec["out"],
               "note": spec["note"], "exit_code": entry.get("exit_code"), "cache": "hit",
               "cache_key": key[:16], "cached_class": entry.get("class"), "stored": entry.get("stored")}
        row["result"] = "ran (cached %s result from %s)" % (entry.get("class"), str(entry.get("stored"))[:16])
        return row
    row = run_tool(spec, target, raw, timeout, version=version)
    row["cache"] = "miss"
    if row.get("class") in ("ok", "findings") and (raw / spec["out"]).is_file():
        slot.mkdir(parents=True, exist_ok=True)
        protect_dir(raw / CACHE_DIR)
        shutil.copy2(raw / spec["out"], slot / spec["out"])
        if (raw / console_name).is_file():
            shutil.copy2(raw / console_name, slot / console_name)
        entries[key] = {"tool": spec["name"], "tool_version": version, "target_files_sha256": cache["files_sha256"],
                        "class": row["class"], "exit_code": row.get("exit_code"), "output": spec["out"],
                        "stored": iso_now()}
        # bound the cache: drop expired slots and keep the newest few per tool
        keep, per_tool = {}, Counter()
        for k, e in sorted(entries.items(), key=lambda kv: str(kv[1].get("stored")), reverse=True):
            if _cache_age_hours(e.get("stored")) > cache.get("max_age_h", 24) or per_tool[e.get("tool")] >= CACHE_KEEP_PER_TOOL:
                shutil.rmtree(raw / CACHE_DIR / k[:24], ignore_errors=True)
                continue
            per_tool[e.get("tool")] += 1
            keep[k] = e
        save_json(index_path, {"schema": 1, "entries": keep})
        row["cache"] = "stored"
        row["cache_key"] = key[:16]
    return row


def redact_trufflehog(path: Path) -> None:
    """trufflehog has no --redact; strip Raw/RawV2 values before anything reads the file."""
    text = read_text(path)
    text = re.sub(r'"(Raw|RawV2|raw|raw_v2)"\s*:\s*"(?:[^"\\]|\\.)*"',
                  lambda m: '"%s":"[REDACTED]"' % m.group(1), text)
    write_text(path, text)


def redact_raw_file(path: Path) -> bool:
    """Redact high-confidence secrets in one scanner output file. True if it changed."""
    if not path.is_file() or path.suffix.lower() not in (".json", ".sarif", ".txt", ".log", ".xml"):
        return False
    try:
        if path.stat().st_size > 20_000_000:
            return False
        text = read_text(path, limit=20_000_000)
        new = text
        for rx in [rx for name, rx in SECRET_PATTERNS if name != "generic-secret"]:
            new = rx.sub(lambda m: m.group(0) if SECRET_PLACEHOLDER.search(m.group(0)) else redact(m.group(0)), new)
        if new != text:
            write_text(path, new)
            return True
    except OSError:
        pass
    return False


def redact_raw_outputs(raw: Path) -> int:
    """Defence in depth: external tools can echo secret matches in SARIF/JSON/text output."""
    changed = 0
    for path in sorted(raw.glob("*")):
        if not path.is_file() or path.name in ("_scan.json", "_tools.tsv", CACHE_INDEX):
            continue
        if redact_raw_file(path):
            changed += 1
    return changed


def path_is_excluded(path: str, exclusions) -> bool:
    p = str(path or "").replace("\\", "/")
    while p.startswith("./"):
        p = p[2:]
    p = p.lstrip("/")
    for e in exclusions:
        e = str(e).replace("\\", "/").strip("/")
        if p == e or p.startswith(e + "/"):
            return True
        if ("/" + e + "/") in ("/" + p + "/"):
            return True
    return False


def _contains_excluded_path(obj, exclusions) -> bool:
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k.lower() in ("file", "path", "filename") and isinstance(v, str) and path_is_excluded(v, exclusions):
                return True
            if _contains_excluded_path(v, exclusions):
                return True
    elif isinstance(obj, list):
        for v in obj:
            if _contains_excluded_path(v, exclusions):
                return True
    return False


def filter_gitleaks(path: Path, exclusions) -> int:
    data = load_json(path, None)
    if data is None:
        return 0
    if isinstance(data, dict) and isinstance(data.get("findings"), list):
        before = len(data["findings"])
        data["findings"] = [f for f in data["findings"] if not _contains_excluded_path(f, exclusions)]
        removed = before - len(data["findings"])
        if removed:
            save_json(path, data)
        return removed
    if isinstance(data, list):
        kept = [f for f in data if not _contains_excluded_path(f, exclusions)]
        removed = len(data) - len(kept)
        if removed:
            save_json(path, kept)
        return removed
    return 0


def filter_trufflehog(path: Path, exclusions) -> int:
    if not path.is_file():
        return 0
    lines = read_text(path).splitlines()
    kept = []
    for line in lines:
        try:
            obj = json.loads(line)
        except ValueError:
            kept.append(line)
            continue
        if not _contains_excluded_path(obj, exclusions):
            kept.append(line)
    removed = len(lines) - len(kept)
    if removed:
        write_text(path, "\n".join(kept) + ("\n" if kept else ""))
    return removed


CONFIG_HINTS = [
    ("debug-enabled", re.compile(r"APP_DEBUG\s*=\s*true|DEBUG\s*=\s*True|display_errors\s*=\s*(?:1|On)|\bdebug\s*[:=]\s*(?:true|1)", re.I)),
    ("cors-wildcard", re.compile(r"Access-Control-Allow-Origin['\"]?\s*[:,]\s*['\"]\*")),
    ("tls-verify-off", re.compile(r"verify\s*=\s*False|CURLOPT_SSL_VERIFYPEER\s*,\s*(?:false|0)|rejectUnauthorized\s*:\s*false|InsecureSkipVerify\s*:\s*true")),
    ("session-cookie", re.compile(r"session\.cookie_(?:httponly|secure|samesite)|SESSION_COOKIE_(?:HTTPONLY|SECURE|SAMESITE)|cookie\s*:\s*\{")),
    ("permissions-open", re.compile(r"chmod\s+777|0o777|mode\s*=\s*0?777|allow_url_include\s*=\s*(?:1|On)")),
]

DB_SCHEMA_PATTERNS = [
    "*.sql", "*.sql.j2", "schema.prisma", "schema.rb", "alembic.ini", "knexfile.js",
    "knexfile.ts", "ormconfig.json", "ormconfig.js", "data-source.ts", "drizzle.config.*",
    "models.py", "models/*.py", "*.entity.ts", "*.model.ts", "*.hbm.xml", "*.edmx",
    "*.dacpac", "*.bacpac", "migrations/*", "db/migrate/*", "database/migrations/*",
    "alembic/*", "drizzle/*", "prisma/*",
]

DB_CONFIG_NAMES = [
    "postgresql.conf", "pg_hba.conf", "my.cnf", "mysqld.cnf", "redis.conf", "sentinel.conf",
    "valkey.conf", "mongod.conf", "elasticsearch.yml", "opensearch.yml", "cassandra.yaml",
    "scylla.yaml", "neo4j.conf", "clickhouse-server.xml", "docker-compose.yml",
    "docker-compose.yaml", ".env", "application.properties", "appsettings.json", "serverless.yml",
    "*.tf", "*.tfvars",
]

DB_LINE_CHECKS = [
    ("DB-DDL-DESTRUCTIVE", "migration-safety", "High",
     re.compile(r"\b(DROP\s+TABLE|DROP\s+COLUMN|TRUNCATE\s+TABLE|TRUNCATE\s+\w+)\b", re.I),
     "Destructive DDL in a migration/schema",
     "Requires backup, data-loss review and a staged rollout.", "16-databases.md"),
    ("DB-GRANT-ALL", "security", "High",
     re.compile(r"GRANT\s+ALL|WITH\s+GRANT\s+OPTION|\bSUPERUSER\b|\bxp_cmdshell\b|\bLOAD_FILE\b|\bINTO\s+OUTFILE\b|skip-grant-tables", re.I),
     "Broad database privilege or dangerous feature",
     "Violates least privilege or enables file/command access; verify the role and engine.", "16-databases.md"),
    ("DB-TLS-OFF", "security", "High",
     re.compile(r"sslmode\s*=\s*disable|ssl\s*[:=]\s*(?:false|0)|rejectUnauthorized\s*:\s*false|TrustServerCertificate\s*=\s*True|tlsAllowInvalidCertificates\s*[:=]\s*true|verification_mode\s*:\s*none|require_secure_transport\s*=\s*OFF", re.I),
     "Database TLS/verification disabled",
     "Credentials and data can be intercepted; verify whether this is local-only or exposed.", "16-databases.md"),
    ("DB-PUBLIC-BIND", "security", "High",
     re.compile(r"bind-address\s*=\s*0\.0\.0\.0|bindIp\s*:\s*0\.0\.0\.0|bind\s+0\.0\.0\.0|listen_addresses\s*=\s*['\"]\*['\"]|protected-mode\s+no", re.I),
     "Database listener bound to all interfaces",
     "Public exposure of a database service is a common compromise path; confirm the network boundary.", "16-databases.md"),
    ("DB-SELECT-STAR", "loading", "Medium",
     re.compile(r"\bSELECT\s+\*", re.I),
     "SELECT * in a query",
     "Reads unnecessary columns/blobs and can break on schema change; select only needed columns.", "16-databases.md"),
    ("DB-UNBOUNDED-READ", "loading", "Medium",
     re.compile(r"\bfindAll\s*\(|\.all\s*\(\s*\)|\bSELECT\s+.*\bFROM\b", re.I),
     "Possible unbounded read",
     "User-facing reads need pagination/hard limits; verify the surrounding call chain.", "16-databases.md"),
    ("DB-LEADING-WILDCARD", "performance", "Medium",
     re.compile(r"LIKE\s+['\"]%", re.I),
     "Leading-wildcard LIKE",
     "Typically prevents index use; verify dataset size and whether a trigram/full-text index exists.", "16-databases.md"),
    ("DB-RAW-CONCAT", "injection", "High",
     re.compile(r"(?:\bquery|\bexecute)\s*\(\s*[\"'][^\"']*\$|\bWHERE\b[^;\n]*\$\{|\bORDER\s+BY\b[^;\n]*\$\{|\bLIMIT\b[^;\n]*\$\{", re.I),
     "Possible SQL string interpolation",
     "Raw SQL with interpolation is a SQL injection candidate; confirm parameterisation/allowlisting.", "07-injection-and-input.md"),
    ("DB-CACHE-KEYS", "caching", "Medium",
     re.compile(r"\bKEYS\s+\*|\bSCAN\s+0\b", re.I),
     "Cache keyspace scan",
     "KEYS/SCAN on a hot production keyspace can block or spike latency; use bounded scans/sets.", "databases/redis-valkey.md"),
    ("DB-CACHE-DESTRUCTIVE", "caching", "High",
     re.compile(r"\bFLUSHALL\b|\bFLUSHDB\b|\bCONFIG\s+SET\b|\bMONITOR\b", re.I),
     "Dangerous cache command in application code",
     "Flush/config/monitor operations should not be reachable from an app request path.", "databases/redis-valkey.md"),
    ("DB-CACHE-NO-TTL", "caching", "Medium",
     re.compile(r"\b(?:redis|valkey|cache|memcached)\.(?:set|add|replace)\s*\(", re.I),
     "Cache write without visible TTL",
     "Cached data can become permanently stale or leak across users; verify ex/px/expiry on the same call.", "16-databases.md"),
    ("DB-MONGO-INJECTION", "injection", "High",
     re.compile(r"\$where|\$function|\bfind\s*\(\s*req\.body|\bfindOne\s*\(\s*req\.body", re.I),
     "MongoDB query injection/scripting candidate",
     "Do not pass client objects directly as filters; allowlist fields/operators and block $where.", "databases/mongodb.md"),
    ("DB-ORM-UNBOUNDED", "loading", "Medium",
     re.compile(r"\.findAll\s*\(|\.find\(\s*\)|\.all\s*\(\s*\)|\.objects\.all\s*\(\s*\)", re.I),
     "ORM read without a limit",
     "Confirm pagination and projection; serializers can trigger N+1 queries.", "16-databases.md"),
    ("DB-PII-COLUMN", "privacy", "Medium",
     re.compile(r"\b(?:password|passwd|secret|token|api_key|ssn|social_security|card_number|pan|cvv|iban|email|phone|address|dob|birth)\b", re.I),
     "PII/secret-looking column",
     "Check encryption/tokenisation, retention, masking in logs and access control.", "15-privacy-compliance.md"),
    ("DB-FLOAT-MONEY", "design", "Medium",
     re.compile(r"\b(?:price|amount|balance|total|cost|fee)\w*\b[^,;\n]{0,40}\b(?:float|real|double)\b", re.I),
     "Floating-point money column",
     "Use decimal/numeric or integer minor units; floating point is not exact for money.", "16-databases.md"),
    ("DB-DATE-STRING", "design", "Low",
     re.compile(r"\b(?:date|time|created|updated|expires)\w*\b[^,;\n]{0,30}\b(?:varchar|char|text)\b", re.I),
     "Date/time stored as text",
     "Use native date/time types with a timezone policy; text breaks comparisons and indexes.", "16-databases.md"),
    ("DB-SECURITY-DEFINER", "security", "Medium",
     re.compile(r"SECURITY\s+DEFINER", re.I),
     "SECURITY DEFINER function",
     "Verify a fixed search_path and that the owner is least-privileged; otherwise privilege escalation.", "databases/postgresql.md"),
]

DB_FILE_CHECKS = [
    ("DB-PG-TRUST", "security", "High", "pg_hba.conf", re.compile(r"^\s*(?:local|host)\s+.*\btrust\b", re.I | re.M),
     "pg_hba.conf trusts a connection", "Any matching client can authenticate without a password.", "databases/postgresql.md"),
    ("DB-REDIS-NOAUTH", "security", "High", "redis.conf", None,
     "Redis config appears to lack authentication", "No requirepass/ACL and a reachable bind address can mean anonymous access.", "databases/redis-valkey.md"),
    ("DB-MONGO-NOAUTH", "security", "High", "mongod.conf", None,
     "MongoDB config may lack authorization", "security.authorization must be enabled on any reachable deployment.", "databases/mongodb.md"),
    ("DB-ES-SECURITY-OFF", "security", "High", "elasticsearch.yml", re.compile(r"xpack\.security\.enabled\s*:\s*false", re.I),
     "Elasticsearch security disabled", "Anonymous access to indices and cluster APIs.", "databases/elasticsearch-opensearch.md"),
    ("DB-CASSANDRA-AUTH", "security", "High", "cassandra.yaml", re.compile(r"authenticator\s*:\s*AllowAllAuthenticator|authorizer\s*:\s*AllowAllAuthorizer", re.I),
     "Cassandra authentication/authorization disabled", "Any reachable client can read/write data.", "databases/cassandra-scylla.md"),
    ("DB-NEO4J-NOAUTH", "security", "High", "neo4j.conf", re.compile(r"auth_enabled\s*=\s*false", re.I),
     "Neo4j authentication disabled", "Anonymous graph access.", "databases/neo4j.md"),
]
