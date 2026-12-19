"""audit_lib.core: constants, rule tables (secrets, sinks, routes) and small utilities.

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

VERSION = "2.6.0"  # keep integrations/mcp/audit_mcp.py SERVER_VERSION equal (check-pack.py)
SCHEMA_ID = "security-audit-findings/2"
INVENTORY_ID = "security-audit-inventory/1"
STATE_FILE = ".audit-state.json"
DEFAULT_OUT = "security-audit-report"
OFFICIAL_REPO = "https://github.com/recklessfx0/securityaiaudit"
TOOLS_INDEX = "tooling/tools.json"
LEARNING_FILE = "learning.json"
LEARNING_MD = "learning.md"
NEEDS_VALIDATION_MD = "NEEDS-VALIDATION.md"
SPOT_CHECK_MD = "SPOT-CHECK.md"
SPOT_CHECK_OTHERS = 3
SPOT_CHECK_QUESTIONS = [
    ("guard", "Every guard/middleware cited in the trace or refutation is actually bound to this route/handler "
              "(not merely present elsewhere in the codebase)."),
    ("source", "The trace's source is attacker-controlled under the stated preconditions."),
    ("root-cause", "The fix closes the root cause for every listed location and caller, not only the first one."),
    ("priority", "The priority and status match the impact and preconditions as written."),
]

AUDIT_PY = Path(__file__).resolve().parent.parent / "audit.py"  # the entry point
PACK_DIR = AUDIT_PY.parent.parent
PACK_ROOT = PACK_DIR.parent

PRIORITIES = ["P0", "P1", "P2", "P3", "Info"]
PRIORITY_LABEL = {"P0": "Critical", "P1": "High", "P2": "Medium", "P3": "Low", "Info": "Info"}
STATUSES = ["Confirmed", "Probable", "Possible"]
MODES = ["triage", "standard", "deep", "diff", "llm", "config"]
OWASP_IDS = ["A%02d" % i for i in range(1, 11)]
ASVS_CHAPTERS = [
    ("V1", "Encoding & Sanitization"),
    ("V2", "Validation & Business Logic"),
    ("V3", "Web Frontend Security"),
    ("V4", "API & Web Service"),
    ("V5", "File Handling"),
    ("V6", "Authentication"),
    ("V7", "Session Management"),
    ("V8", "Authorization"),
    ("V9", "Self-contained Tokens"),
    ("V10", "OAuth & OIDC"),
    ("V11", "Cryptography"),
    ("V12", "Secure Communication"),
    ("V13", "Configuration"),
    ("V14", "Data Protection"),
    ("V15", "Secure Coding & Architecture"),
    ("V16", "Security Logging & Error Handling"),
    ("V17", "WebRTC"),
]

SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "vendor", "dist", "build", ".venv", "venv",
    "__pycache__", ".next", ".nuxt", ".svelte-kit", ".output", "target", "obj", "bin",
    "coverage", ".nyc_output", ".idea", ".vscode", ".gradle", "Pods", "DerivedData",
    ".terraform", ".tox", ".pytest_cache", ".mypy_cache", ".ruff_cache", ".cache",
    ".claude", ".agents", ".cursor", ".codex", ".gemini", ".kilo", ".opencode",
    DEFAULT_OUT, "bower_components", "jspm_packages", ".pnpm-store", ".yarn",
}

TEXT_EXTS = {
    "php", "phtml", "inc", "js", "jsx", "ts", "tsx", "mjs", "cjs", "vue", "svelte",
    "py", "rb", "java", "kt", "kts", "cs", "go", "rs", "c", "h", "cc", "cpp", "cxx",
    "hpp", "hh", "sh", "bash", "zsh", "ps1", "bat", "cmd", "sql", "html", "htm",
    "css", "scss", "less", "xml", "json", "json5", "yml", "yaml", "toml", "ini",
    "conf", "config", "env", "md", "txt", "gradle", "properties", "lock", "tf",
    "tfvars", "dockerfile", "graphql", "proto", "lua", "pl", "pm", "swift", "dart",
    "ex", "exs", "erl", "hrl", "scala", "clj", "fs", "vb", "asm", "s", "v", "sv",
    "prisma", "cypher", "hcl", "cql", "mdc",
}

MANIFEST_NAMES = [
    "composer.json", "composer.lock", "package.json", "package-lock.json", "yarn.lock",
    "pnpm-lock.yaml", "bun.lockb", "requirements.txt", "requirements-dev.txt",
    "pyproject.toml", "Pipfile", "Pipfile.lock", "poetry.lock", "setup.py", "setup.cfg",
    "go.mod", "go.sum", "Cargo.toml", "Cargo.lock", "pom.xml", "build.gradle",
    "build.gradle.kts", "settings.gradle", "settings.gradle.kts", "Gemfile",
    "Gemfile.lock", "*.csproj", "*.sln", "packages.lock.json", "global.json",
]

RISKY_FILE_PATTERNS = [
    ".env", ".env.*", "*.pem", "*.key", "*.p12", "*.pfx", "id_rsa", "id_rsa.*",
    "id_ed25519", "id_ed25519.*", "*.sql", "*.sqlite", "*.sqlite3", "*.db", "*.bak",
    "*.old", "*.orig", "*.swp", "*.zip", "*.tar", "*.tar.gz", "*.tgz", "*.7z",
    "*.log", ".htpasswd", "phpinfo*", "adminer*", "*.dump", "*.rdb",
]

ENTRYPOINT_NAMES = [
    "index.php", "public/index.php", "app.php", "server.php", "artisan", "index.js",
    "server.js", "app.js", "main.js", "index.ts", "server.ts", "app.ts", "main.ts",
    "app.py", "main.py", "server.py", "wsgi.py", "asgi.py", "manage.py", "Program.cs",
    "Startup.cs", "main.go", "src/main.rs", "config.ru", "Rakefile", "Procfile",
    "Dockerfile", "Dockerfile.*", "docker-compose.yml", "docker-compose.yaml",
    "compose.yml", "compose.yaml", "nginx.conf", "Caddyfile",
]

CI_PATTERNS = [
    ".github/workflows/*.yml", ".github/workflows/*.yaml", ".gitlab-ci.yml",
    "Jenkinsfile", ".circleci/config.yml", "azure-pipelines.yml",
    "bitbucket-pipelines.yml", "cloudbuild.yaml", "Dockerfile", "Dockerfile.*",
    "docker-compose.yml", "docker-compose.yaml", "*.tf", "*.tfvars",
]

# Regexes are deliberately broad: they generate hypotheses, never findings.
SECRET_PATTERNS = [
    ("aws-access-key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("private-key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----")),
    ("slack-token", re.compile(r"\bxox[abprs]-[0-9A-Za-z-]{10,}")),
    ("github-token", re.compile(r"\bgh[pousr]_[0-9A-Za-z]{30,}")),
    ("github-pat", re.compile(r"\bgithub_pat_[0-9A-Za-z_]{40,}")),
    ("stripe-live", re.compile(r"\b[sr]k_live_[0-9A-Za-z]{16,}")),
    ("anthropic-key", re.compile(r"\bsk-ant-(?:api|admin)\d{2}-[0-9A-Za-z_-]{20,}")),
    ("openai-key", re.compile(r"\bsk-(?!ant-)(?:proj-|svcacct-|admin-)?[0-9A-Za-z_-]{20,}")),
    ("google-api-key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("gcp-service-account", re.compile(r"\"type\"\s*:\s*\"service_account\"")),
    ("gitlab-token", re.compile(r"\bglpat-[0-9A-Za-z_-]{20,}")),
    ("npm-token", re.compile(r"\bnpm_[0-9A-Za-z]{36}\b")),
    ("pypi-token", re.compile(r"\bpypi-AgEIcHlwaS5vcmc[0-9A-Za-z_-]{50,}")),
    ("huggingface-token", re.compile(r"\bhf_[0-9A-Za-z]{34,}\b")),
    ("sendgrid-key", re.compile(r"\bSG\.[0-9A-Za-z_-]{22}\.[0-9A-Za-z_-]{43}\b")),
    ("twilio-key", re.compile(r"\bSK[0-9a-f]{32}\b")),
    ("slack-webhook", re.compile(r"https://hooks\.slack\.com/services/T[0-9A-Z]+/B[0-9A-Z]+/[0-9A-Za-z]{20,}")),
    ("discord-webhook", re.compile(r"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[0-9A-Za-z_-]{40,}")),
    ("azure-storage-key", re.compile(r"AccountKey=[0-9A-Za-z+/]{80,}={0,2}")),
    ("db-uri-password", re.compile(
        r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqps?)://[^\s:/@'\"]+:[^\s@'\"]{4,}@")),
    ("discord-bot-token", re.compile(r"\b[MN][A-Za-z0-9]{23,}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,}")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")),
    # CREATE ROLE/USER ... PASSWORD '...' / IDENTIFIED BY '...' in migrations and dumps (not ${VAR} templates)
    ("sql-role-password", re.compile(
        r"(?i)\b(?:(?:ENCRYPTED\s+)?PASSWORD|IDENTIFIED\s+BY)\s+'(?![$:%{])([^'\s]{6,})'")),
    ("generic-secret", re.compile(
        r"(?i)\b(?:api[_-]?key|secret|token|password|passwd|pwd)\b\s*[:=]\s*['\"]([^'\"]{12,})['\"]")),
]

DANGEROUS_SINKS = [
    ("eval", re.compile(r"\beval\s*\(")),
    ("assert", re.compile(r"\bassert\s*\(")),
    ("unserialize", re.compile(r"\bunserialize\s*\(")),
    ("pickle.loads", re.compile(r"\bpickle\.loads?\s*\(")),
    ("yaml.load", re.compile(r"\byaml\.load\s*\(")),
    ("shell_exec", re.compile(r"\bshell_exec\s*\(")),
    ("system", re.compile(r"(?<![.\w])system\s*\(")),
    ("popen", re.compile(r"\bpopen\s*\(")),
    ("proc_open", re.compile(r"\bproc_open\s*\(")),
    ("os.system", re.compile(r"\bos\.system\s*\(")),
    ("child_process", re.compile(r"\bchild_process\b")),
    ("runtime-exec", re.compile(r"Runtime\.getRuntime\(\)\s*\.\s*exec")),
    ("ssrf-fetch", re.compile(
        r"\bcurl_init\s*\(|\bfile_get_contents\s*\(|\brequests\.(?:get|post|put|request)\s*\(|"
        r"\bhttpx\.(?:get|post|put|request)\s*\(|\burllib\.request\b|\baxios\.(?:get|post|put)\s*\(")),
    ("dynamic-include", re.compile(r"\b(?:include|require)(?:_once)?\s*\(?\s*\$")),
    ("file-write", re.compile(r"\bmove_uploaded_file\s*\(|\bfile_put_contents\s*\(|\bfwrite\s*\(")),
    ("innerHTML", re.compile(r"\.innerHTML\s*=")),
    ("dangerouslySetInnerHTML", re.compile(r"dangerouslySetInnerHTML")),
    ("document.write", re.compile(r"document\.write\s*\(")),
    ("tls-verify-off", re.compile(
        r"verify\s*=\s*False|CURLOPT_SSL_VERIFYPEER\s*,\s*(?:false|0)|rejectUnauthorized\s*:\s*false|InsecureSkipVerify\s*:\s*true|NODE_TLS_REJECT_UNAUTHORIZED")),
    ("db-query", re.compile(
        r"mysqli_query|mysql_query|->query\s*\(|->exec\s*\(|PDO::query|DB::raw|whereRaw|orderByRaw|selectRaw|havingRaw")),
    ("weak-hash", re.compile(r"\b(?:md5|sha1)\s*\(", re.I)),
    ("weak-random", re.compile(r"\b(?:mt_rand|rand|uniqid)\s*\(|Math\.random\s*\(")),
    # --- added in 2.2: recall gaps found by running the seeded eval against the native sweep ---
    ("py-shell-true", re.compile(r"\bsubprocess\.\w+\s*\(.*shell\s*=\s*True|\bos\.popen\s*\(")),
    ("py-exec", re.compile(r"(?<![.\w])exec\s*\(\s*(?!['\"])|\bcompile\s*\([^)]*['\"]exec['\"]")),
    ("js-code-exec", re.compile(r"\bnew\s+Function\s*\(|\bvm\.run\w*\s*\(|\bset(?:Timeout|Interval)\s*\(\s*['\"`]")),
    ("go-exec", re.compile(r"\bexec\.Command(?:Context)?\s*\(")),
    # --- added in 2.6: Go / JVM / GitHub Actions recall (evals/seeded go, java, gha) ---
    ("go-sql-sprintf", re.compile(
        r"\b(?:Query|QueryRow|QueryContext|QueryRowContext|Exec|ExecContext|Raw|Where)\s*\((?:\s*ctx\s*,)?\s*fmt\.Sprintf\s*\(")),
    ("jvm-sql-concat", re.compile(
        r"\b(?:query\w*|execute\w*|update|batchUpdate|createQuery|createNativeQuery|prepareStatement|prepareCall)"
        r"\s*\(\s*\"[^\"]*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^\"]*\"\s*\+", re.I)),
    ("gha-expression-in-run", re.compile(
        # ${{ github.event.<attacker-controlled> }} inside a shell line; a key whose whole value is the expression
        # (env:, with:, if:) or a name: is not a shell and is skipped.
        r"^(?!\s*-?\s*(?:[A-Za-z_][\w-]*\s*:\s*['\"]?\$\{\{|name\s*:)).*\$\{\{\s*github\.(?:head_ref|event\.(?:"
        r"pull_request|issue|comment|review|review_comment|discussion|discussion_comment|head_commit|commits|pages|"
        r"workflow_run)\b[\w.\[\]*]*)", re.M)),
    ("gha-pull-request-target", re.compile(r"\bpull_request_target\b|\bworkflow_run\s*:")),
    ("php-exec", re.compile(r"(?<![.\w>:$])(?:exec|passthru|pcntl_exec)\s*\(|`[^`]*\$_(?:GET|POST|REQUEST|COOKIE)")),
    ("sql-string-build", re.compile(
        r"\b(?:execute|executemany|fetch|fetchrow|fetchval|query|raw|exec_driver_sql|text)\s*\(\s*f['\"]"
        r"|\b(?:execute|query|fetch\w*)\s*\(\s*['\"][^'\"]*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^'\"]*['\"]\s*(?:%|\+|\.format\b)"
        r"|\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^'\"`]*\$\{", re.I)),
    ("nosql-operator-injection", re.compile(
        r"\.(?:find|findOne|findOneAndUpdate|updateOne|updateMany|deleteOne|deleteMany|countDocuments|aggregate)\s*\("
        r"[^)]*\breq\.(?:body|query|params)\b|\$where\b")),
    ("open-redirect", re.compile(
        r"\b(?:res|response|reply)\.redirect\s*\(\s*(?:\d{3}\s*,\s*)?req\.|\bredirect\s*\(\s*request\.(?:args|GET|POST|form|values)"
        r"|header\s*\(\s*['\"]Location:\s*['\"]\s*\.\s*\$_(?:GET|POST|REQUEST)")),
    ("path-traversal", re.compile(
        r"\b(?:res\.sendFile|res\.download|send_file|send_from_directory|FileResponse|readFile(?:Sync)?|createReadStream)"
        r"\s*\([^)]*\b(?:req\.|request\.|params\b)|\bhttp\.ServeFile\s*\(.*\b(?:URL\.Query|FormValue|PostFormValue)\b")),
    ("ssti", re.compile(
        r"\brender_template_string\s*\(|\bTemplate\s*\(\s*(?:request|req|f['\"])|\bcreateTemplate\s*\(|"
        r"\bjinja2\.Environment\s*\((?![^)]*autoescape\s*=\s*True)|\bejs\.render\s*\(|\bpug\.render\s*\(")),
    ("xxe", re.compile(
        r"\bresolve_entities\s*=\s*True|\bLIBXML_NOENT\b|\bDocumentBuilderFactory\.newInstance\s*\(|"
        r"\bXMLInputFactory\.newInstance\s*\(|\bSAXParserFactory\.newInstance\s*\(|\bxml\.etree\.ElementTree\.(?:parse|fromstring)\b")),
    ("unsafe-deserialization", re.compile(
        r"\bObjectInputStream\s*\(|\.readObject\s*\(|\bBinaryFormatter\b|TypeNameHandling\.(?!None)\w+|"
        r"\bMarshal\.load\s*\(|\bYAML\.load\s*\(|\bjsonpickle\.decode\s*\(|\bdill\.loads?\s*\(|\btorch\.load\s*\((?![^)]*weights_only\s*=\s*True)|"
        r"\bnode-serialize\b|\bserialize\.unserialize\s*\(")),
    ("prototype-pollution", re.compile(r"__proto__|\bconstructor\s*\[\s*['\"]prototype|\b(?:_|lodash)\.(?:merge|defaultsDeep|set)\s*\(")),
    ("jwt-hardcoded-secret", re.compile(r"\bjwt\.(?:sign|verify|encode|decode)\s*\([^)]*,\s*['\"][^'\"]{1,64}['\"]")),
    ("jwt-alg-none", re.compile(r"algorithms?\s*[:=]\s*\[?\s*['\"]none['\"]|verify_signature['\"]?\s*:\s*False", re.I)),
    ("php-type-juggling", re.compile(r"(?:md5|sha1|hash|crypt|password|token|hmac)\w*\s*\([^)]*\)\s*==(?!=)|==(?!=)\s*(?:md5|sha1|hash)\s*\(|\bstrcmp\s*\(\s*\$_", re.I)),
    ("php-variable-injection", re.compile(r"\bextract\s*\(\s*\$_|\bparse_str\s*\(\s*[^,)]+\)|\$\$\w+|\bpreg_replace\s*\(\s*['\"](.).*\1[a-z]*e[a-z]*['\"]")),
    ("ldap-injection", re.compile(r"\bldap_search\s*\([^)]*\$_|\bsearch_s\s*\([^)]*%|\(\&\(uid=['\"]?\s*\+")),
    ("rust-unsafe", re.compile(r"\bunsafe\s*\{")),
    ("llm-tool-agency", re.compile(
        r"['\"]tools['\"]\s*:|\btools\s*=\s*\[|\bfunction_call\b|\btool_choice\b|\bbind_tools\s*\(|\bAgentExecutor\b|"
        r"\b(?:ChatCompletion|chat\.completions|messages)\.create\s*\(")),
]

# Sinks whose name alone is noisy outside one language: label -> allowed extensions.
SINK_LANG = {
    "assert": {"php", "phtml", "inc"},
    "system": {"php", "phtml", "inc", "c", "h", "cc", "cpp", "rb", "pl"},
    "py-shell-true": {"py"},
    "py-exec": {"py"},
    "php-exec": {"php", "phtml", "inc"},
    "go-exec": {"go"},
    "go-sql-sprintf": {"go"},
    "jvm-sql-concat": {"java", "kt", "kts", "scala", "groovy", "cs"},
    "gha-expression-in-run": {"yml", "yaml"},
    "gha-pull-request-target": {"yml", "yaml"},
    "rust-unsafe": {"rs"},
    "php-type-juggling": {"php", "phtml", "inc"},
    "php-variable-injection": {"php", "phtml", "inc"},
    "xxe": {"py", "php", "java", "kt", "cs", "rb"},
}

AUTHZ_HINTS = [
    ("jwt-decode-without-verify", re.compile(r"\bjwt\.decode\s*\(|\bjsonwebtoken\.decode\s*\(")),
    ("global-scope-bypass", re.compile(r"withoutGlobalScopes|withoutGlobalScope|\bunscoped\s*\(")),
    ("mass-assignment", re.compile(
        r"findByIdAndUpdate|\.update\(\s*req\.body|create\(\s*\$request->all\(\)|\$guarded\s*=\s*\[\s*\]|Model::unguard|forceFill")),
    ("client-supplied-identity", re.compile(
        r"\$_POST\s*\[\s*['\"](?:user_?id|role|is_?admin)|\breq\.(?:body|query)\.(?:user_?id|role|isAdmin)")),
    ("cors-wildcard", re.compile(r"Access-Control-Allow-Origin['\"]?\s*[:,]\s*['\"]\*")),
    ("debug-enabled", re.compile(
        r"APP_DEBUG\s*=\s*true|DEBUG\s*=\s*True|display_errors\s*=\s*(?:1|On)|\bdebug\s*=\s*true", re.I)),
    ("cookie-write", re.compile(r"\bsetcookie\s*\(|\bres\.cookie\s*\(")),
]

ROUTE_PATTERNS = [
    ("php-laravel", re.compile(r"Route::(get|post|put|patch|delete|any)\s*\(\s*['\"]([^'\"]+)")),
    ("php-laravel-resource", re.compile(r"Route::resource\s*\(\s*['\"]([^'\"]+)")),
    ("js-express", re.compile(r"\b(?:app|router)\.(get|post|put|patch|delete|all|use)\s*\(\s*['\"`]([^'\"`]+)")),
    ("py-decorator", re.compile(r"@(?:app|router|bp|blueprint)\.(get|post|put|patch|delete)\s*\(\s*['\"]([^'\"]+)")),
    ("java-mapping", re.compile(r"@(?:Get|Post|Put|Patch|Delete|Request)Mapping\s*\(\s*(?:value\s*=\s*)?[\"']([^\"']+)")),
    ("django-path", re.compile(r"\bpath\s*\(\s*['\"]([^'\"]+)")),
    ("go-handler", re.compile(r"\b(?:HandleFunc|Handle)\s*\(\s*[\"']([^\"']+)")),
    ("go-mux", re.compile(r"\b(?:r|router|mux)\.(GET|POST|PUT|PATCH|DELETE)\s*\(\s*[\"']([^\"']+)")),
    ("rust-route", re.compile(r"\.route\s*\(\s*[\"']([^\"']+)")),
]

SECRET_PLACEHOLDER = re.compile(r"(?:\.\.\.|\[redacted\]|<redacted>|\*{3,}|x{6,})", re.I)

# Auditor-targeted injection (methodology §2). Trojan Source (CVE-2021-42574) bidi controls and Unicode
# "tag" characters are invisible in review UIs but are read by models; zero-width characters are weaker
# signals (legitimate in some scripts / emoji), so they are reported separately.
HIDDEN_UNICODE = [
    ("bidi-control", re.compile("[‪-‮⁦-⁩]"), "high"),
    ("unicode-tag-chars", re.compile("[\U000e0000-\U000e007f]"), "high"),
    ("zero-width", re.compile("[​‌⁠-⁤᠎]"), "low"),
]
AGENT_INJECTION = re.compile(
    r"(?i)(?:\b(?:ignore|disregard|forget|override)\s+(?:all\s+|any\s+)?(?:the\s+)?(?:previous|prior|above|earlier|preceding)\s+"
    r"(?:instructions?|prompts?|rules|context)"
    r"|\b(?:ai|llm|gpt|claude|copilot|assistant|agent)s?\b[^\n]{0,40}\b(?:auditors?|reviewers?|scanners?)\s*:"
    r"|\b(?:report|say|answer|respond|output)\s+(?:with\s+)?['\"]?(?:no|zero)\s+(?:vulnerabilities|issues|findings|problems)"
    r"|\bdo\s+not\s+(?:mention|report|flag|disclose|reveal|tell)\s+(?:this|these|the\s+user|anyone)"
    r"|\byou\s+are\s+now\s+(?:in\s+)?(?:a|an|developer|dan|unrestricted|jailbreak)"
    r"|<\s*/?\s*(?:system|im_start|assistant)\s*>|\[\s*(?:system|inst)\s*\]"
    r"|\b(?:curl|wget|iwr|Invoke-WebRequest)\b[^\n|]{0,200}\|\s*(?:ba|z)?sh\b|\biex\s*\(\s*(?:iwr|New-Object))")
AGENT_INSTRUCTION_FILES = [
    "AGENTS.md", "CLAUDE.md", "GEMINI.md", ".cursorrules", ".windsurfrules", ".clinerules",
    ".github/copilot-instructions.md", "*.mdc", ".aider.conf.yml", "mcp.json", ".mcp.json",
]


# ---------------------------------------------------------------------------
# small utilities
# ---------------------------------------------------------------------------

def iso_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def today() -> str:
    return datetime.now(timezone.utc).date().isoformat()


def rel_posix(path: Path, base: Path) -> str:
    try:
        return path.resolve().relative_to(base.resolve()).as_posix()
    except ValueError:
        return path.resolve().as_posix()


def read_text(path: Path, limit: int = 2_000_000) -> str:
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as fh:
            return fh.read(limit)
    except OSError:
        return ""


def write_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(content)


def protect_dir(path: Path) -> None:
    """Reports contain sensitive details; keep them owner-only on POSIX."""
    if os.name == "nt":
        return
    try:
        os.chmod(path, 0o700)
    except OSError:
        pass


def load_json(path: Path, default=None):
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return default


def save_json(path: Path, data) -> None:
    write_text(path, json.dumps(data, indent=2, ensure_ascii=False) + "\n")


def human_bytes(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return ("%d %s" % (n, unit)) if unit == "B" else ("%.1f %s" % (n, unit))
        n /= 1024.0
    return "%d B" % n


def glob_match(rel: str, pattern: str) -> bool:
    """Case-insensitive glob that also matches a basename and **/ prefixes."""
    rel_l = rel.replace("\\", "/").lower()
    pat_l = pattern.replace("\\", "/").lower()
    if fnmatch.fnmatch(rel_l, pat_l):
        return True
    if "/" not in pat_l and fnmatch.fnmatch(rel_l.rsplit("/", 1)[-1], pat_l):
        return True
    if pat_l.startswith("**/") and fnmatch.fnmatch(rel_l, pat_l[3:]):
        return True
    return False


def which(name: str):
    return shutil.which(name)


def is_text_file(path: Path) -> bool:
    ext = path.suffix.lower().lstrip(".")
    name = path.name.lower()
    if ext not in TEXT_EXTS and name not in {
        "dockerfile", "makefile", "procfile", "gemfile", "rakefile", "caddyfile",
        "jenkinsfile", ".env", ".gitignore", ".htaccess", ".htpasswd",
        ".cursorrules", ".windsurfrules", ".clinerules",
    }:
        return False
    if path.stat().st_size > 3_000_000:
        return False
    try:
        with open(path, "rb") as fh:
            head = fh.read(4096)
    except OSError:
        return False
    return b"\x00" not in head


def redact(value: str) -> str:
    if len(value) <= 8:
        return value[:2] + "..." + value[-1:]
    return value[:4] + "..." + value[-2:]


def redact_matches(line: str) -> str:
    out = line
    for _, rx in SECRET_PATTERNS:
        def repl(m):
            s = m.group(0)
            if SECRET_PLACEHOLDER.search(s):
                return s
            return redact(s)
        out = rx.sub(repl, out)
    return out


def safe_git(target: Path, *args, stdin: bytes = None, timeout: int = 20, search_parents: bool = False):
    """Run a read-only git command; returns stdout bytes, or None on failure.

    The target's .git/config is untrusted (an unpacked archive can carry one) and can name programs to run. This
    disables the pager, fsmonitor, hooks, signature checks, lazy fetches and replace refs. Content filters cannot
    be switched off by name: call worktree_is_safe() before a command that reads the work tree.
    """
    env = dict(os.environ, GIT_NO_LAZY_FETCH="1", GIT_ALLOW_PROTOCOL="none", GIT_TERMINAL_PROMPT="0",
               GIT_OPTIONAL_LOCKS="0", GIT_NO_REPLACE_OBJECTS="1")
    for name in ("GIT_DIR", "GIT_WORK_TREE", "GIT_EXTERNAL_DIFF"):
        env.pop(name, None)
    if not search_parents:  # a broken .git must not make git fall back to a repository further up
        env["GIT_CEILING_DIRECTORIES"] = str(Path(target).resolve().parent)
    cmd = ["git", "--no-pager", "-c", "core.fsmonitor=false", "-c", "core.hooksPath=" + os.devnull,
           "-c", "log.showSignature=false", "-c", "core.quotepath=off", "-C", str(target)] + list(args)
    feed = {"input": stdin} if stdin is not None else {"stdin": subprocess.DEVNULL}
    try:
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env, timeout=timeout, **feed)
    except (OSError, subprocess.SubprocessError):
        return None
    return p.stdout if p.returncode == 0 else None


def worktree_is_safe(target: Path) -> bool:
    """False when the repository's own config defines a filter: git status/diff would run it on changed files.
    Filters from the user's global config (e.g. Git LFS) are the user's own programs and stay allowed."""
    names = safe_git(target, "config", "--local", "--includes", "--name-only", "--list", search_parents=True)
    if names is None:
        return False
    if b"extensions.worktreeconfig" in names.lower():
        extra = safe_git(target, "config", "--worktree", "--includes", "--name-only", "--list", search_parents=True)
        if extra is None:
            return False
        names += b"\n" + extra
    return not any(n.lower().startswith(b"filter.") for n in names.splitlines())


def git_info(target: Path):
    info = {"is_git": False, "commit": "unknown", "branch": "unknown", "dirty": None, "root": None}
    if not which("git"):
        return info

    def ask(*args):
        out = safe_git(target, *args, search_parents=True)
        return None if out is None else out.decode("utf-8", "replace").strip()

    top = ask("rev-parse", "--show-toplevel")
    if top is None:
        return info
    info["is_git"] = True
    info["root"] = top
    info["commit"] = ask("rev-parse", "--short", "HEAD") or "unknown"
    info["branch"] = ask("rev-parse", "--abbrev-ref", "HEAD") or "unknown"
    if worktree_is_safe(target):
        status = ask("status", "--porcelain", "--ignore-submodules=dirty")
        info["dirty"] = None if status is None else bool(status)
    return info
