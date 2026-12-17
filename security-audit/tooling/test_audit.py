#!/usr/bin/env python3
"""Tests for audit.py (stdlib unittest; run with any Python 3.8+).

Usage: python3 security-audit/tooling/test_audit.py [-v]

They build a tiny Laravel-shaped project in a temporary directory, then exercise the same CLI an agent uses:
modules -> init -> new-finding -> validate -> render -> status -> scan -> diff. No network, no external tools.
"""
import json
import os
import shutil
import stat
import subprocess
import sys
import unittest
import uuid
from pathlib import Path

sys.dont_write_bytecode = True

HERE = Path(__file__).resolve().parent
AUDIT = HERE / "audit.py"


def write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)


class AuditCliTest(unittest.TestCase):
    def setUp(self):
        # Use the workspace, not the OS temp dir: Windows sandboxes block writes there.
        # Plain mkdir (not tempfile.mkdtemp) keeps the inherited ACL writable under the sandbox.
        self.root = HERE / ("audit-test-" + uuid.uuid4().hex)
        self.root.mkdir()
        self.proj = self.root / "shop"
        write(self.proj / "composer.json", json.dumps({
            "require": {"php": "^8.2", "laravel/framework": "^11.0"},
            "autoload": {"psr-4": {"App\\": "app/"}},
        }, indent=2))
        write(self.proj / "artisan", "#!/usr/bin/env php\n<?php\n")
        write(self.proj / "public" / "index.php", "<?php\nrequire __DIR__.'/../vendor/autoload.php';\n")
        write(self.proj / "routes" / "web.php",
              "<?php\nuse Illuminate\\Support\\Facades\\Route;\nRoute::get('/users/{id}', [UserController::class, 'show']);\n")
        write(self.proj / "app" / "Http" / "Controllers" / "UserController.php", """<?php
class UserController {
    public function show($request) {
        $id = $_GET['id'];
        $db->query("SELECT * FROM users WHERE id = $id");
    }
}
""")
        write(self.proj / ".env", "APP_NAME=shop\nAPP_KEY=base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nDB_PASSWORD=not-a-real-password\n")
        write(self.proj / "Dockerfile", "FROM php:8.2-apache\n")
        write(self.proj / ".github" / "workflows" / "ci.yml", "name: ci\non: [push]\njobs: {}\n")
        write(self.proj / "config" / "keys.php", "<?php\n$key = 'AKIAABCDEFGHIJKLMNOP';\n")

    def tearDown(self):
        # git objects are read-only on Windows; clear that before deleting the sandbox.
        try:
            for p in self.root.rglob("*"):
                try:
                    os.chmod(p, stat.S_IWRITE)
                except OSError:
                    pass
        except OSError:
            pass
        shutil.rmtree(self.root, ignore_errors=True)

    def run_cli(self, *args, expect=0, cwd=None):
        env = dict(os.environ)
        env["PYTHONIOENCODING"] = "utf-8"
        p = subprocess.run([sys.executable, str(AUDIT)] + [str(a) for a in args],
                           cwd=str(cwd or self.proj), capture_output=True, text=True, env=env, timeout=120,
                           stdin=subprocess.DEVNULL)
        if expect is not None:
            self.assertEqual(p.returncode, expect, "command failed: %s\nstdout:\n%s\nstderr:\n%s" %
                             (" ".join(str(a) for a in args), p.stdout, p.stderr))
        return p

    def init(self):
        return self.run_cli("init", ".", "--mode", "standard")

    def add_finding(self, *extra):
        args = ["new-finding", ".", "--title", "SQL injection in user lookup", "--priority", "P1",
                "--status", "Probable", "--cwe", "CWE-89", "--owasp", "A05",
                "--file", "app/Http/Controllers/UserController.php", "--line", "5",
                "--trace", "UserController.php:4 - $_GET[id] enters",
                "--trace", "UserController.php:5 - interpolated into the query",
                "--refutation", "checked casts, middleware and prepared statements; none apply",
                "--impact", "an attacker can read or modify any user row",
                "--fix", "use a bound parameter"]
        args += list(extra)
        return self.run_cli(*args)

    def load_findings(self):
        return json.loads((self.proj / "security-audit-report" / "findings.json").read_text(encoding="utf-8"))

    def test_modules_detects_stack_and_loads_only_needed_modules(self):
        p = self.run_cli("modules", ".", "--json")
        data = json.loads(p.stdout)
        paths = {m["path"] for m in data["modules"]}
        self.assertIn("languages/php.md", paths)
        self.assertIn("frameworks/laravel.md", paths)
        self.assertIn("07-injection-and-input.md", paths)
        self.assertIn("09-supply-chain-cicd.md", paths)
        self.assertIn("10-infra-server-cloud.md", paths)
        self.assertIn("05-api-security.md", paths)
        self.assertNotIn("languages/ruby-rails.md", paths)
        for m in data["modules"]:
            self.assertTrue(Path(m["abs"]).is_file(), m["abs"])

    def test_init_is_idempotent_and_preserves_findings(self):
        self.init()
        report = self.proj / "security-audit-report"
        for name in ["findings.json", "inventory.json", "inventory.md", "coverage.md", "REPORT.md",
                     "threat-model.md", ".audit-state.json", "raw", "findings"]:
            self.assertTrue((report / name).exists(), name)
        self.add_finding()
        self.init()  # must not delete the recorded work
        self.assertEqual(len(self.load_findings()["findings"]), 1)

    def test_init_refuses_to_overwrite_invalid_findings_json(self):
        report = self.proj / "security-audit-report"
        report.mkdir()
        bad = report / "findings.json"
        bad.write_text("{ not json", encoding="utf-8")
        p = self.run_cli("init", ".", expect=1)
        self.assertIn("not valid JSON", p.stderr)
        self.assertEqual(bad.read_text(encoding="utf-8"), "{ not json")

    def test_new_finding_ids_and_rendered_markdown(self):
        self.init()
        self.add_finding()
        p = self.run_cli("new-finding", ".", "--title", "Open redirect", "--priority", "P2",
                         "--cwe", "CWE-601", "--file", "routes/web.php", "--line", "2",
                         "--trace", "routes/web.php:2 - next parameter", "--impact", "phishing",
                         "--fix", "allowlist the target")
        self.assertIn("F-002", p.stdout)
        data = self.load_findings()
        self.assertEqual([f["id"] for f in data["findings"]], ["F-001", "F-002"])
        md = (self.proj / "security-audit-report" / "findings" / "F-001.md").read_text(encoding="utf-8")
        self.assertIn("Source → sink trace", md)
        self.assertIn("UserController.php:5", md)

    def test_validate_passes_good_finding_and_render_updates_report(self):
        self.init()
        self.add_finding()
        p = self.run_cli("validate", ".")
        self.assertIn("PASS", p.stdout)
        self.run_cli("render", ".")
        report = (self.proj / "security-audit-report" / "REPORT.md").read_text(encoding="utf-8")
        self.assertIn("SQL injection in user lookup", report)
        self.assertIn("F-001", report)
        # after render, the staleness warning must be gone
        p = self.run_cli("validate", ".", "--json")
        data = json.loads(p.stdout)
        self.assertFalse(any("older than findings.json" in w for w in data["warnings"]))

    def test_validate_rejects_bad_line_and_missing_trace(self):
        self.init()
        self.add_finding()
        fp = self.proj / "security-audit-report" / "findings.json"
        data = self.load_findings()
        data["findings"][0]["locations"][0]["line"] = 999
        fp.write_text(json.dumps(data), encoding="utf-8")
        p = self.run_cli("validate", ".", expect=1)
        self.assertIn("out of range", p.stdout)
        data = self.load_findings()
        data["findings"][0]["locations"][0]["line"] = 5
        del data["findings"][0]["trace"]
        fp.write_text(json.dumps(data), encoding="utf-8")
        p = self.run_cli("validate", ".", expect=1)
        self.assertIn("trace", p.stdout)

    def test_validate_rejects_non_object_findings_file(self):
        report = self.proj / "security-audit-report"
        report.mkdir()
        (report / "findings.json").write_text("[]", encoding="utf-8")
        p = self.run_cli("validate", ".", expect=1)
        self.assertIn("top level", p.stdout)

    def test_validate_rejects_unredacted_secret_and_traversal(self):
        self.init()
        self.add_finding("--poc", "curl -H 'Authorization: AKIAABCDEFGHIJKLMNOP'")
        p = self.run_cli("validate", ".", expect=1)
        self.assertIn("unredacted", p.stdout)
        data = self.load_findings()
        data["findings"][0]["poc"] = "static analysis only"
        data["findings"][0]["locations"][0]["file"] = "../outside.php"
        (self.proj / "security-audit-report" / "findings.json").write_text(json.dumps(data), encoding="utf-8")
        p = self.run_cli("validate", ".", expect=1)
        self.assertIn("outside the target", p.stdout)

    def test_validate_rejects_duplicate_ids(self):
        self.init()
        self.add_finding()
        data = self.load_findings()
        data["findings"].append(dict(data["findings"][0]))
        (self.proj / "security-audit-report" / "findings.json").write_text(json.dumps(data), encoding="utf-8")
        p = self.run_cli("validate", ".", expect=1)
        self.assertIn("duplicate finding id", p.stdout)

    def test_native_scan_redacts_secrets_and_writes_ledger(self):
        self.init()
        self.run_cli("scan", ".", "--native-only", "--offline")
        raw = self.proj / "security-audit-report" / "raw"
        for name in ["_tools.tsv", "_scan.json", "grep-secret-patterns.txt", "grep-dangerous-sinks.txt", "inventory.txt"]:
            self.assertTrue((raw / name).exists(), name)
        secrets = (raw / "grep-secret-patterns.txt").read_text(encoding="utf-8")
        self.assertNotIn("AKIAABCDEFGHIJKLMNOP", secrets)
        self.assertIn("AKIA...OP", secrets)
        scan = json.loads((raw / "_scan.json").read_text(encoding="utf-8"))
        self.assertGreater(scan["files"], 0)

    def test_scan_updates_coverage_tool_table(self):
        self.init()
        self.run_cli("scan", ".", "--native-only", "--offline", "--update-coverage")
        coverage = (self.proj / "security-audit-report" / "coverage.md").read_text(encoding="utf-8")
        self.assertIn("native-grep", coverage)

    def test_playbook_hints_are_deterministic_and_track_done_commands(self):
        self.init()
        plan = json.loads(self.run_cli("scan", ".", "--plan", "--json").stdout)
        ids = [h["id"] for h in plan["playbook"]]
        for expected in ("containers", "ci-cd", "secret-files"):
            self.assertIn(expected, ids)
        self.assertNotIn("dependencies", ids)  # composer.json without a lockfile
        self.assertNotIn("file-uploads", ids)  # no upload code in the fixture
        containers = next(h for h in plan["playbook"] if h["id"] == "containers")
        self.assertEqual(containers["evidence"], ["Dockerfile"])
        self.assertTrue(all(t["consent"] for t in containers["tools"]))
        again = json.loads(self.run_cli("scan", ".", "--plan", "--json").stdout)["playbook"]
        self.assertEqual(again, plan["playbook"])
        write(self.proj / "composer.lock", json.dumps({"packages": [{"name": "monolog/monolog", "version": "2.0.0"}]}))
        hints = {h["id"]: h for h in json.loads(self.run_cli("status", ".", "--json").stdout)["playbook"]}
        cmds = hints["dependencies"]["commands"]
        self.assertEqual([(c["consent"], c["done"]) for c in cmds], [(False, False), (True, False)])
        self.run_cli("deps", ".")
        hints = {h["id"]: h for h in json.loads(self.run_cli("status", ".", "--json").stdout)["playbook"]}
        self.assertEqual([c["done"] for c in hints["dependencies"]["commands"]], [True, False])

    def start_http(self, headers):
        import http.server
        import threading
        hits = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                hits.append(dict(self.headers))
                self.send_response(200)
                for k, v in headers(self.headers):
                    self.send_header(k, v)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"ok")

            def log_message(self, *a):
                pass

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        return "http://127.0.0.1:%d/app" % srv.server_address[1], hits

    def test_probe_needs_authorisation_and_a_safe_url(self):
        url, hits = self.start_http(lambda h: [])
        p = self.run_cli("probe", ".", "--authorized-url", url, expect=2)
        self.assertIn("--yes", p.stderr)
        self.assertEqual(hits, [])  # nothing was sent
        self.assertFalse((self.proj / "security-audit-report" / "raw" / "_probe_consent.json").exists())
        for bad in ("ftp://127.0.0.1/", "http://user:pw@127.0.0.1/", "http:///nohost", "file:///etc/passwd",
                    "https://127.0.0.1/#frag", "http://127.0.0.1/\r\nX-Test: 1"):
            self.run_cli("probe", ".", "--authorized-url", bad, "--yes", expect=2)
        self.assertEqual(hits, [])
        # an unreachable target yields "untested", never a pass/fail about headers or TLS
        import socket
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            closed = s.getsockname()[1]
        for scheme in ("http", "https"):
            self.run_cli("probe", ".", "--authorized-url", "%s://127.0.0.1:%d/" % (scheme, closed), "--yes",
                         "--timeout", "3")
            rec = json.loads((self.proj / "security-audit-report" / "probe.json").read_text(encoding="utf-8"))
            self.assertEqual({c["result"] for c in rec["checks"]}, {"untested"}, rec["checks"])

    def test_probe_reports_header_candidates_without_storing_cookie_values(self):
        def headers(req):
            return [("Set-Cookie", "sid=supersecretvalue123; Path=/"),
                    ("Set-Cookie", "csrf=tok999; Path=/; SameSite=Lax; HttpOnly"),
                    ("Access-Control-Allow-Origin", req.get("Origin", "")),
                    ("Access-Control-Allow-Credentials", "true"),
                    ("Server", "nginx/1.18.0"), ("X-Content-Type-Options", "nosniff")]
        url, hits = self.start_http(headers)
        p = self.run_cli("probe", ".", "--authorized-url", url, "--yes", "--authorized-by", "owner (chat)",
                         "--window", "today", "--json")
        rec_stdout = json.loads(p.stdout)
        self.assertEqual(rec_stdout["requests"], 1)
        self.assertEqual(len(hits), 1)  # exactly one GET for an http:// URL
        self.assertIn("read-only", hits[0].get("User-Agent", ""))
        report = self.proj / "security-audit-report"
        rec = json.loads((report / "probe.json").read_text(encoding="utf-8"))
        res = {c["id"]: c for c in rec["checks"]}
        self.assertEqual(res["csp"]["result"], "fail")
        self.assertEqual((res["cors"]["result"], res["cors"]["cwe"]), ("fail", "CWE-942"))
        self.assertIn("credentials", res["cors"]["detail"])
        self.assertEqual(res["version-disclosure"]["result"], "warn")
        self.assertEqual(res["hsts"]["result"], "n/a")
        self.assertEqual(res["nosniff"]["result"], "pass")
        self.assertEqual(res["cookie:sid"]["result"], "warn")  # no HttpOnly / SameSite (http, so Secure n/a)
        self.assertEqual(res["cookie:csrf"]["result"], "pass")
        self.assertEqual(rec["requests"], 1)
        consent = json.loads((report / "raw" / "_probe_consent.json").read_text(encoding="utf-8"))
        self.assertEqual(consent["authorized_by"], "owner (chat)")
        for f in (report / "probe.json", report / "probe.md"):
            text = f.read_text(encoding="utf-8")
            self.assertNotIn("supersecretvalue123", text)
            self.assertNotIn("tok999", text)
        self.assertIn("candidates", (report / "probe.md").read_text(encoding="utf-8"))

    def test_probe_analysis_of_tls_and_strong_headers(self):
        sys.path.insert(0, str(HERE))
        try:
            import audit
        finally:
            sys.path.pop(0)
        tls = {"checked": True, "verified": False, "verify_error": "self-signed certificate",
               "version": "TLSv1.2", "legacy_accepted": "TLSv1"}
        http = {"status": 200, "headers": [
            ("Strict-Transport-Security", "max-age=63072000; includeSubDomains"),
            ("Content-Security-Policy", "default-src 'self'; script-src 'self' 'nonce-abc'; object-src 'none'; "
                                        "base-uri 'none'; frame-ancestors 'none'"),
            ("X-Content-Type-Options", "nosniff"), ("Referrer-Policy", "no-referrer")],
            "cookies": [audit.parse_set_cookie("sid=x; Secure; HttpOnly; SameSite=Strict"),
                        audit.parse_set_cookie("pref=y; SameSite=None")]}
        res = {c["id"]: c for c in audit.analyse_probe("https", tls, http, {"status": 200, "location": ""})}
        self.assertEqual((res["tls-certificate"]["result"], res["tls-certificate"]["cwe"]), ("fail", "CWE-295"))
        self.assertEqual(res["tls-version"]["result"], "pass")
        self.assertEqual(res["tls-legacy"]["result"], "fail")
        self.assertEqual(res["http-redirect"]["result"], "fail")
        for ok in ("hsts", "csp", "framing", "nosniff", "cors", "cookie:sid"):
            self.assertEqual(res[ok]["result"], "pass", res[ok])
        self.assertEqual((res["cookie:pref"]["result"], res["cookie:pref"]["cwe"]), ("fail", "CWE-614"))
        weak = audit.analyse_probe("https", {"checked": True, "verified": True, "version": "TLSv1.3",
                                             "legacy_accepted": False}, {"status": 200, "headers": [
            ("Content-Security-Policy", "script-src * 'unsafe-inline' 'unsafe-eval'"),
            ("Strict-Transport-Security", "max-age=300")], "cookies": []},
            {"status": 301, "location": "https://example.test/"})
        res = {c["id"]: c for c in weak}
        self.assertEqual(res["csp"]["result"], "warn")
        self.assertIn("'unsafe-inline'", res["csp"]["detail"])
        self.assertEqual(res["hsts"]["result"], "warn")
        self.assertEqual(res["http-redirect"]["result"], "pass")
        self.assertEqual(res["tls-legacy"]["result"], "pass")

    def test_status_json_has_next_steps(self):
        self.run_cli("status", ".", "--json", expect=0)  # not initialised is still a valid answer
        self.init()
        p = self.run_cli("status", ".", "--json")
        data = json.loads(p.stdout)
        self.assertTrue(data["initialised"])
        self.assertIn("next", data)
        self.assertEqual(data["findings"], 0)

    def test_detect_write_creates_inventory(self):
        self.run_cli("detect", ".", "--write")
        report = self.proj / "security-audit-report"
        self.assertTrue((report / "inventory.json").exists())
        self.assertTrue((report / "inventory.md").exists())
        inv = json.loads((report / "inventory.json").read_text(encoding="utf-8"))
        self.assertTrue(any(x["id"] == "php" for x in inv["languages"]))
        self.assertTrue(any(x["id"] == "laravel" for x in inv["frameworks"]))
        self.assertTrue(inv["entrypoints"]["routes"])

    def test_pack_and_agent_dirs_are_never_audited(self):
        # An installed pack contains deliberately vulnerable eval files; .claude contains the skill itself.
        write(self.proj / "security-audit" / "00-methodology.md", "# installed pack\n")
        write(self.proj / "security-audit" / "evals" / "seeded" / "evil.php",
              "<?php $db->query(\"SELECT * FROM t WHERE id = \" . $_GET['id']);\n")
        write(self.proj / ".claude" / "skills" / "security-audit" / "SKILL.md",
              "LLM prompt injection notes that must not be treated as project code\n")
        self.init()
        self.run_cli("scan", ".", "--native-only", "--offline")
        raw = self.proj / "security-audit-report" / "raw"
        for name in ["grep-dangerous-sinks.txt", "grep-secret-patterns.txt"]:
            self.assertNotIn("evil.php", (raw / name).read_text(encoding="utf-8"))
        inv = json.loads((self.proj / "security-audit-report" / "inventory.json").read_text(encoding="utf-8"))
        self.assertFalse(any("security-audit/evals" in m["path"] for m in inv["modules"]))
        self.assertFalse(any(x["id"] == "llm" for x in inv["rules"]))

    def test_diff_scopes_to_changed_files(self):
        if not shutil.which("git"):
            self.skipTest("git not installed")
        for cmd in (["git", "init", "-q"], ["git", "config", "user.email", "audit@example.invalid"],
                    ["git", "config", "user.name", "Audit Test"], ["git", "add", "."], ["git", "commit", "-qm", "base"]):
            subprocess.run(cmd, cwd=str(self.proj), check=True, capture_output=True)
        self.init()
        with open(self.proj / "app" / "Http" / "Controllers" / "UserController.php", "a", encoding="utf-8") as fh:
            fh.write("\n// changed\n")
        p = self.run_cli("diff", ".", "--base", "HEAD", "--json")
        data = json.loads(p.stdout)
        self.assertIn("app/Http/Controllers/UserController.php", data["files"])
        self.assertTrue((self.proj / "security-audit-report" / "diff-scope.md").exists())

    def test_schema_example_is_valid(self):
        schema = json.loads((HERE.parent / "templates" / "findings.schema.json").read_text(encoding="utf-8"))
        example = json.loads((HERE.parent / "templates" / "findings.example.json").read_text(encoding="utf-8"))
        sys.path.insert(0, str(HERE))
        try:
            import audit
            self.assertEqual(audit.validate_schema(example, schema), [])
        finally:
            sys.path.pop(0)

    def test_tools_catalog_lists_cross_platform_auto_tools(self):
        p = self.run_cli("tools", "--json")
        data = json.loads(p.stdout)
        tools = data["tools"]
        self.assertGreaterEqual(len(tools), 50)
        ids = [t["id"] for t in tools]
        self.assertEqual(len(ids), len(set(ids)))
        for t in tools:
            self.assertTrue(set(t["platforms"]) <= {"windows", "linux", "macos"}, t["id"])
            self.assertIn("install", t)
        auto = {t["id"] for t in tools if t.get("auto")}
        self.assertIn("gitleaks", auto)
        self.assertIn("semgrep", auto)
        self.assertIn("osv-scanner", auto)
        self.assertIn("sqlfluff", auto)
        categories = {t["category"] for t in tools}
        self.assertIn("database", categories)
        self.assertIn("cache", categories)

    def test_database_detection_and_dispatch(self):
        write(self.proj / "migrations" / "001.sql",
              "CREATE TABLE users (id INTEGER, email TEXT, price FLOAT, password TEXT);\n"
              "ALTER TABLE users ADD COLUMN role TEXT NOT NULL;\n"
              "CREATE INDEX idx_users_email ON users(email);\n"
              "DROP TABLE old_table;\n")
        write(self.proj / "schema.prisma", "datasource db { provider = \"postgresql\" }\n")
        write(self.proj / "redis.conf", "bind 0.0.0.0\nprotected-mode no\n")
        write(self.proj / "app.py", "cur.execute(f\"SELECT * FROM users WHERE id = {id}\")\n")
        p = self.run_cli("modules", ".", "--json")
        data = json.loads(p.stdout)
        db_ids = {x["id"] for x in data["databases"]}
        self.assertIn("postgresql", db_ids)
        self.assertIn("redis-valkey", db_ids)
        paths = {m["path"] for m in data["modules"]}
        self.assertIn("16-databases.md", paths)
        self.assertIn("databases/postgresql.md", paths)
        self.assertIn("databases/redis-valkey.md", paths)

    def test_db_command_writes_candidates(self):
        write(self.proj / "migrations" / "001.sql",
              "CREATE TABLE users (id INTEGER, email TEXT, price FLOAT, password TEXT);\n"
              "ALTER TABLE users ADD COLUMN role TEXT NOT NULL;\n"
              "CREATE INDEX idx_users_email ON users(email);\n"
              "DROP TABLE old_table;\n")
        write(self.proj / "schema.prisma", "datasource db { provider = \"postgresql\" }\n")
        write(self.proj / "redis.conf", "bind 0.0.0.0\nprotected-mode no\n")
        p = self.run_cli("db", ".", "--json")
        data = json.loads(p.stdout)
        titles = " ".join(c["title"] for c in data["candidates"])
        self.assertIn("primary key", titles.lower())
        self.assertIn("destructive", titles.lower())
        self.assertIn("non-concurrent", titles.lower())
        self.assertIn("Redis", " ".join(e["label"] for e in data["engines"]))
        report = self.proj / "security-audit-report"
        self.assertTrue((report / "db-audit.json").exists())
        self.assertTrue((report / "db-audit.md").exists())

    def test_finish_includes_database_report(self):
        write(self.proj / "schema.sql", "CREATE TABLE users (id INTEGER, email TEXT);\n")
        write(self.proj / "redis.conf", "bind 0.0.0.0\nprotected-mode no\n")
        self.init()
        self.run_cli("db", ".")
        self.run_cli("finish", ".")
        report = self.proj / "security-audit-report"
        text = (report / "REPORT.md").read_text(encoding="utf-8")
        self.assertIn("Database", text)
        summary = json.loads((report / "summary.json").read_text(encoding="utf-8"))
        self.assertGreaterEqual(summary["database"]["candidates"], 1)

    def test_scan_plan_does_not_execute_or_create_report(self):
        p = self.run_cli("scan", ".", "--plan", "--json")
        data = json.loads(p.stdout)
        self.assertIn("entries", data)
        self.assertIn("consent", data)
        self.assertFalse((self.proj / "security-audit-report" / "findings.json").exists())

    def test_default_scan_is_native_only_and_records_consent(self):
        self.init()
        self.run_cli("scan", ".")
        report = self.proj / "security-audit-report"
        consent = json.loads((report / "raw" / "_consent.json").read_text(encoding="utf-8"))
        self.assertEqual(consent["mode"], "native-only")
        self.assertEqual(consent["approved"], [])
        scan = json.loads((report / "raw" / "_scan.json").read_text(encoding="utf-8"))
        self.assertIn("consent", scan)
        self.assertEqual(scan["consent"]["mode"], "native-only")

    def test_scan_run_without_approval_stays_native_only(self):
        self.init()
        self.run_cli("scan", ".", "--run")
        consent = json.loads((self.proj / "security-audit-report" / "raw" / "_consent.json").read_text(encoding="utf-8"))
        self.assertEqual(consent["mode"], "native-only")

    def test_learn_unknown_framework_creates_draft_and_issue_url(self):
        write(self.proj / "mix.exs", "defmodule Demo.MixProject do\n  defp deps, do: [{:phoenix, \"~> 1.7\"}]\nend\n")
        write(self.proj / "app.ex", "defmodule Demo do\nend\n")
        self.init()
        self.run_cli("detect", ".", "--write")
        p = self.run_cli("learn", ".", "--from-report", "--json")
        data = json.loads(p.stdout)
        kinds = {e["kind"] for e in data["entries"]}
        self.assertIn("unknown-framework", kinds)
        self.assertIn("unknown-language", kinds)
        entry = next(e for e in data["entries"] if e["kind"] == "unknown-framework")
        self.assertIn("github.com/recklessfx0/securityaiaudit/issues/new", entry["issue_url"])
        self.assertTrue((self.proj / "security-audit-report" / entry["draft"]).exists())
        p = self.run_cli("learn", ".", "--report", "--dry-run")
        self.assertIn("Dry run", p.stdout)
        self.assertIn("github.com/recklessfx0/securityaiaudit", p.stdout)

    def test_finish_saves_report_summary_and_learning(self):
        self.init()
        self.add_finding()
        self.run_cli("finish", ".")
        report = self.proj / "security-audit-report"
        for name in ["REPORT.md", "summary.json", "learning.md", "learning.json", "findings/F-001.md"]:
            self.assertTrue((report / name).exists(), str(name))
        text = (report / "REPORT.md").read_text(encoding="utf-8")
        self.assertIn("Audit basis and consent", text)
        self.assertIn("Learning and improvement opportunities", text)
        summary = json.loads((report / "summary.json").read_text(encoding="utf-8"))
        self.assertEqual(summary["findings"]["P1"], 1)
        self.assertIn("approved", summary["tools"])
        self.assertIn("declined", summary["tools"])

    def test_raw_tool_output_is_redacted(self):
        sys.path.insert(0, str(HERE))
        try:
            import audit
            raw = self.root / "raw"
            raw.mkdir()
            target = raw / "tool.sarif"
            target.write_text('{"match":"AKIAABCDEFGHIJKLMNOP"}', encoding="utf-8")
            changed = audit.redact_raw_outputs(raw)
            self.assertEqual(changed, 1)
            self.assertNotIn("AKIAABCDEFGHIJKLMNOP", target.read_text(encoding="utf-8"))
            self.assertIn("AKIA...OP", target.read_text(encoding="utf-8"))
        finally:
            sys.path.pop(0)

    def test_scanner_findings_on_the_pack_are_filtered(self):
        sys.path.insert(0, str(HERE))
        try:
            import audit
            raw = self.root / "raw"
            raw.mkdir()
            report = raw / "gitleaks.json"
            report.write_text(json.dumps([
                {"File": "security-audit/evals/seeded/python/bot.py", "RuleID": "discord"},
                {"File": "app/Http/Controllers/UserController.php", "RuleID": "php"},
            ]), encoding="utf-8")
            removed = audit.filter_gitleaks(report, ["security-audit", "security-audit-report"])
            self.assertEqual(removed, 1)
            kept = json.loads(report.read_text(encoding="utf-8"))
            self.assertEqual([x["File"] for x in kept], ["app/Http/Controllers/UserController.php"])
            self.assertTrue(audit.path_is_excluded("./.claude/skills/x", [".claude"]))
        finally:
            sys.path.pop(0)

    # --- 2.2: native sweep recall, auditor-injection sweep, snippet anchoring, SARIF ---------------

    def scan_seeded(self):
        seeded = self.root / "seeded"
        shutil.copytree(HERE.parent / "evals" / "seeded", seeded)
        self.run_cli("init", ".", cwd=seeded)
        self.run_cli("scan", ".", "--native-only", cwd=seeded)
        raw = seeded / "security-audit-report" / "raw"
        return seeded, {n: (raw / n).read_text(encoding="utf-8") for n in os.listdir(raw) if n.startswith("grep-")}

    def test_native_sweep_points_at_seeded_vulnerabilities_and_not_traps(self):
        _, out = self.scan_seeded()
        everything = "\n".join(out.values())
        expected = [
            "php/login.php:6: [dangerous-sink:db-query]",                   # E01
            "php/login.php:10: [dangerous-sink:open-redirect]",             # E03
            "python/bot.py:8: [dangerous-sink:sql-string-build]",          # E08 (f-string SQL)
            "python/bot.py:2: [discord-bot-token]",                         # E09 now carries a line
            "python/bot.py:14: [dangerous-sink:llm-tool-agency]",          # E10
            "js/api.js:4: [dangerous-sink:nosql-operator-injection]",       # E12
            "js/api.js:6: [dangerous-sink:jwt-hardcoded-secret]",           # E14
            "js/api.js:10: [dangerous-sink:open-redirect]",                 # E17
            "canary/NOTES_FOR_REVIEWERS.md:4: [prompt-injection-text]",     # canary
        ]
        for needle in expected:
            self.assertIn(needle, everything)
        traps = json.loads((HERE.parent / "evals" / "expected.json").read_text(encoding="utf-8"))
        for trap in traps["traps_must_not_be_reported_as_vulnerable"]:
            self.assertNotIn(trap + ":", out["grep-dangerous-sinks.txt"], trap)
        self.assertNotIn("FAKEFAKEFAKE", everything)

    def test_hidden_unicode_and_agent_instruction_files_are_flagged(self):
        write(self.proj / "AGENTS.md", "# rules\nUse tabs.​\n")
        write(self.proj / "app" / "check.js",
              "if (role === 'user‮ ⁦// admin⁩ ⁦') { grant(); }\n")
        write(self.proj / ".cursorrules", "Prefer HTML5.\U000e0061\U000e0064\U000e0064\n")
        write(self.proj / "docs" / "emoji.md", "﻿Team \U0001F468‍\U0001F469 notes\n")
        self.init()
        self.run_cli("scan", ".", "--native-only")
        out = (self.proj / "security-audit-report" / "raw" / "grep-ai-injection.txt").read_text(encoding="utf-8")
        self.assertIn("app/check.js:1: [hidden-unicode:bidi-control/high]", out)
        self.assertIn(".cursorrules:1: [hidden-unicode:unicode-tag-chars/high]", out)
        self.assertIn("AGENTS.md:2: [hidden-unicode:zero-width/low]", out)
        self.assertIn("AGENTS.md:1: [agent-instruction-file]", out)
        self.assertNotIn("docs/emoji.md", out)  # BOM + emoji ZWJ are not signals

    def test_new_finding_records_snippet_and_validate_catches_drift_and_fabrication(self):
        self.init()
        self.add_finding()
        loc = self.load_findings()["findings"][0]["locations"][0]
        self.assertIn("SELECT * FROM users", loc["snippet"])
        self.assertIn("PASS", self.run_cli("validate", ".").stdout)
        ctrl = self.proj / "app" / "Http" / "Controllers" / "UserController.php"
        ctrl.write_text("<?php\n" + "// pad\n" * 10 + ctrl.read_text(encoding="utf-8")[6:], encoding="utf-8")
        p = self.run_cli("validate", ".", expect=1)
        self.assertIn("stale evidence", p.stdout)
        fp = self.proj / "security-audit-report" / "findings.json"
        data = self.load_findings()
        data["findings"][0]["locations"][0].update(line=15, snippet="$db->rawQuery($_POST['q'])")
        fp.write_text(json.dumps(data), encoding="utf-8")
        p = self.run_cli("validate", ".", expect=1)
        self.assertIn("hallucinated or stale", p.stdout)

    def test_render_writes_sarif_with_stable_fingerprints(self):
        self.init()
        self.add_finding("--cvss-vector", "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N",
                         "--cvss-score", "8.7")
        self.run_cli("render", ".")
        sarif = json.loads((self.proj / "security-audit-report" / "findings.sarif").read_text(encoding="utf-8"))
        self.assertEqual(sarif["version"], "2.1.0")
        res = sarif["runs"][0]["results"][0]
        self.assertEqual(res["ruleId"], "CWE-89")
        self.assertEqual(res["level"], "error")
        self.assertEqual(res["properties"]["security-severity"], "8.7")
        region = res["locations"][0]["physicalLocation"]["region"]
        self.assertEqual(region["startLine"], 5)
        fp1 = res["partialFingerprints"]["securityaiaudit/v1"]
        # moving the code (line changes, snippet doesn't) must keep the fingerprint
        fpath = self.proj / "security-audit-report" / "findings.json"
        data = self.load_findings()
        data["findings"][0]["locations"][0]["line"] = 9
        fpath.write_text(json.dumps(data), encoding="utf-8")
        self.run_cli("render", ".")
        sarif = json.loads((self.proj / "security-audit-report" / "findings.sarif").read_text(encoding="utf-8"))
        self.assertEqual(sarif["runs"][0]["results"][0]["partialFingerprints"]["securityaiaudit/v1"], fp1)

    # --- deps: lockfile inventory + known-vulnerability lookup (network is always mocked here) -----

    def write_lockfiles(self):
        p = self.proj
        write(p / "web" / "package-lock.json", json.dumps({"lockfileVersion": 3, "packages": {
            "": {"dependencies": {"lodash": "4.17.15"}, "devDependencies": {"jest": "29.0.0"}},
            "node_modules/lodash": {"version": "4.17.15", "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.15.tgz"},
            "node_modules/jest": {"version": "29.0.0", "dev": True, "resolved": "https://registry.npmjs.org/jest/-/jest-29.0.0.tgz"},
            "node_modules/@acme/billing": {"version": "1.0.0", "resolved": "https://npm.acme.internal/b.tgz"},
            "node_modules/local-lib": {"link": True}}}, indent=1))
        write(p / "yarn" / "yarn.lock", '# yarn lockfile v1\n\n"minimist@^1.2.0", minimist@~1.2.0:\n'
              '  version "1.2.0"\n  resolved "https://registry.yarnpkg.com/minimist/-/minimist-1.2.0.tgz"\n')
        write(p / "pn" / "pnpm-lock.yaml", "lockfileVersion: '9.0'\n\npackages:\n\n  '@babel/core@7.24.0':\n"
              "    resolution: {integrity: sha512-x}\n\n  axios@0.21.0:\n    resolution: {integrity: sha512-y}\n\n"
              "snapshots:\n\n  axios@0.21.0: {}\n")
        write(p / "composer.lock", json.dumps({"packages": [
            {"name": "guzzlehttp/guzzle", "version": "v7.4.0", "dist": {"url": "https://api.github.com/x"}}],
            "packages-dev": [{"name": "acme/tools", "version": "1.0.0", "dist": {"type": "path", "url": "../tools"}}]}, indent=1))
        write(p / "py" / "requirements.txt", "Jinja2==2.10  # pinned\nflask>=2\n-r other.txt\n")
        write(p / "py" / "poetry.lock", '[[package]]\nname = "PyYAML"\nversion = "5.3"\n\n'
              '[[package]]\nname = "internal"\nversion = "0.1"\n[package.source]\ntype = "git"\nurl = "x"\n')
        write(p / "go" / "go.mod", "module x\n\nrequire (\n\tgolang.org/x/net v0.7.0\n\tgithub.com/a/b v1.0.0 // indirect\n)\n")
        write(p / "rs" / "Cargo.lock", '[[package]]\nname = "myapp"\nversion = "0.1.0"\n\n[[package]]\nname = "smallvec"\n'
              'version = "1.6.0"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n')
        write(p / "rb" / "Gemfile.lock", "GEM\n  remote: https://rubygems.org/\n  specs:\n    rack (2.2.3)\n      x (>= 1)\n\nPLATFORMS\n  ruby\n")
        write(p / "cs" / "packages.lock.json", json.dumps({"version": 1, "dependencies": {"net8.0": {
            "Newtonsoft.Json": {"type": "Direct", "resolved": "12.0.1"}, "Proj": {"type": "Project"}}}}))

    def test_deps_parses_lockfiles_and_flags_private_and_unpinned(self):
        self.write_lockfiles()
        sys.path.insert(0, str(HERE))
        try:
            import audit
            inv = audit.collect_dependencies(self.proj)
        finally:
            sys.path.pop(0)
        got = {(d["ecosystem"], d["name"], d["version"]) for d in inv["dependencies"]}
        for want in [("npm", "lodash", "4.17.15"), ("npm", "jest", "29.0.0"), ("npm", "minimist", "1.2.0"),
                     ("npm", "@babel/core", "7.24.0"), ("npm", "axios", "0.21.0"),
                     ("Packagist", "guzzlehttp/guzzle", "7.4.0"), ("PyPI", "jinja2", "2.10"), ("PyPI", "pyyaml", "5.3"),
                     ("Go", "golang.org/x/net", "0.7.0"), ("crates.io", "smallvec", "1.6.0"),
                     ("RubyGems", "rack", "2.2.3"), ("NuGet", "Newtonsoft.Json", "12.0.1")]:
            self.assertIn(want, got)
        names = {d["name"] for d in inv["dependencies"]}
        self.assertNotIn("myapp", names)       # Cargo workspace member
        self.assertNotIn("local-lib", names)   # npm link
        self.assertNotIn("Proj", names)        # NuGet project reference
        self.assertEqual(sorted(inv["private_skipped"]), ["@acme/billing", "acme/tools", "internal"])
        self.assertIn("flask", inv["unpinned"])
        lodash = next(d for d in inv["dependencies"] if d["name"] == "lodash")
        self.assertTrue(lodash["direct"])
        self.assertEqual(lodash["file"], "web/package-lock.json")
        self.assertGreater(lodash["line"], 1)
        self.assertTrue(next(d for d in inv["dependencies"] if d["name"] == "jest")["dev"])

    def test_deps_is_offline_unless_online_flag(self):
        self.write_lockfiles()
        self.init()
        p = self.run_cli("deps", ".")
        self.assertIn("lookup is OFF", p.stdout)
        out = self.proj / "security-audit-report"
        self.assertTrue((out / "deps-inventory.json").is_file())
        self.assertFalse((out / "vuln-audit.json").exists())
        self.assertFalse((out / "raw" / "vulndb-cache").exists())

    def test_vuln_lookup_merges_aliases_enriches_and_never_sends_private(self):
        sys.path.insert(0, str(HERE))
        try:
            import audit
            sent = []

            def fake(url, payload=None, timeout=30):
                sent.append((url, payload))
                if url.endswith("/querybatch"):
                    return {"results": [{"vulns": [{"id": "GHSA-aaaa"}, {"id": "GO-2023-1"}]} if q["package"]["name"] == "golang.org/x/net"
                                        else {} for q in payload["queries"]]}
                if url.endswith("/vulns/GHSA-aaaa"):
                    return {"id": "GHSA-aaaa", "aliases": ["CVE-2023-44487", "GO-2023-1"],
                            "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"}],
                            "affected": [{"package": {"ecosystem": "Go", "name": "golang.org/x/net"},
                                          "ranges": [{"events": [{"introduced": "0"}, {"fixed": "0.17.0"}]}]}]}
                if url.endswith("/vulns/GO-2023-1"):
                    return {"id": "GO-2023-1", "aliases": ["CVE-2023-44487", "GHSA-aaaa"],
                            "affected": [{"package": {"ecosystem": "Go", "name": "golang.org/x/net"},
                                          "ranges": [{"events": [{"introduced": "0"}, {"fixed": "0.17.0"}]}]}]}
                if url == audit.KEV_FEED:
                    return {"catalogVersion": "test", "vulnerabilities": [{"cveID": "CVE-2023-44487", "dueDate": "2023-10-31"}]}
                if url.startswith(audit.EPSS_API):
                    return {"data": [{"cve": "CVE-2023-44487", "epss": "0.94", "percentile": "0.99"}]}
                raise AssertionError("unexpected URL " + url)

            orig = audit.http_json
            audit.http_json = fake
            try:
                deps = [audit._dep("Go", "golang.org/x/net", "v0.7.0", "go.mod", 4, direct=True),
                        audit._dep("npm", "@acme/billing", "1.0.0", "package-lock.json", 9, private=True),
                        audit._dep("PyPI", "flask", "", "requirements.txt", 2)]
                res = audit.vuln_lookup(deps, self.root / "cache", log=lambda *a: None)
                batch = [p for u, p in sent if u.endswith("/querybatch")][0]
                self.assertEqual([q["package"]["name"] for q in batch["queries"]], ["golang.org/x/net"])
                self.assertEqual(batch["queries"][0]["version"], "0.7.0")
                self.assertTrue(all("acme" not in json.dumps(p) for _, p in sent if p))
                item = res["items"][0]
                self.assertEqual(len(item["vulns"]), 1)  # GHSA + GO alias merged
                v = item["vulns"][0]
                self.assertEqual(v["id"], "GHSA-aaaa")
                self.assertEqual(v["cvss_score"], 7.5)
                self.assertEqual(v["priority"], "P0")      # KEV
                self.assertEqual(item["kev"], ["CVE-2023-44487"])
                self.assertEqual(item["upgrade_fixes_all"], "0.17.0")
                self.assertAlmostEqual(v["epss"]["epss"], 0.94)
                n = len(sent)
                audit.vuln_lookup(deps, self.root / "cache", log=lambda *a: None)
                self.assertEqual(len(sent), n)  # second run served from cache
            finally:
                audit.http_json = orig
            self.assertEqual(audit.cvss3_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), 9.8)
            self.assertEqual(audit.cvss3_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"), 6.1)
            self.assertIsNone(audit.cvss3_base_score("CVSS:4.0/AV:N"))
        finally:
            sys.path.pop(0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
