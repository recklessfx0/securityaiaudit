"""audit_lib.probe: opt-in read-only TLS / HTTP header probe.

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
# probe: opt-in, read-only TLS + HTTP header check of an authorised URL
# ---------------------------------------------------------------------------

PROBE_JSON = "probe.json"
PROBE_MD = "probe.md"
PROBE_ORIGIN = "https://cors-probe.invalid"
PROBE_UA = "security-audit-pack/%s (read-only header probe; authorised by the owner)" % VERSION


# Cloud instance-metadata and platform endpoints: a probe there can leak cloud credentials (SSRF target).
PROBE_BLOCKED_HOSTS = {"metadata.google.internal", "metadata.goog", "metadata", "instance-data",
                       "instance-data.ec2.internal", "metadata.azure.com"}
PROBE_BLOCKED_IPS = {"169.254.169.254", "169.254.170.2", "100.100.100.200", "168.63.129.16", "fd00:ec2::254"}


def probe_ip_block_reason(addr: str) -> str:
    """Why this literal IP must not be probed ('' when it may be). Unmaps IPv4-mapped IPv6."""
    import ipaddress
    import socket
    text = (addr or "").split("%", 1)[0]
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        # legacy IPv4 spellings that resolvers and some HTTP stacks accept: 2852039166, 0xA9FEA9FE, 0251.0376.0251.0376
        if not text or not re.fullmatch(r"[0-9a-fA-FxX.]+", text) or not text[0].isdigit():
            return ""
        try:
            ip = ipaddress.ip_address(socket.inet_aton(text))
        except (OSError, ValueError):
            return ""
    if getattr(ip, "ipv4_mapped", None):
        ip = ip.ipv4_mapped
    if str(ip) in PROBE_BLOCKED_IPS:
        return "%s is a cloud metadata endpoint" % ip
    if ip.is_link_local:
        return "%s is a link-local address (cloud metadata lives there)" % ip
    if ip.is_multicast or ip.is_unspecified:
        return "%s is not a unicast host address" % ip
    return ""


def probe_host_block_reason(host: str, resolve: bool = False) -> str:
    """Why this host must not be probed ('' when it may be). With resolve=True every address the host
    resolves to is checked too (catches decimal/hex IP spellings and DNS names pointing at metadata)."""
    import socket
    h = (host or "").strip().lower().rstrip(".")
    if h in PROBE_BLOCKED_HOSTS:
        return "%s is a cloud metadata host name" % h
    reason = probe_ip_block_reason(h)
    if reason or not resolve:
        return reason
    try:
        infos = socket.getaddrinfo(h, None, 0, socket.SOCK_STREAM)
    except (OSError, UnicodeError):
        return ""  # unresolvable: the connection itself will fail and be reported as untested
    for info in infos:
        reason = probe_ip_block_reason(str(info[4][0]))
        if reason:
            return "%s resolves to %s" % (h, reason)
    return ""


def validate_probe_url(url: str, allow_link_local: bool = False):
    """(parsed, error). http/https only, a host, no credentials, no fragment, and (unless allowed) no
    link-local or cloud metadata host. DNS is not consulted here; cmd_probe re-checks resolved addresses."""
    if any(ch in (url or "") for ch in ("\r", "\n", "\x00")):
        return None, "URL must not contain control characters"
    try:
        u = urllib.parse.urlsplit(url or "")
    except ValueError as exc:
        return None, "invalid URL: %s" % exc
    if u.scheme not in ("http", "https"):
        return None, "only http:// and https:// URLs can be probed"
    if not u.hostname:
        return None, "the URL has no host"
    if u.username or u.password:
        return None, "do not put credentials in the URL"
    if u.fragment:
        return None, "do not include a URL fragment (#...)"
    try:
        u.port
    except ValueError:
        return None, "invalid port"
    if not allow_link_local:
        reason = probe_host_block_reason(u.hostname)
        if reason:
            return None, "%s; refusing to probe it (pass --allow-link-local only if the owner really means it)" % reason
    return u, ""


def probe_tls(host: str, port: int, timeout: float) -> dict:
    import socket
    import ssl
    info = {"checked": True, "host": host, "port": port}
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                info["verified"] = True
                info["version"] = tls.version()
                info["cipher"] = (tls.cipher() or [None])[0]
                cert = tls.getpeercert() or {}
                info["subject"] = dict(x[0] for x in cert.get("subject", ()) if x)
                info["issuer"] = dict(x[0] for x in cert.get("issuer", ()) if x)
                info["not_after"] = cert.get("notAfter")
                info["san"] = [v for k, v in cert.get("subjectAltName", ()) if k == "DNS"][:20]
                if cert.get("notAfter"):
                    info["days_left"] = int((ssl.cert_time_to_seconds(cert["notAfter"]) - time.time()) // 86400)
    except ssl.SSLCertVerificationError as exc:
        info["verified"] = False
        info["verify_error"] = str(getattr(exc, "verify_message", "") or exc)[:200]
    except (OSError, ssl.SSLError) as exc:
        info["verified"] = None
        info["error"] = str(exc)[:200]
    if info.get("verified") is False:  # still learn the negotiated version, without trusting the cert
        try:
            loose = ssl.create_default_context()
            loose.check_hostname = False
            loose.verify_mode = ssl.CERT_NONE
            with socket.create_connection((host, port), timeout=timeout) as sock:
                with loose.wrap_socket(sock, server_hostname=host) as tls:
                    info["version"] = tls.version()
        except (OSError, ssl.SSLError):
            pass
    # does the server still accept TLS 1.0/1.1? (local OpenSSL may refuse to even try)
    if info.get("verified") is None:  # could not even connect: say nothing about legacy TLS
        info["legacy_accepted"] = None
        info["legacy_note"] = "not tested: the TLS connection failed"
        return info
    try:
        legacy = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        legacy.check_hostname = False
        legacy.verify_mode = ssl.CERT_NONE
        legacy.minimum_version = ssl.TLSVersion.TLSv1
        legacy.maximum_version = ssl.TLSVersion.TLSv1_1
        try:
            legacy.set_ciphers("DEFAULT:@SECLEVEL=0")
        except ssl.SSLError:
            pass
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with legacy.wrap_socket(sock, server_hostname=host) as tls:
                info["legacy_accepted"] = tls.version()
    except (ValueError, AttributeError) as exc:
        info["legacy_accepted"] = None
        info["legacy_note"] = "not testable with the local OpenSSL (%s)" % str(exc)[:80]
    except ssl.SSLError as exc:
        msg = str(exc).upper()
        # the local OpenSSL refusing to offer TLS<1.2 says nothing about the server
        if "NO_PROTOCOLS_AVAILABLE" in msg or ("UNSUPPORTED_PROTOCOL" in msg and "ALERT" not in msg):
            info["legacy_accepted"] = None
            info["legacy_note"] = "not testable with the local OpenSSL"
        else:
            info["legacy_accepted"] = False
    except OSError as exc:  # connection reset/refused is not a TLS-level refusal
        info["legacy_accepted"] = None
        info["legacy_note"] = "not tested: %s" % str(exc)[:80]
    return info


def probe_http(u, timeout: float, origin: str = PROBE_ORIGIN) -> dict:
    """One GET (no redirects followed, body capped at 64 KiB). Cookie values are dropped immediately."""
    import http.client
    import ssl
    port = u.port or (443 if u.scheme == "https" else 80)
    path = (u.path or "/") + (("?" + u.query) if u.query else "")
    if u.scheme == "https":
        ctx = ssl.create_default_context()
        ctx.check_hostname = False  # certificate trust is reported by probe_tls; still fetch headers
        ctx.verify_mode = ssl.CERT_NONE
        conn = http.client.HTTPSConnection(u.hostname, port, timeout=timeout, context=ctx)
    else:
        conn = http.client.HTTPConnection(u.hostname, port, timeout=timeout)
    try:
        conn.request("GET", path, headers={"User-Agent": PROBE_UA, "Origin": origin, "Accept": "*/*"})
        resp = conn.getresponse()
        resp.read(65536)
        headers = [(k, v) for k, v in resp.getheaders() if k.lower() != "set-cookie"]
        cookies = [parse_set_cookie(v) for k, v in resp.getheaders() if k.lower() == "set-cookie"]
        return {"status": resp.status, "headers": headers, "cookies": cookies}
    finally:
        conn.close()


def parse_set_cookie(value: str) -> dict:
    parts = [p.strip() for p in value.split(";")]
    name = parts[0].split("=", 1)[0].strip() if parts and parts[0] else "?"
    attrs = {}
    for p in parts[1:]:
        k, _, v = p.partition("=")
        attrs[k.strip().lower()] = v.strip()
    return {"name": name, "secure": "secure" in attrs, "httponly": "httponly" in attrs,
            "samesite": attrs.get("samesite") or "", "path": attrs.get("path", ""), "domain": attrs.get("domain", "")}


def _hdr(headers, name):
    vals = [v for k, v in headers if k.lower() == name.lower()]
    return vals[0] if vals else None


def analyse_probe(scheme: str, tls: dict, http: dict, http_redirect: dict = None, origin: str = PROBE_ORIGIN) -> list:
    """Checks: {id, result: pass|fail|warn|info|n/a|untested, detail, cwe}. fail/warn are candidates, not findings."""
    checks = []

    def add(cid, result, detail, cwe=""):
        checks.append({"id": cid, "result": result, "detail": detail, "cwe": cwe})

    https = scheme == "https"
    if https and tls:
        if tls.get("verified") is True:
            add("tls-certificate", "pass", "valid for the host; issuer %s" % (tls.get("issuer", {}).get("organizationName") or "?"))
            if tls.get("days_left") is not None and tls["days_left"] < 30:
                add("tls-expiry", "warn", "certificate expires in %d day(s)" % tls["days_left"], "CWE-298")
        elif tls.get("verified") is False:
            add("tls-certificate", "fail", "certificate not trusted: %s" % tls.get("verify_error"), "CWE-295")
        else:
            add("tls-certificate", "untested", "TLS handshake failed: %s" % tls.get("error"))
        v = tls.get("version")
        if v:
            add("tls-version", "pass" if v in ("TLSv1.2", "TLSv1.3") else "fail", "negotiated %s" % v,
                "" if v in ("TLSv1.2", "TLSv1.3") else "CWE-327")
        if tls.get("legacy_accepted"):
            add("tls-legacy", "fail", "server still accepts %s" % tls["legacy_accepted"], "CWE-327")
        elif tls.get("legacy_accepted") is False:
            add("tls-legacy", "pass", "TLS 1.0/1.1 refused")
        else:
            add("tls-legacy", "untested", tls.get("legacy_note") or "not tested")
    elif not https and http.get("status"):
        add("transport", "fail",
            "plain HTTP: traffic and cookies are not encrypted (fine only for a local test target)", "CWE-319")
    if http_redirect is not None:
        loc = http_redirect.get("location") or ""
        if http_redirect.get("error"):
            add("http-redirect", "info", "port 80 not reachable (%s)" % http_redirect["error"])
        elif http_redirect.get("status") in (301, 302, 303, 307, 308) and loc.lower().startswith("https://"):
            add("http-redirect", "pass", "http:// redirects to %s" % loc[:120])
        else:
            add("http-redirect", "fail", "http:// answers %s without redirecting to https" % http_redirect.get("status"), "CWE-319")

    if not http.get("status"):
        add("http", "untested", "no HTTP response%s; header, CORS and cookie checks were not run" % (
            (": " + http["error"]) if http.get("error") else ""))
        return checks
    h = http.get("headers") or []
    hsts = _hdr(h, "Strict-Transport-Security")
    if not https:
        add("hsts", "n/a", "HSTS only applies over HTTPS")
    elif not hsts:
        add("hsts", "fail", "Strict-Transport-Security missing", "CWE-319")
    else:
        m = re.search(r"max-age\s*=\s*\"?(\d+)", hsts, re.I)
        age = int(m.group(1)) if m else 0
        if age < 15552000:
            add("hsts", "warn", "max-age=%d (< 180 days)" % age, "CWE-319")
        else:
            add("hsts", "pass", hsts[:120] + ("" if "includesubdomains" in hsts.lower() else " (no includeSubDomains)"))

    csp = _hdr(h, "Content-Security-Policy")
    if not csp:
        ro = _hdr(h, "Content-Security-Policy-Report-Only")
        add("csp", "fail", "Content-Security-Policy missing" + (" (only Report-Only is set)" if ro else ""), "CWE-693")
    else:
        directives = {}
        for part in csp.split(";"):
            bits = part.strip().split()
            if bits:
                directives[bits[0].lower()] = [b.lower() for b in bits[1:]]
        script = directives.get("script-src", directives.get("default-src"))
        problems = []
        if script is None:
            problems.append("no script-src/default-src")
        else:
            has_nonce = any(x.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) for x in script)
            if "'unsafe-inline'" in script and not has_nonce and "'strict-dynamic'" not in script:
                problems.append("'unsafe-inline' scripts")
            if "'unsafe-eval'" in script:
                problems.append("'unsafe-eval'")
            if any(x in ("*", "http:", "https:", "data:") for x in script):
                problems.append("wildcard/scheme script sources")
        if "object-src" not in directives and directives.get("default-src") != ["'none'"]:
            problems.append("no object-src 'none'")
        if "base-uri" not in directives:
            problems.append("no base-uri")
        add("csp", "warn" if problems else "pass", "; ".join(problems) if problems else csp[:160],
            "CWE-693" if problems else "")

    xfo = _hdr(h, "X-Frame-Options")
    if csp and "frame-ancestors" in csp.lower():
        add("framing", "pass", "CSP frame-ancestors set")
    elif xfo and xfo.strip().upper() in ("DENY", "SAMEORIGIN"):
        add("framing", "pass", "X-Frame-Options: %s" % xfo.strip())
    else:
        add("framing", "warn", "no frame-ancestors / X-Frame-Options (clickjacking)", "CWE-1021")
    xcto = _hdr(h, "X-Content-Type-Options")
    add("nosniff", "pass" if (xcto or "").strip().lower() == "nosniff" else "warn",
        "X-Content-Type-Options: %s" % (xcto or "missing"), "" if (xcto or "").strip().lower() == "nosniff" else "CWE-693")
    rp = _hdr(h, "Referrer-Policy")
    add("referrer-policy", "pass" if rp else "info", "Referrer-Policy: %s" % (rp or "missing (browser default applies)"))
    for name in ("Server", "X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version"):
        val = _hdr(h, name)
        if val and re.search(r"\d", val):
            add("version-disclosure", "warn", "%s: %s" % (name, val[:80]), "CWE-200")

    acao = _hdr(h, "Access-Control-Allow-Origin")
    acac = (_hdr(h, "Access-Control-Allow-Credentials") or "").strip().lower() == "true"
    if acao is None:
        add("cors", "pass", "no Access-Control-Allow-Origin for a foreign Origin")
    elif acao.strip() == origin:
        add("cors", "fail", "reflects an arbitrary Origin%s" % (" with credentials" if acac else ""), "CWE-942")
    elif acao.strip() == "null":
        add("cors", "fail", "allows Origin: null%s" % (" with credentials" if acac else ""), "CWE-942")
    elif acao.strip() == "*":
        add("cors", "warn" if acac else "info", "Access-Control-Allow-Origin: *%s" % (
            " with credentials (invalid, but shows intent)" if acac else " (fine for public, unauthenticated data)"),
            "CWE-942" if acac else "")
    else:
        add("cors", "pass", "fixed allowed origin %s" % acao.strip()[:80])

    for c in http.get("cookies") or []:
        issues = []
        result = "pass"
        if https and not c["secure"]:
            issues.append("no Secure")
            result = "fail"
        if not c["httponly"]:
            issues.append("no HttpOnly (fine only if JavaScript must read it, e.g. a CSRF token)")
            result = "warn" if result == "pass" else result
        if not c["samesite"]:
            issues.append("no SameSite")
            result = "warn" if result == "pass" else result
        elif c["samesite"].lower() == "none" and not c["secure"]:
            issues.append("SameSite=None without Secure")
            result = "fail"
        cwe = "CWE-614" if "no Secure" in issues else ("CWE-1004" if any("HttpOnly" in i for i in issues) else
                                                     ("CWE-1275" if issues else ""))
        add("cookie:" + c["name"], result, "; ".join(issues) or "Secure, HttpOnly, SameSite=%s" % c["samesite"], cwe)
    return checks


def render_probe_md(rec: dict) -> str:
    lines = ["# Read-only TLS & HTTP header probe", ""]
    lines.append("URL: `%s` · probed %s · authorised by: %s · window: %s" % (
        rec["url"], rec["generated"], rec["consent"].get("authorized_by") or "owner (not named)",
        rec["consent"].get("window") or "not stated"))
    lines.append("")
    lines.append("Requests made: %d (TLS handshakes and plain GETs only; no redirects followed, no payloads, no "
                 "authentication). Results are **candidates**: confirm each against the server configuration "
                 "before recording it with `audit.py new-finding` (cite the config file:line)." % rec["requests"])
    lines.append("")
    lines.append("| Check | Result | Detail | CWE |")
    lines.append("|---|---|---|---|")
    order = {"fail": 0, "warn": 1, "untested": 2, "info": 3, "pass": 4, "n/a": 5}
    for c in sorted(rec["checks"], key=lambda c: (order.get(c["result"], 9), c["id"])):
        lines.append("| %s | %s | %s | %s |" % (c["id"], "**%s**" % c["result"] if c["result"] in ("fail", "warn") else c["result"],
                                               md_escape(c["detail"]), c.get("cwe") or "-"))
    lines.append("")
    tls = rec.get("tls") or {}
    if tls.get("checked"):
        lines.append("TLS: %s, %s, certificate expires %s (%s days)." % (
            tls.get("version") or "?", tls.get("cipher") or "?", tls.get("not_after") or "?", tls.get("days_left", "?")))
        lines.append("")
    lines.append("Cookie values are never stored. Re-run only within the authorised window.")
    lines.append("")
    return "\n".join(lines)


def cmd_probe(args) -> int:
    target = resolve_target(args)
    out = find_report_dir(target, args.out)
    allow_ll = bool(getattr(args, "allow_link_local", False))
    u, err = validate_probe_url(args.authorized_url, allow_link_local=allow_ll)
    if err:
        print("error: %s" % err, file=sys.stderr)
        return 2
    https = u.scheme == "https"
    port = u.port or (443 if https else 80)
    check_redirect = https and u.port in (None, 443) and not args.no_http_redirect_check
    planned = []
    if https:
        planned += ["TLS handshake to %s:%d (certificate + version)" % (u.hostname, port),
                    "TLS 1.0/1.1 handshake attempt to %s:%d" % (u.hostname, port)]
    planned.append("GET %s with Origin: %s (headers only; body capped at 64 KiB)" % (args.authorized_url, PROBE_ORIGIN))
    if check_redirect:
        planned.append("GET http://%s/ (does plain HTTP redirect to HTTPS?)" % u.hostname)
    banner_out = sys.stderr if args.json else sys.stdout
    print("Read-only probe of an authorised target. It will make exactly these %d request(s):" % len(planned), file=banner_out)
    for p_ in planned:
        print("  - " + p_, file=banner_out)
    print("No crawling, fuzzing, payloads, logins or redirects. Only probe systems the owner authorised in writing.", file=banner_out)
    if not args.yes:
        # both ends must be a terminal (on Windows, NUL reports isatty() == True)
        if sys.stdin.isatty() and sys.stdout.isatty():
            try:
                answer = input("Has the owner authorised probing %s now? [y/N] " % u.hostname).strip().lower()
            except EOFError:
                answer = ""
            if answer not in ("y", "yes"):
                print("Not probed.")
                return 1
        else:
            print("error: not probed. After the owner authorises this URL and window, re-run with --yes "
                  "(and ideally --authorized-by/--window).", file=sys.stderr)
            return 2
    if not allow_ll:  # resolve once, before any connection: catches 0xA9FEA9FE, 2852039166, rebinding names
        reason = probe_host_block_reason(u.hostname, resolve=True)
        if reason:
            print("error: %s; refusing to probe it (pass --allow-link-local only if the owner really means it)"
                  % reason, file=sys.stderr)
            return 2
    raw = out / "raw"
    raw.mkdir(parents=True, exist_ok=True)
    protect_dir(out)
    protect_dir(raw)
    consent = {"url": args.authorized_url, "authorized_by": args.authorized_by or "", "window": args.window or "",
               "approved": iso_now(), "via": "--yes" if args.yes else "interactive", "requests": planned,
               "allow_link_local": allow_ll}
    save_json(raw / "_probe_consent.json", consent)
    timeout = max(1.0, float(args.timeout))
    tls, requests = {}, 0
    if https:
        tls = probe_tls(u.hostname, port, timeout)
        requests += 2
    try:
        resp_info = probe_http(u, timeout)
    except (OSError, ValueError) as exc:
        resp_info = {"status": None, "headers": [], "cookies": [], "error": str(exc)[:200]}
    requests += 1
    redirect = None
    if check_redirect:
        import http.client as httpc
        try:
            conn = httpc.HTTPConnection(u.hostname, 80, timeout=min(timeout, 5.0))
            conn.request("GET", "/", headers={"User-Agent": PROBE_UA})
            r = conn.getresponse()
            redirect = {"status": r.status, "location": r.getheader("Location") or ""}
            conn.close()
        except (OSError, ValueError) as exc:
            redirect = {"error": str(exc)[:120]}
        requests += 1
    checks = analyse_probe(u.scheme, tls, resp_info, redirect)
    rec = {"schema": 1, "generated": iso_now(), "url": args.authorized_url, "requests": requests, "consent": consent,
           "tls": tls, "http": {"status": resp_info.get("status"), "headers": resp_info.get("headers"),
                                "cookies": resp_info.get("cookies"), "error": resp_info.get("error")},
           "http_redirect": redirect, "checks": checks,
           "counts": dict(Counter(c["result"] for c in checks))}
    save_json(out / PROBE_JSON, rec)
    write_text(out / PROBE_MD, render_probe_md(rec))
    if args.json:
        print(json.dumps(rec, indent=2, ensure_ascii=False))
        return 0
    print("")
    for c in sorted(checks, key=lambda c: ({"fail": 0, "warn": 1}.get(c["result"], 2), c["id"])):
        print("  %-9s %-22s %s%s" % (c["result"].upper(), c["id"], c["detail"][:90], ("  [%s]" % c["cwe"]) if c["cwe"] else ""))
    print("")
    print("Saved %s and %s. These are candidates: confirm each in the server config before new-finding." % (
        out / PROBE_MD, out / PROBE_JSON))
    return 0
