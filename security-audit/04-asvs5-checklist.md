# 04 — OWASP ASVS 5.0.0 verification map

Target level: **L2** for normal apps, **L3** for admin consoles/payments/health/high-value. L1 = baseline for everything.
Use chapter names below as the `ASVS` field in findings (format: `V8.2.1`-style requirement ids; cite the chapter if you cannot recall the exact id — never invent one).

| Ch | Area | What to verify in code/config |
|---|---|---|
| V1 | Encoding & Sanitization | context-aware output encoding (HTML/attr/JS/URL/CSS), parameterised queries, safe templating, no dynamic eval, sanitiser for rich HTML (allowlist), deserialisation limits |
| V2 | Validation & Business Logic | server-side allowlist validation (type/length/range/format), business-rule enforcement, anti-automation, race/limit controls, sequential-flow enforcement |
| V3 | Web Frontend Security | CSP, SRI, DOM-XSS sinks (`innerHTML`, `document.write`, `eval`, `postMessage` origin checks), cookie flags, clickjacking, CORS, third-party JS inventory |
| V4 | API & Web Service | schema validation, content-type enforcement, HTTP verb allowlist, GraphQL depth/cost limits + introspection off, WebSocket origin/auth, SSRF, mass assignment |
| V5 | File Handling | extension+magic-byte+size limits, store outside webroot, random names, no exec, image re-encode, AV scan, zip-slip/zip-bomb, content-disposition, path traversal |
| V6 | Authentication | password storage, policy, MFA, recovery, credential stuffing defences, lookup secrets, out-of-band, enumeration resistance |
| V7 | Session Management | CSPRNG ids, rotation on login/priv change, idle+absolute timeouts, logout/terminate-all, cookie flags, token binding |
| V8 | Authorization | deny-by-default, centralised enforcement, object/function/property-level checks, tenant isolation, step-up for sensitive ops |
| V9 | Self-contained Tokens | JWT/PASETO: algorithm allowlist (no `none`, no alg confusion), `iss/aud/exp/nbf`, key management & rotation, revocation, no sensitive data in claims |
| V10 | OAuth & OIDC | PKCE, exact `redirect_uri`, `state`/`nonce`, code flow only, token audience, client auth, consent, refresh-token rotation |
| V11 | Cryptography | approved algorithms, key lifecycle, random sources, constant-time compare, no ECB/CBC-without-MAC, crypto agility/PQ readiness note |
| V12 | Secure Communication | TLS config, cert validation (never disabled), HSTS, internal service TLS/mTLS |
| V13 | Configuration | secrets management, hardening, build pipeline, debug off, dependency/SBOM hygiene, unneeded features off, backups protected |
| V14 | Data Protection | data classification, minimisation, no sensitive data in URLs/logs/cache, retention/deletion, client-side storage rules |
| V15 | Secure Coding & Architecture | component/dependency risk, trusted-boundary design, safe concurrency, memory safety (C/C++), dangerous-function inventory |
| V16 | Security Logging & Error Handling | event coverage, log integrity, no sensitive data, generic user errors, fail-secure |
| V17 | WebRTC | TURN/STUN hardening, DTLS-SRTP, signalling auth (only if used) |

## How to use
1. For each chapter relevant to the app, write 3–10 concrete probes (grep + read + test) and record `pass / fail / n.a. / not verified`.
2. Failed probes become findings (map ASVS chapter + CWE + Top10:2025).
3. Put the pass/fail matrix in `coverage.md` ("ASVS L2 chapter matrix"). An unverified chapter is reported as unverified, never as pass.
