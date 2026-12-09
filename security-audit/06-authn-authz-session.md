# 06 — Authentication, Authorization & Session deep-dive

## Authentication (ASVS V6, Top10 A07)
- Password storage: Argon2id (≥ 19 MiB mem, t≥2, p=1 minimum per OWASP; prefer higher) / scrypt / bcrypt (cost ≥ 12 today) / PBKDF2-HMAC-SHA256 ≥ 600k. **MD5/SHA1/SHA256 plain/unsalted = finding (CWE-916/328).** Use `password_hash`, `argon2-cffi`, `bcrypt`, framework hashers; rehash on login when params outdated.
- Policy: min length 8 (15 if no MFA), allow 64+, no composition rules, check breached passwords (HIBP k-anonymity), no forced periodic rotation.
- Brute-force/credential stuffing: per-account + per-IP throttling, progressive delay, no lockout-DoS, CAPTCHA/risk step-up, alerting.
- Enumeration: identical messages AND timing for login/reset/register; check `password_verify` is still executed for unknown users (dummy hash).
- Reset: single-use, ≥128-bit CSPRNG token, stored hashed, short TTL, bound to user, invalidated on password change, no token in Referer-leaking pages, no host-header-poisoned links (build URLs from config, not `Host`).
- Email/phone change: re-auth + confirmation to old address. MFA: TOTP/WebAuthn (passkeys) preferred; SMS weakest; recovery codes hashed; MFA not bypassable via alternate endpoint/API/remember-me.
- Default/seed admin accounts, debug backdoors, "master" passwords, hardcoded service logins.

## Session management (V7)
- Cookie: `HttpOnly; Secure; SameSite=Lax|Strict; Path; __Host-` prefix where possible. Session id CSPRNG ≥ 128 bit; regenerate on login/privilege change; invalidate server-side on logout; idle + absolute timeout; "log out everywhere".
- Sessions in URL, in `localStorage` for high-value tokens (XSS-stealable), JWTs as session w/o revocation path.
- Fixation: accepting externally supplied session id. Concurrency/device list for sensitive apps.

## Tokens (V9/V10)
- JWT: verify with an **algorithm allowlist** (reject `none`, prevent RS/HS confusion), require `exp`, `iss`, `aud`; keys ≥ 256-bit random / proper RSA/EC; rotate `kid`; never decode-without-verify (`jwt.decode(verify=False)`, `jsonwebtoken.decode`). Short-lived access + rotating refresh with reuse detection.
- OAuth/OIDC: authorisation-code + PKCE; exact-match `redirect_uri`; `state` + `nonce`; token audience check; no implicit flow; client secret not in SPA/mobile; open-redirect chains.
- API keys: random ≥ 128 bit, hashed at rest, scoped, rotatable, shown once, prefix for secret-scanning.

## Authorization (V8, A01) — the #1 bug class; spend the most time here
1. Build an **authorization matrix**: role × route/action × object → expected allow/deny; compare to code.
2. Locate the enforcement point (middleware/policy/gate/decorator/guard). Anything bypassing it (direct DB access in controllers, background jobs, websockets, internal endpoints, GraphQL resolvers, bulk endpoints, export/CSV/PDF generators, file download handlers) is suspicious.
3. Verify checks happen **before** the action and use server-side identity (never `$_POST['user_id']`, `req.body.userId`).
4. Multi-tenancy: every query scoped by tenant; global scopes can be disabled (`withoutGlobalScopes`, raw SQL, `unscoped`) — grep for them.
5. Time-of-check/time-of-use & races: balance/credit/stock/coupon updates must be atomic (`UPDATE … SET x = x - ? WHERE x >= ?`, `SELECT … FOR UPDATE`, unique constraints, idempotency keys).
6. Privilege changes: role changes require admin + audit log; no self-promotion via profile update.
7. Admin panel: separate auth, IP/VPN restriction option, MFA, CSRF, strict CSP, output encoding (stored XSS in admin = takeover).

**Database enforcement**: tenant isolation must be enforced in every query, or by RLS/row policies, not only
in one controller. Review DB roles/grants, `SECURITY DEFINER` functions, views with owner rights, and cache keys
that can cross tenants. See `16-databases.md` and `databases/<engine>.md`.
