# 14 — Logging, Monitoring, Error Handling & Resilience (A09, A10, ASVS V16)

## Logging & alerting (A09)
- [ ] Logged: login success/fail, MFA events, password/email changes, privilege changes, access-control denials, admin actions, payment events, input-validation anomalies, rate-limit hits, file uploads, API-key use, LLM tool calls.
- [ ] Each entry: timestamp (UTC), actor id, IP/UA (privacy-aware), action, object id, outcome, request/correlation id.
- [ ] NOT logged: passwords, tokens, session ids, full card data, secrets, full PII, raw prompts containing secrets.
- [ ] Log injection neutralised (newlines/ANSI); structured JSON logs; append-only/remote shipping; retention & access control; clock sync.
- [ ] Alerts exist and are tested (brute force bursts, new admin, mass export, 5xx spikes, WAF blocks); on-call path; incident response runbook; breach-notification clock awareness (GDPR 72 h).
- [ ] Honey-tokens/canaries for early detection (optional).

## Exceptional conditions (A10) — fail closed
- [ ] Authz/validation code paths: exception ⇒ deny. Look for `try { check() } catch {}` that continues, `@` suppression (PHP), ignored return codes (`move_uploaded_file`, `password_verify`, `openssl_*`, `curl_exec === false`), `except: pass`, `.catch(()=>{})`, default-allow `switch/default`.
- [ ] Transactions: rollback on failure; no half-applied money/credit operations; idempotent retries; compensating actions.
- [ ] Resource handling: finally/defer/using for files, locks, DB connections; timeouts on every network call; bounded retries with jitter; circuit breakers.
- [ ] Null/undefined/type juggling (`==` vs `===` in PHP/JS; `strcmp` returning null with arrays; `in_array` loose mode) cannot bypass checks.
- [ ] User-facing errors generic; internal detail only in logs; custom 4xx/5xx pages; no stack traces/SQL/paths/versions.
- [ ] Graceful degradation under dependency failure (DB/redis/LLM/payment down) without exposing data or skipping auth.
- [ ] Global handler registered (`set_exception_handler`, Express error mw, `@ControllerAdvice`) and tested.

## Resilience / DoS (CWE-400/770)
Request body/upload limits, pagination caps, regex timeouts, zip-bomb limits (ratio/size/files count), image dimension limits, queue back-pressure, per-tenant quotas, cache stampede protection, expensive endpoints behind auth + rate limit.

## Database logging and resilience
Database audit logs (DDL, privilege changes, auth failures, sensitive reads), slow-query/lock monitoring,
backup age, replication lag, connection exhaustion, deadlocks and restore drills. See `16-databases.md` and the
engine module; a database without tested restores and alerting is a resilience gap even when the app logs look fine.
