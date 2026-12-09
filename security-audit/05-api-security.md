# 05 — API Security (OWASP API Security Top 10:2023 + ASVS V4)

| ID | Risk | Audit probes |
|---|---|---|
| API1 | Broken Object Level Authorization | For EVERY endpoint taking an object id: is ownership/tenant checked server-side? Try other user's id, nested resources (`/users/1/orders/9`), bulk/batch endpoints, GraphQL node/`id` lookups, export/download links. |
| API2 | Broken Authentication | token issuance/validation, API key storage (hashed?), key in URL, JWT checks (alg allowlist, `exp`, `aud`), weak reset/OTP, no lockout, `/login` vs `/api/login` parity. |
| API3 | Broken Object Property Level Authorization | excessive data exposure (serialisers returning full model: password hash, email, internal flags) + mass assignment (writable `role`, `credits`, `verified`). Use response DTOs/allowlists. |
| API4 | Unrestricted Resource Consumption | rate limit per user/IP/key, pagination caps (`limit` max), body size, upload size, GraphQL depth/complexity/aliases/batching, expensive search/regex, LLM token/cost caps, webhook retries. |
| API5 | Broken Function Level Authorization | admin/management verbs on public routes; HTTP method switching; `/admin`, `/internal`, `/debug`, `/v1` vs `/v2` parity. |
| API6 | Unrestricted Access to Sensitive Business Flows | signup/referral/coupon/checkout/credit/exchange/scraping abuse; CAPTCHA/device-binding/velocity limits (see file 13). |
| API7 | SSRF | URL params, webhooks, import-by-URL, avatar-by-URL; allowlist + IP re-check after DNS resolution + no redirects (or re-validate each). |
| API8 | Security Misconfiguration | CORS, verbose errors, missing TLS, unneeded verbs (TRACE), debug endpoints, default Swagger UI public, permissive headers, cache of authenticated responses. |
| API9 | Improper Inventory Management | old API versions, shadow/zombie endpoints, staging hosts, undocumented routes (diff routes vs OpenAPI), deprecated keys still valid. |
| API10 | Unsafe Consumption of APIs | trusting third-party API responses (validate schema/size/type), following redirects blindly, TLS verify off, injecting third-party data into SQL/HTML/prompts. |

## Always-check list
- Content-type enforcement (reject unexpected types; JSON vs form parser confusion), strict schema validation (OpenAPI/JSON Schema/Pydantic/Zod), reject unknown fields where sensible.
- Idempotency keys for payments; replay protection (nonce/timestamp) on webhooks; **webhook signature verification with constant-time compare** and raw-body HMAC.
- Pagination/enumeration: sequential ids + no auth = scraping; return 404 (not 403) for other tenants' objects where existence is sensitive.
- GraphQL: introspection off in prod, depth/cost limits, field-level authz, persisted queries, alias/batch abuse limits.
- gRPC/WebSocket: per-message authz, origin checks, message size limits.
- Error model: uniform, no stack traces, no SQL fragments, no internal hostnames.
- Versioning/CORS: allowlist exact origins; never reflect `Origin`; no `Access-Control-Allow-Credentials: true` with wildcard.
- Mobile/SPAs: no secrets in client bundles/source maps; certificate pinning is optional defence, not authz.

## Test-case templates (authorised dynamic or unit-test form)
1. Two users A/B: A creates resource R; B requests/updates/deletes R by id across **all verbs & nested paths** → expect 403/404.
2. Send `{"role":"admin","is_admin":true,"credits":999999,"user_id":<other>}` on create/update → fields must be ignored.
3. Omit/alter auth token, use expired token, token for other audience, `alg:none`, swapped `kid` → expect 401.
4. `limit=100000`, deeply nested JSON, 50 MB body, 1000 GraphQL aliases → expect bounded response/429/413.
