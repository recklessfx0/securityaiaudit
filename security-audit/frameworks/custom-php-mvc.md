# Custom PHP MVC frameworks (hand-built routers/controllers/ORMs — e.g. SeedCore, EUHQ-style, sajtic CMS)

Home-grown frameworks usually lack the guard-rails frameworks give for free. **Audit the framework core first, then each app module** — a core flaw multiplies across every route.

## Core review order (highest leverage)
1. **Front controller & `.htaccess`/nginx rewrite**: only `public/` is web-root; deny access to `app/ config/ src/ storage/ vendor/ views/ *.sql *.log *.env composer.*`; no directory listing; trailing-slash/case/double-encoding routing quirks.
2. **Router**: dynamic dispatch `new $controller / $controller->$action()` built from URL → allowlist controllers/actions, block `__construct/__destruct/__call` & inherited public helper methods; HTTP verb enforcement (GET must not mutate); route parameters typed/validated; 404 vs 405 consistency; no route that reflects arbitrary classes/files.
3. **Auth/authz layer**: where is authentication enforced (base controller `beforeAction`, middleware)? Is it **opt-out** (dangerous) or opt-in? List every public method reachable by URL and mark its guard. Role checks use server-side session identity. Admin area separate guard + CSRF + rate limit. Fail-closed on exception.
4. **Request/Input object**: raw superglobal use scattered through app (grep `\$_(GET|POST|REQUEST|COOKIE|SERVER|FILES)`) vs central accessor with typed getters; trusting `$_SERVER['HTTP_HOST'|'X-Forwarded-*'|'PHP_SELF']`.
5. **DB layer/ORM/Query builder**: all queries use PDO prepared statements with `ATTR_EMULATE_PREPARES=false`; identifier allowlisting in `orderBy/where/limit` helpers; `save($_POST)`/`fill()` mass assignment → `$fillable`; charset `utf8mb4` set on connection; error mode exceptions without leaking SQL to users.
6. **View/template engine**: **auto-escape by default?** `echo` raw vs `e()` helper; `extract()` of data into scope; template path from input (LFI); partial/include resolution; JSON-in-script encoding flags; raw-output helper usage audited.
7. **Session & CSRF**: session config (`use_strict_mode`, cookie flags, regenerate on login/priv change, idle/absolute TTL, storage path perms), CSRF token generation (CSPRNG), per-session/per-form, verified with `hash_equals` on **all** state-changing methods incl. AJAX/JSON, SameSite fallback.
8. **Error/exception handler**: `set_error_handler/set_exception_handler`, production mode hides details, logs without secrets, fail-closed.
9. **Config & secrets**: `.env` parser/`config.php` location & perms, no secrets in VCS, debug flag default false, per-env config.
10. **Uploads/media pipeline**: central safe-upload service (magic bytes, size, re-encode, random names, non-exec storage) vs ad-hoc `move_uploaded_file` calls.
11. **HTTP client helper** (SSRF), **mailer** (header injection), **cache** (key collisions across users, caching authenticated pages), **rate limiter** (storage, key = IP+user, X-Forwarded-For trust), **i18n** (locale from input into include paths), **plugin/module loader** (path from DB/config → include), **migrations/installers** (left on server? re-runnable?), **cron endpoints** (secret token, not public GET), **API layer** (token auth, scopes).
12. **Autoloader & Composer**: PSR-4 paths can't be steered by input; `vendor/` not web-exposed; no dev dependencies in prod (`composer install --no-dev`).

## Per-module pass (each controller)
For every action: *who may call it → what input → what query/file/command → what output (escaped?) → what side effects → what is logged*. Use the authorization matrix from file 06.

## Typical findings in this class (check proactively)
Opt-out auth, GET-based state changes (CSRF via `<img>`), IDOR on `?id=`, `$_SERVER['PHP_SELF']` XSS, raw `echo` of DB content (stored XSS in blog/comment/profile fields), `ORDER BY` injection from `?sort=`, weak CSRF (static or session-less), missing rate limits on login/reset/search/contact/exchange-submit, predictable reset/API tokens (`md5(time)`), public cron/maintenance scripts, installer/backup/`phpinfo` leftovers, admin CSRF + XSS → full takeover, open redirects in `?next=`, unsafe image proxy/thumbnailer (SSRF/LFI), and SEO-spam injection through unfiltered anchor text/URL fields.
## Tools
`psalm --taint-analysis`, `phpstan --level=max`, `semgrep` (`p/php` + custom rules in `tooling/semgrep/custom-rules.yml`), grep sweeps in `languages/php.md`.
