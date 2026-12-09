# JavaScript / TypeScript (Node, Express, Fastify, Next.js, React/Vue/Svelte, browser)

## Sink grep
```
grep -RInE "(eval\(|new Function|setTimeout\(\s*['\"\`]|setInterval\(\s*['\"\`]|child_process|exec\(|execSync|spawn\(.*shell|vm\.run|innerHTML|outerHTML|insertAdjacentHTML|document\.write|dangerouslySetInnerHTML|v-html|\{@html|bypassSecurityTrust|\$\(.*\)\.html\(|location\s*=|location\.(href|assign|replace)|window\.open|postMessage|addEventListener\(['\"]message|localStorage|sessionStorage|document\.cookie|JSON\.parse|Object\.assign|_\.(merge|defaultsDeep|set)|\.query\(|\.raw\(|\.\\\$where|rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED|jwt\.(decode|verify)|algorithms|Math\.random|crypto\.createHash\('(md5|sha1)'|cors\(|origin:\s*(true|['\"]\*)|helmet|trust proxy|res\.(redirect|sendFile|download)|fs\.(readFile|writeFile|createReadStream)|path\.join|require\(\s*[a-zA-Z_])" --include=*.js --include=*.jsx --include=*.ts --include=*.tsx --include=*.vue --include=*.svelte --exclude-dir=node_modules .
```
## High-yield patterns
- **XSS sinks** above; Markdown renderers without sanitiser; SSR hydration data injected via `JSON.stringify` into `<script>` (escape `<`); `href={userUrl}` (`javascript:` scheme); `target=_blank` w/o `rel=noopener`; React `dangerouslySetInnerHTML`; Next.js `getServerSideProps` leaking secrets via props.
- **Prototype pollution**: deep merge/clone/set with user JSON; `__proto__`/`constructor`; gadgets in template engines/`child_process` options; use `Object.create(null)`, `structuredClone`, schema validation (Zod/Ajv strict), patched libs.
- **NoSQL injection**: `User.find(req.body)` / `{email: req.body.email}` where body can be `{"$ne":null}`; cast to string; `express-mongo-sanitize`; Mongoose `strictQuery`.
- **Authz**: Express routes w/o middleware, Next.js API routes/Server Actions/route handlers without auth + CSRF (server actions are public endpoints!), middleware-only auth bypass (e.g. matcher gaps, `x-middleware-subrequest` class bugs → verify framework patched), IDOR on `/api/[id]`, tRPC procedures `publicProcedure` misuse, GraphQL resolvers w/o field authz.
- **SSRF**: `fetch(userUrl)`, Next.js image optimiser `remotePatterns` too broad, webhooks, `axios` `maxRedirects`.
- **JWT**: `jwt.verify` without `algorithms`, `decode` instead of `verify`, secrets in client bundle, tokens in `localStorage` (XSS-stealable).
- **CORS/cookies**: `origin: true`/`*` with `credentials`, missing `SameSite`, `trust proxy` mis-set → IP spoofing for rate-limits via `X-Forwarded-For`.
- **Secrets in client**: `NEXT_PUBLIC_*`, `VITE_*`, `REACT_APP_*` containing secrets; source maps public; `.env` in public dir.
- **DoS**: unbounded `body-parser` limits, ReDoS, sync crypto/`fs.*Sync` in handlers, unbounded `Promise.all`, no timeout on outbound calls.
- **Path**: `res.sendFile(path.join(root, req.params.f))` traversal; `express.static` with dotfiles; archive extraction.
- **Dependencies**: `postinstall` scripts, lockfile drift, typosquats, `npm audit`, `npx` unpinned in CI.
- **Browser extension/Electron**: `nodeIntegration`, `contextIsolation:false`, `webSecurity:false`, `shell.openExternal(userUrl)`.
- **CSP**: nonces/strict-dynamic, Trusted Types (`require-trusted-types-for 'script'`), SRI for CDN assets.

## Tools
`npm audit` · `semgrep --config p/javascript --config p/typescript --config p/react --config p/nodejs --config p/owasp-top-ten` · `eslint-plugin-security`/`eslint-plugin-no-unsanitized` · `njsscan` · `retire.js` · `CodeQL (javascript-typescript)` · `snyk code` (optional) · `lockfile-lint` · `socket.dev` (supply chain).
