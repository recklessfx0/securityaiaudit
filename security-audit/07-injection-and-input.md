# 07 — Injection & Input Handling (A05, ASVS V1/V2/V5)

For each class: **Sources** (where input enters) → **Sinks** (where it is interpreted) → **Mitigation to verify**.

| Class | Sinks to grep (any language) | Correct mitigation |
|---|---|---|
| SQLi (CWE-89) | string concat/interpolation into `query/exec/execute/raw/whereRaw/orderByRaw/DB::raw/$wpdb->query/cursor.execute(f"…")`; dynamic table/column/ORDER BY/LIMIT | prepared statements/bound params; allowlist identifiers; ORM safe APIs; least-priv DB user |
| NoSQLi | Mongo `$where`, `$ne` via JSON body, operator injection `{"$gt":""}`, `eval` | cast/validate types, `mongo-sanitize`, schema validation |
| OS command (CWE-78) | `exec/system/passthru/shell_exec/popen/proc_open/backticks`, `subprocess(shell=True)`, `os.system`, `child_process.exec`, `Runtime.exec`, `Process.Start` | avoid shell; argv arrays; allowlist args; `escapeshellarg` only as last resort |
| Code eval (CWE-94/95) | `eval/assert/create_function/preg_replace /e/include $_GET/require $var`, `exec()`, `Function()`, `vm.runInNewContext`, `ScriptEngine`, `Expression Language` | remove; strict allowlists |
| SSTI (CWE-1336) | `render_template_string`, Twig/Smarty/Blade raw from input, Jinja `Environment` w/o sandbox, `Velocity/Freemarker` w/ user templates | never compile user-controlled templates; sandbox |
| XSS (CWE-79) | `echo $x` unescaped, `{!! !!}`, `|safe`, `mark_safe`, `innerHTML/outerHTML/insertAdjacentHTML/document.write`, `dangerouslySetInnerHTML`, `v-html`, `$.html()`, `href=javascript:`, unquoted attrs, JSON in `<script>` | contextual encoding; sanitiser (DOMPurify/HTMLPurifier/bleach) allowlist; CSP w/ nonces; Trusted Types |
| Path traversal (CWE-22) | `fopen/readfile/file_get_contents/include/send_file/open()/File()/Files.read*` with user-influenced path; archive extraction | canonicalise + verify prefix (`realpath` startsWith base), reject `..`, allowlist names, ids not paths |
| XXE (CWE-611) | `simplexml_load_*`, `DOMDocument::load`, `lxml`, `XmlReader`, `DocumentBuilder`, `SAXParser` | disable DTD/external entities (`LIBXML_NONET`, `disallow-doctype-decl`) |
| SSRF (CWE-918) | `curl/file_get_contents(url)/requests.get/axios/fetch/HttpClient/URL.openStream` w/ user URL | allowlist + post-DNS IP check + no redirects |
| Deserialisation (CWE-502) | `unserialize`, `pickle.loads`, `yaml.load`, `marshal`, `ObjectInputStream`, `BinaryFormatter`, `Marshal.load`, `node-serialize`, Jackson default typing | JSON only; `allowed_classes=false`; `yaml.safe_load` |
| LDAP/XPath/CRLF/Header | string-built filters; `header("X: ".$in)`; email headers (mail() additional_headers) | encode/reject CR/LF; use libs |
| ReDoS (CWE-1333) | nested quantifiers on user input `(a+)+`, `(.*)*` | linear-time regex engines (RE2), input caps, timeouts |
| CSV/Formula (CWE-1236) | exports containing `=,+,-,@` leading cells | prefix `'` / strip |
| Log injection (CWE-117) | user input in logs w/o newline neutralising | structured logging, encode |
| Open redirect (CWE-601) | `redirect($_GET['next'])`, `res.redirect(req.query.url)` | allowlist/relative-only |
| Prototype pollution (CWE-1321) | `merge/extend/set` deep on user JSON, `__proto__`, `constructor.prototype` | `Object.create(null)`, schema validation, patched libs |
| Unrestricted upload (CWE-434) | `move_uploaded_file`, multer/formidable/`save()` with client filename/mime | see ASVS V5 in 04: magic bytes, random names, outside webroot, no-exec, re-encode images |
| Prompt injection (LLM01) | user/third-party text concatenated into prompts | see file 11 |

## Method (taint tracking by hand)
1. List **sources**: `$_GET/$_POST/$_REQUEST/$_COOKIE/$_SERVER[HTTP_*]/$_FILES/php://input`, `req.query/body/params/headers/cookies`, `request.args/form/json/files`, `@RequestParam/@PathVariable/@RequestBody`, CLI args, env, DB-stored user data (**second-order**), filenames, third-party API responses, LLM output (**LLM05 Improper Output Handling**), webhooks, e-mail, Discord message content.
2. For each source grep downstream usage; follow through helpers/services/models; note sanitisers and whether they match the sink context.
3. **Second-order/stored**: data validated on write but unsafe on read (stored XSS, stored SQLi in `ORDER BY` from DB).
4. Treat LLM output and bot message content as untrusted input to every sink above.

**Database layer**: parameterised SQL/NoSQL is not optional. Review raw ORM queries, dynamic identifiers
(table/column/sort), stored procedures, `LIKE`/`IN` construction, and NoSQL operator injection. See
`16-databases.md` and the engine module for the full database injection/design/loading checks.
