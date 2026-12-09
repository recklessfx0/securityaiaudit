# PHP (incl. custom MVC frameworks, WordPress, Laravel, Q2A-style apps)

## Sources
`$_GET $_POST $_REQUEST $_COOKIE $_FILES $_SERVER['HTTP_*','REQUEST_URI','PHP_SELF','QUERY_STRING'] php://input getallheaders() $argv`, DB-stored data, `$_ENV`, third-party API JSON.

## Sink grep (run all, then trace)
```
grep -RInE "\b(eval|assert|create_function|call_user_func(_array)?|preg_replace\s*\(.*/e|unserialize|include(_once)?|require(_once)?|system|exec|shell_exec|passthru|popen|proc_open|pcntl_exec|mail|file_put_contents|file_get_contents|fopen|readfile|move_uploaded_file|copy|rename|unlink|rmdir|extract|parse_str|\$\$[a-z]|simplexml_load|DOMDocument|curl_setopt|header\s*\(|setcookie|session_id|mysqli_query|->query\(|->exec\(|PDO::|\$wpdb->(query|get_)|DB::raw|whereRaw|orderByRaw|selectRaw|htmlspecialchars|strip_tags|addslashes|mysql_escape|md5\(|sha1\(|rand\(|mt_rand|uniqid|phpinfo|var_dump|print_r|error_reporting|display_errors|ini_set)\b" --include=*.php --include=*.phtml --include=*.inc .
```
## High-yield bug patterns
- **SQLi**: `"... WHERE id = $id"`, `.$_GET[..].`, `LIKE '%$q%'`, `ORDER BY $sort`, `IN ($ids)` (use placeholders per item), PDO with `ATTR_EMULATE_PREPARES` + multi-statements, `addslashes`/`mysql_real_escape_string` as the only defence (charset/GBK bypass, numeric context).
- **Type juggling**: `==` with hashes (`0e123…`), `in_array($x,$arr)` without `true`, `strcmp()===0` with arrays, `switch` loose compare, `md5($a)==md5($b)`; JSON `"true"`/`0` coercions in auth. Use `===`, `hash_equals`, `declare(strict_types=1)`.
- **File inclusion/RCE**: `include $page`, `include $_GET['p'].'.php'` (null-byte irrelevant ≥5.3 but traversal not), `allow_url_include`, PHAR deserialisation via `file_exists/is_file/getimagesize` on `phar://`, `unserialize` of cookies/DB.
- **Uploads**: trusting `$_FILES['type']`/extension; `.php5/.phtml/.phar/.htaccess` upload; `getimagesize` only (polyglots); store in webroot; use `finfo`, re-encode images (GD/Imagick), random name, outside webroot, no-exec.
- **XSS**: `echo $var` (use `htmlspecialchars($v, ENT_QUOTES|ENT_SUBSTITUTE, 'UTF-8')`), `$_SERVER['PHP_SELF']` in forms, JSON in `<script>` without `JSON_HEX_*`, `strip_tags` as sanitiser.
- **Sessions/CSRF**: `session_regenerate_id(true)` on login, cookie params, missing CSRF tokens on POST/DELETE, tokens compared with `==`.
- **Mass assignment / `extract($_POST)` / `$$var` / `parse_str($q)` without result array** → variable overwrite.
- **Header/mail injection**: `mail()` with user headers; `header("Location: ".$_GET[..])`.
- **Error handling**: `@` suppression, `display_errors=1`, `or die(mysqli_error())`, `var_dump` leftovers, `phpinfo()` files.
- **Crypto**: `md5/sha1` for passwords, `rand()` tokens, `mcrypt`, ECB, static IVs; use `password_hash(PASSWORD_ARGON2ID|BCRYPT)`, `random_bytes`, `sodium_*`.
- **SSRF/curl**: `CURLOPT_FOLLOWLOCATION`, `CURLOPT_SSL_VERIFYPEER=false`, `file_get_contents($url)` with user URL (also reads `file://`, `php://`, `gopher://` if allowed) → restrict `CURLOPT_PROTOCOLS`, resolve+check IP.
- **Custom MVC specifics**: router → controller param binding (`$method = $_GET['action']; $this->$method()` = arbitrary method call), view rendering with `extract()`, autoloader path from input, base-controller auth hook bypass (public methods inheriting no auth), `.htaccess` rewrite exposing `app/`, `config/`, `storage/`, `vendor/` — verify DocumentRoot = `public/` only; CSRF/CSP/rate-limit are probably hand-rolled → review each; "model->save($_POST)" patterns; templating without default escaping.

## php.ini / runtime review
`expose_php=0 display_errors=0 log_errors=1 allow_url_fopen=0(if possible) allow_url_include=0 open_basedir=… disable_functions=… session.use_strict_mode=1 session.cookie_httponly=1 session.cookie_secure=1 session.cookie_samesite=Lax session.use_only_cookies=1 file_uploads limits, upload_max_filesize/post_max_size, max_input_vars, memory_limit, opcache.*`.

## Tools
`composer audit` · `phpstan` (level 8+, `--level=max`, `phpstan/phpstan-strict-rules`) · `psalm --taint-analysis` (best free PHP taint tracker) · `semgrep --config p/php --config p/owasp-top-ten` · `phpcs --standard=Security` · `progpilot` · `rector` (modernise) · `local-php-security-checker` · `wpscan`/`patchstack` for WP.
