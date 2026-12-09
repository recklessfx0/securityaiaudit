# Python (Flask, Django, FastAPI, py-cord/Discord bots, scripts, ML)

## Sink grep
```
grep -RInE "\b(eval|exec|compile|__import__|pickle\.loads?|cPickle|marshal\.loads|yaml\.load\(|shelve|subprocess\.(run|Popen|call|check_output)|os\.(system|popen)|shell\s*=\s*True|input\(|render_template_string|Template\(|Markup\(|mark_safe|\|safe|\.format\(|f\"[^\"]*(SELECT|INSERT|UPDATE|DELETE)|execute\(|executemany\(|raw\(|extra\(|RawSQL|text\(|requests\.(get|post)|urllib|httpx|aiohttp|verify\s*=\s*False|tempfile\.mktemp|open\(|send_file|send_from_directory|zipfile|tarfile\.extract|jwt\.decode|random\.|hashlib\.(md5|sha1)|assert |DEBUG\s*=\s*True|SECRET_KEY|ALLOWED_HOSTS\s*=\s*\[.\*)" --include=*.py .
```
## High-yield patterns
- **SQLi**: f-strings/`%`/`.format` into `cursor.execute`; asyncpg/psycopg with string-built SQL; Django `.raw()/.extra()/RawSQL`; SQLAlchemy `text(f"...")`. Use bound params (`$1` asyncpg, `%s` psycopg with tuple).
- **Deserialisation**: `pickle.loads` on network/DB/cache/Redis data, `yaml.load` w/o `SafeLoader`, `torch.load` (weights_only=True!), `joblib`, `numpy.load(allow_pickle=True)`.
- **Command injection**: `shell=True`, f-string commands, `os.system`. Use arg lists + `shlex`.
- **SSTI/XSS**: `render_template_string(user)`, `Markup()`, Jinja autoescape off, Django `mark_safe`, `|safe`.
- **SSRF**: `requests.get(user_url)`; also follow redirects; block private ranges after DNS resolve.
- **Path traversal**: `open(os.path.join(base, user))` (absolute path overrides!), `send_file(user)`, `zipfile.extractall` (zip-slip), `tarfile` (use `filter='data'`).
- **Auth**: Flask `SECRET_KEY` default/weak, session cookie flags, Django `DEBUG=True`, `ALLOWED_HOSTS=['*']`, `CSRF_EXEMPT`, `@login_required` missing on views, DRF `permission_classes=[AllowAny]`/default permissions, `fields='__all__'` serializers (mass assignment), FastAPI endpoints without `Depends(auth)`, JWT `decode(..., options={"verify_signature": False})`.
- **Async/races**: check-then-act on balances in async handlers; asyncpg transactions w/o `FOR UPDATE`; global mutable state shared between requests/guilds.
- **Randomness**: `random` for tokens → `secrets`. **Timing**: `==` on secrets → `hmac.compare_digest`.
- **Regex DoS** with `re` on user input; `int()/float()` on untrusted large strings, `json` depth; Pillow decompression bombs (`Image.MAX_IMAGE_PIXELS`).
- **Discord bots (py-cord/discord.py)**: token in code/logs; slash-command permission checks (`default_member_permissions`, `@commands.has_permissions` actually enforced + server-side role checks); unvalidated user mentions (`allowed_mentions=AllowedMentions.none()`); interaction custom_id trust (users can't forge but encode state in custom_id w/o signature = tampering via stale components); message content to LLM/prompts (LLM01); `eval` admin commands; webhooks URLs leaked; unbounded `fetch`/DB scans per command; cross-guild data leakage in shared tables (guild_id scoping); rate-limit/backoff; privileged intents minimal; phishing/URL handling & perceptual-hash pipelines: bound image size/dimensions, decode in sandbox, SSRF on image fetch, DoS on hash computation.
- **Postgres/asyncpg**: least-priv role, SSL, pool limits, prepared statements, no `COPY ... PROGRAM`, RLS where multi-tenant.

## Tools
`bandit -r . -ll` · `semgrep --config p/python --config p/django --config p/flask --config p/owasp-top-ten` · `pip-audit` · `ruff --select S` (flake8-bandit rules) · `mypy --strict` · `pyre/pysa` taint analysis · `vulture` (dead code) · `django-check --deploy` (`python manage.py check --deploy`).
