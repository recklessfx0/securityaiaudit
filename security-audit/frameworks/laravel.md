# Laravel (+ Composer ecosystem, Livewire, Inertia, Filament/Nova)

- **Config**: `APP_DEBUG=false`, `APP_ENV=production`, `APP_KEY` set/secret/rotated (leak ⇒ cookie/encryption forgery & historical RCE via unserialize), `.env` not web-reachable, `storage/` & `bootstrap/cache` perms, `php artisan config:cache`, **web root = `public/` only**, Telescope/Debugbar/Horizon/Ignition disabled or auth-gated in prod, `APP_URL` set (host-header poisoning), `TrustProxies`/`TrustHosts` configured.
- **AuthZ**: routes missing `auth`/`can:` middleware; Policies registered & `$this->authorize()` / `Gate::authorize` used in every controller action (not only on `show`); route-model binding without ownership scoping (`scopeBindings()`, `->where('user_id', auth()->id())`); `Route::resource` exposing unused methods; Livewire public properties are **client-controllable** (use `#[Locked]`, authorise in each action); Filament/Nova resource policies; API Resources/`$hidden` for sensitive attributes.
- **Mass assignment**: `$guarded = []`, `$request->all()`, `Model::unguard()`, `create($request->input())`, `forceFill`; use `$fillable` + `$request->validated()`/`safe()->only()`.
- **SQLi**: `DB::raw`, `whereRaw/orderByRaw/selectRaw/havingRaw/groupByRaw` with variables, `DB::statement`, dynamic column names from input (`orderBy($request->sort)` → allowlist), `->where($request->all())`.
- **XSS**: Blade `{!! !!}`, `@php echo`, unescaped JSON in `@json` inside attributes (use `Js::from`), markdown → HTML without purifier.
- **CSRF**: `VerifyCsrfToken::$except` entries, API routes using cookies (Sanctum SPA) need CSRF cookie flow; `SameSite`.
- **Sessions/auth**: throttling (`RateLimiter`, `throttle:` middleware on login/reset/OTP), `password` hashing driver (bcrypt rounds/argon), Fortify/Breeze/Jetstream defaults, Sanctum token abilities, Passport scopes, email verification enforcement (`verified` middleware).
- **Files**: `Storage::disk('public')` exposure, `store()` with client extension, `Storage::download($request->path)` traversal, signed URLs for private files (`temporaryUrl`/`URL::signedRoute`), `storage:link` leaking private data.
- **Deserialisation**: `unserialize` in cache/queue payloads from untrusted stores; queue/Redis exposure; `decrypt()` of user input.
- **Queues/Jobs/Scheduler**: jobs carrying user ids re-authorise; failed-job payloads containing secrets; `schedule:run` cron user.
- **Validation**: `$request->validate` rules for type/size/`exists` scoping (`Rule::exists()->where(...)`), `unique` ignoring; file rules `mimes`+`max`+`image`+`dimensions`.
- **Logging**: `Log::info($request->all())` leaking secrets; `report()` handler; Sentry data scrubbing.
- **Tools**: `composer audit`, `larastan` (level 8), `psalm --taint-analysis`, `enlightn` (`php artisan enlightn`), `semgrep --config p/php`, `phpstan-strict-rules`, `roave/security-advisories`.
