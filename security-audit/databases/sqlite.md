# SQLite

## Detect

`*.sqlite`, `*.sqlite3`, `*.db`, `DATABASE_URL=sqlite://`, Python `sqlite3`, Node `better-sqlite3`/`sqlite3`,
PHP `pdo_sqlite`, Go `mattn/go-sqlite3`, `modernc.org/sqlite`, mobile app bundles.

## Security and deployment

- File permissions: database, `-wal`, `-shm`, and backups are not world-readable; app user only. A web-served
  `.sqlite`/`.db` is a critical exposure — verify DocumentRoot/static rules.
- No secrets/PII in a shipped mobile/desktop database; treat it as public if the app is distributable.
- Encryption: SQLite has no native at-rest encryption; use SQLCipher or full-disk encryption, and document key
  management. Never put the key in the app binary or a public repo.
- `PRAGMA` review: `journal_mode`, `synchronous`, `foreign_keys`, `trusted_schema`, `secure_delete`,
  `query_only`, `busy_timeout`, `temp_store`.
- `ATTACH DATABASE` with user input; `load_extension()`; `readfile()`/`writefile()` (CLI); virtual tables;
  `PRAGMA`/`VACUUM INTO` path writes.
- Web apps with SQLite need WAL/busy timeout and a single-writer plan; concurrent writes can cause lock errors
  and DoS.

## Schema and design

- `PRIMARY KEY` (prefer `INTEGER PRIMARY KEY` or UUID), FKs with `PRAGMA foreign_keys=ON` (off by default),
  indexes on FK columns, unique constraints, `NOT NULL`, `CHECK`.
- Type affinity: SQLite accepts almost anything; use `STRICT` tables on modern versions and explicit checks.
- `NUMERIC` for money is still floating-point in SQLite; store integer minor units or text decimal with checks.
- Dates as ISO-8601 text/Unix integers with a documented convention; `datetime()` comparisons.
- JSON1 only where needed; generated columns + indexes for filtered JSON fields.
- Soft delete/partial indexes supported; test query plans with `EXPLAIN QUERY PLAN`.

## Queries, loading, migrations

- `SELECT *`, missing `LIMIT`, large `OFFSET`, `LIKE '%x%'`, functions on indexed columns, temp B-trees,
  `OR`, and `NOT IN` candidates; verify with `EXPLAIN QUERY PLAN`.
- N+1 in mobile/desktop ORMs; batch/bulk transactions; prepared statements.
- Migrations: `PRAGMA user_version` or a migrations table, idempotent, backup before destructive changes;
  `ALTER TABLE` limitations require table rebuilds — test with data.
- `VACUUM`/`ANALYZE`/`PRAGMA optimize`; WAL checkpointing; file growth and free pages.
- Backup: online backup API or `VACUUM INTO`; test restore; don't copy a live WAL database without care.

## Caching

SQLite is often the local cache/source of truth. Review cache invalidation between the local DB and server,
sync conflicts, stale auth/entitlement data, and whether PII is duplicated locally without retention/deletion.

## Dangerous patterns

`PRAGMA foreign_keys=OFF`, `trusted_schema=ON` with untrusted SQL, `load_extension` enabled,
`journal_mode=OFF`/`synchronous=OFF` (data loss), DB file in webroot, world-readable file, unencrypted mobile DB
with PII, dynamic SQL built from user input.

## Audit commands

```bash
sqlite3 app.db ".tables"
sqlite3 app.db ".schema"
sqlite3 app.db "PRAGMA integrity_check; PRAGMA foreign_key_check; PRAGMA journal_mode; PRAGMA synchronous;"
sqlite3 app.db "EXPLAIN QUERY PLAN SELECT ...;"
sqlite3 app.db "SELECT name, sql FROM sqlite_master WHERE type='index';"
```

## Tools

`sqlite3`, `sqlite-utils`, `SQLFluff` (SQLite dialect), `tbls`, `Schemaspy`; inspect mobile/desktop DB copies
only with the owner's authorisation.
