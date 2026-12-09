# SQL & Databases (MySQL/MariaDB, PostgreSQL, SQLite, MongoDB, Redis)

- **Schema/migrations**: sensitive columns encrypted/hashed; constraints (UNIQUE, CHECK ≥0 for balances), FK integrity; no default admin rows with known passwords in seed files/migrations/dumps.
- **Access**: app role least-privilege (no `SUPERUSER`, `FILE`, `CREATE ROLE`, DDL in runtime), separate migration role; PostgreSQL **RLS** for multi-tenant; revoke `PUBLIC` on schema; no remote root; TLS enforced.
- **Queries**: parameterised only; dynamic identifiers via allowlist; `LIKE` wildcard escaping; `LIMIT` caps; `ORDER BY` allowlist; stored procedures with dynamic SQL (`EXECUTE format('%I')` for identifiers, `%L` literals).
- **Atomicity**: `UPDATE t SET bal = bal - $1 WHERE id=$2 AND bal >= $1`, `SELECT … FOR UPDATE`, serialisable where needed; idempotency table with UNIQUE key.
- **Postgres**: `COPY … PROGRAM`, `pg_read_file`, `lo_import`, `dblink`, extension allowlist, `search_path` hijack in SECURITY DEFINER functions (set `search_path`), `pg_hba.conf` (scram-sha-256, no `trust`).
- **MySQL/MariaDB**: `local_infile=0`, `secure_file_priv`, `sql_mode` strict, `skip_name_resolve`, no anonymous users, `validate_password`.
- **SQLite**: file perms, not in webroot, `PRAGMA trusted_schema=OFF` for untrusted DBs.
- **MongoDB**: auth on, bind private, operator injection (`$where`, `$ne`), schema validation; **Redis**: `requirepass/ACL`, bind localhost, disable `CONFIG/DEBUG/MODULE` for app users, don't store sessions/tokens unhashed if sensitive, no `FLUSHALL` rights.
- **Backups**: encrypted, access-controlled, restore-tested, not in webroot (check `*.sql`, `*.sql.gz`, `dump*`).
- Tools: `sqlmap` (staging only), `sqlfluff`, `pgaudit`, `pg_stat_statements`, `mysqltuner`, `sqlcheck`.
