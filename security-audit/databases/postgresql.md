# PostgreSQL

## Detect

`postgresql.conf`, `pg_hba.conf`, `*.sql` migrations, `psql`, `pg_dump`, Prisma `provider = "postgresql"`,
Django `ENGINE = django.db.backends.postgresql`, SQLAlchemy/Alembic `postgresql://`, Node `pg`, Python
`psycopg`/`asyncpg`, PHP `pgsql`/`pdo_pgsql`, Docker `postgres` image.

## Authentication, roles, network

- `pg_hba.conf`: no `trust`/`password` for remote app networks; use `scram-sha-256` (or certificate); check
  ordering — the first matching line wins.
- App role is not superuser, not `CREATEDB`/`CREATEROLE`, no `BYPASSRLS`, no `pg_read_all_data`; separate
  migration/DDL role.
- `GRANT ALL`, `WITH GRANT OPTION`, `PUBLIC` privileges on `public` schema, and default `PUBLIC CREATE` are
  findings or at least review items.
- `listen_addresses` not `*` on a public interface; firewall/security group private; TLS `ssl = on`,
  `ssl_min_protocol_version = TLSv1.2`+, valid cert, `sslmode=verify-full` in the app.
- `password_encryption = scram-sha-256`; no shared credentials in code/compose/.env.
- Extensions: review `postgres_fdw`, `dblink`, `plpython`, `pg_cron`, `file_fdw`, `pg_read_server_files`.

## Schema and design

- Primary keys, FKs, unique constraints, `NOT NULL`, check constraints; FK columns indexed (Postgres does not
  auto-index the referencing side).
- `numeric` for money; `timestamptz`; `uuid`/bigint keys; avoid `serial` in new schemas (prefer identity);
  avoid `varchar(255)` cargo cult; bounded text with check constraints where needed.
- Partial indexes for soft delete (`WHERE deleted_at IS NULL`) and hot status filters; `INCLUDE` covering
  indexes for index-only scans; GIN/GiST/BRIN only with a matching query pattern.
- JSONB for schemaless fragments, not for fields you filter/join/constrain; add GIN only when used.
- Partitioning: declarative partitions, default partition, retention; ensure queries include the partition key.
- RLS: `ENABLE ROW LEVEL SECURITY` + `FORCE` for app roles, policies per command, `SET LOCAL` tenant in the
  transaction; test cross-tenant denial. A `SECURITY DEFINER` function needs `SET search_path = pg_catalog, …`.
- `ON DELETE CASCADE` review; soft delete can conflict with unique constraints.

## Queries, loading, indexes

- `SELECT *`, missing `LIMIT`, large `OFFSET`, leading `%LIKE`, functions/casts on indexed columns, `OR`,
  `NOT IN`, and `ORDER BY` without a supporting index are candidates; confirm with `EXPLAIN (ANALYZE, BUFFERS)`
  on representative data.
- N+1 from ORM lazy loading/serializers; use `select_related`/`prefetch_related`, `JOIN`, `IN` batches, or
  `selectinload`; watch Django `only/defer`, SQLAlchemy `lazy=`.
- Connection pool bounded (`max_connections` vs pool × replicas), `pool_timeout`, `statement_timeout`,
  `lock_timeout`, `idle_in_transaction_session_timeout`; PgBouncer transaction mode caveats.
- Long transactions, `FOR UPDATE` scope, deadlock order, advisory locks, and network calls inside transactions.
- Bulk load with `COPY`, `UNNEST`, or multi-row inserts; avoid row-by-row loops in jobs/migrations.
- Autovacuum/analyze: table bloat, dead tuples, stale stats, `last_analyze`/`last_autoanalyze`.

## Migrations

- `CREATE INDEX` on a live table without `CONCURRENTLY`; `ALTER TABLE ... ADD COLUMN ... NOT NULL` without a
  default/backfill; type changes that rewrite the table; `ADD CONSTRAINT ... NOT VALID` then `VALIDATE`.
- Destructive `DROP`/`TRUNCATE`/mass `DELETE`; rename/replace; lock timeouts; migration transaction wrapping.
- Use expand/contract, batched backfills, `CONCURRENTLY`, and a rollback/forward-fix plan.
- Migration role separate from runtime; no superuser in app.

## Caching and operations

- Cache invalidation around writes; Redis TTL for derived query results; stale read tolerance; read replica lag.
- Backups: `pg_dump`/PITR/WAL archiving, encrypted, tested restore; `pg_basebackup`; offsite immutable copy.
- Monitoring: `pg_stat_statements`, `pg_stat_activity`, `pg_locks`, `pg_stat_replication`, `pg_stat_database`,
  slow log (`log_min_duration_statement`), `pgbadger`; alert on connections, replication lag, disk, backup age.

## Dangerous configuration

`trust` auth, `ssl = off`, `password_encryption = md5`, `listen_addresses = '*'` with public exposure,
`fsync = off`/`full_page_writes = off` (data loss), `logging_collector` off, `log_statement = 'none'` with no
other audit, `shared_preload_libraries` without review, `search_path` including a user-writable schema.

## Audit queries (read-only)

```sql
select rolname, rolsuper, rolcreaterole, rolcreatedb, rolbypassrls from pg_roles order by rolsuper desc;
select grantee, table_schema, table_name, privilege_type from information_schema.role_table_grants where grantee not in ('postgres');
select schemaname, tablename, indexname, indexdef from pg_indexes where schemaname not in ('pg_catalog','information_schema');
select relname, n_live_tup, n_dead_tup, last_autovacuum, last_autoanalyze from pg_stat_user_tables order by n_dead_tup desc limit 20;
select query, calls, mean_exec_time, rows from pg_stat_statements order by mean_exec_time desc limit 20;
select pid, state, wait_event_type, wait_event, query from pg_stat_activity where state <> 'idle' order by query_start;
```

## Tools

`psql`, `pg_dump`/`pg_restore`, `pgbadger`, `pg_stat_statements`, `SQLFluff` (PostgreSQL dialect), `Squawk`
(migration linter), `Atlas`, `tbls`, `Schemaspy`; `sqlmap` only against an authorised target.
