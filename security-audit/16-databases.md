# 16 — Database audit: design, structure, loading, caching, security, operations

A database is part of the attack surface and the performance surface. This module is the cross-cutting
method; `databases/<engine>.md` has engine-specific checks. Load both when a database is detected.

## 1. Inventory first

Record in `inventory.md` / `inventory.json`:

- engines and versions (PostgreSQL, MySQL/MariaDB, SQLite, SQL Server, Oracle, MongoDB, Redis/Valkey,
  Elasticsearch/OpenSearch, Cassandra/Scylla, DynamoDB, ClickHouse, Neo4j, …);
- schema and migration files, ORM models, seeders, fixtures, dumps and local database files;
- connection strings/config, pool settings, TLS, replicas, read/write split, connection proxies;
- caches (Redis, Memcached, HTTP/CDN, ORM second-level, query cache) and what is cached;
- who can reach the database (internet, app network, admin VPN), backup and monitoring paths.

`audit.py modules` detects engines and loads the relevant files. `audit.py db <target>` runs the static
database candidate checks and writes `db-audit.json` / `db-audit.md`; those are hypotheses, not findings.
Every candidate must go through REFUTE and be recorded with `audit.py new-finding`.

## 2. Schema and data design

- Every table has a primary key; foreign keys are declared and indexed; uniqueness is enforced by constraints,
  not only application checks.
- Types match the data: integer/uuid keys, `numeric`/`decimal` for money (never float), timezone-aware
  timestamps, bounded strings, JSON only for genuinely schemaless data.
- Nullability is deliberate; `NOT NULL` plus defaults where appropriate; no “magic” sentinel values.
- Normalise until it hurts, denormalise with a reason; document materialised views and derived tables.
- Soft delete (`deleted_at`) needs partial indexes, uniqueness that accounts for it, and a purge policy.
- Multi-tenancy: a tenant/owner key on every tenant-owned row, composite constraints, and enforcement in
  queries, RLS, or a proven central layer. Never trust tenant IDs from the client.
- Audit columns (`created_at`, `updated_at`, `created_by`) and immutable history for sensitive changes.
- Cascades are explicit and reviewed; `ON DELETE CASCADE` can erase evidence or too much data.
- Large objects/blobs live in object storage when possible; if in the DB, separate tables and lifecycle rules.
- Partitioning/sharding must match query and retention patterns; it is not a substitute for indexes.

## 3. Query and loading behaviour

- No unbounded reads on user-facing paths: pagination, keyset pagination for large offsets, hard limits,
  and a maximum page size enforced server-side.
- Avoid `SELECT *`; select only needed columns, especially for wide tables and BLOBs.
- N+1: eager-load/join/batch where the ORM would otherwise issue a query per row. Lazy loading is a risk in
  serializers and templates.
- Bulk operations: batched inserts/`COPY`/`UNNEST`/bulk APIs; avoid row-by-row loops in migrations and jobs.
- Indexes follow real predicates: foreign keys, tenant filters, status/time columns, unique keys, partial
  indexes for soft deletes. Verify with `EXPLAIN`/`EXPLAIN ANALYZE` on representative data.
- Watch functions and casts on indexed columns, leading wildcards, `OR` across columns, `NOT IN`, implicit
  casts, and low-selectivity indexes; these turn scans into full table scans.
- Connection pool: bounded size, acquisition timeout, idle/lifetime settings, per-instance math; a pool is
  not a rate limiter.
- Statement/lock/idle timeouts, query cancellation, retry with jitter, and backpressure for heavy endpoints.
- Locking/transactions: shortest possible transaction, consistent lock order, `FOR UPDATE` only where needed,
  idempotency keys and unique constraints for money/credits/stock; no network calls inside a transaction.

## 4. Caching

- What is cached, where, for how long, and who invalidates it? Write it down. A cache without TTL and
  invalidation is a correctness and data-leak bug waiting to happen.
- Keys: stable, namespaced, tenant/user-scoped, no collisions; never put raw secrets or unescaped user input
  into keys. Avoid `KEYS *`/`SCAN` on production hot paths.
- TTL/jitter, negative caching, cache stampede protection (single-flight/lock), and fallback when the cache is
  down. Fail-open vs fail-closed is a security decision.
- Sensitive data: sessions, tokens, PII, card data, and authorization decisions must not leak across users or
  be cached longer than the source of truth. Prefer server-side sessions/opaque tokens where appropriate.
- Invalidation on write, delete, role change, password reset, tenant move, and permission change. Test it.
- Redis/Valkey/Memcached exposure: auth, TLS, bind address, protected mode, dangerous commands, eviction,
  persistence, and separation from the application network.
- HTTP/CDN caching: `Cache-Control`, `Vary`, `private`/`no-store` on authenticated responses, cache-key
  poisoning, and purge authority.

## 5. Database security

- Authentication: unique per-service accounts, strong secrets/credentials from a secret manager, MFA for
  humans, no shared root/superuser in the application, no default/blank passwords.
- Least privilege: separate migration/DDL accounts from runtime accounts; schema/table/column grants; no
  `GRANT ALL`, `WITH GRANT OPTION`, public schema write, or broad `FILE`/`COPY PROGRAM`/shell privileges.
- Network: private network/security groups, no public bind (`0.0.0.0`) unless explicitly required, firewall
  allowlists, TLS required for app and replication, certificate validation on.
- Encryption: at rest (disk/volume/TDE), in transit, backups, replicas; KMS key ownership and rotation;
  application-level encryption only with a documented key lifecycle.
- Row/tenant isolation: RLS policies, tenant-scoped roles, `SET LOCAL` per transaction, and tests that a
  cross-tenant query fails. Never rely on a `WHERE tenant_id = ?` that one endpoint forgot.
- Injection: parameterised queries for SQL and NoSQL operators; never concatenate identifiers/values;
  allowlist dynamic column/table names; block `$where`, `$regex`, operator injection, and unsafe ORM raw APIs.
- Data protection: classify PII/payment/health data, minimise, mask in logs, retention/deletion, backup
  encryption, no production data in dev/test without anonymisation.
- Auditing: auth failures, DDL, privilege changes, sensitive reads/writes, backup/restore, and admin access;
  logs tamper-resistant, access-controlled, and free of secrets.
- Backups: encrypted, tested restores, offsite/immutable copies, retention, access control, and a restore drill.

## 6. Migrations and change safety

- Migrations are versioned in git, reviewed, idempotent where practical, and have a rollback/forward-fix plan.
- Destructive operations (`DROP`, `TRUNCATE`, mass `DELETE`, column type changes) need an explicit data-loss
  review, backup, and a staged rollout.
- Locking: PostgreSQL `CREATE INDEX CONCURRENTLY`, online DDL or gh-ost/pt-osc for MySQL, batched backfills,
  short lock timeouts, and deploy windows for rewrites.
- `ADD COLUMN ... NOT NULL` needs a default/backfill strategy; `ALTER TYPE`/`RENAME` can break old app versions.
- Expand/contract for zero-downtime changes: add new → dual-write/backfill → switch reads → remove old.
- Seed/fixture data must not contain real credentials or PII; migrations must not depend on local state.

## 7. Operations and resilience

- Monitoring: slow query log/`pg_stat_statements`/Performance Schema, lock waits, replication lag, disk,
  connections, cache hit rate, error rate, backup age, and restore tests.
- Capacity: growth, autovacuum/bloat, index bloat, WAL/binlog, temp files, connection exhaustion, and hot
  partitions.
- HA: replicas, failover, split-brain handling, read-after-write consistency, retry/idempotency, and tested
  failover runbooks.
- Maintenance: vacuum/analyze, statistics, index rebuild, retention/purge jobs, archival, and safe deletion.
- Incident-ready: who can access the DB, how to rotate credentials, how to restore, how to kill a runaway
  query, and how to preserve evidence.

## 8. Evidence standard for database findings

Each finding needs:

- the engine and version (or “unknown, verify”);
- `file:line` for schema/migration/query/config, or the exact live query/config path;
- the data flow or configuration path (who controls it, what check is missing);
- preconditions (network position, role, tenant, feature flag);
- impact (data exposure, integrity, availability, cost, compliance);
- refutation (constraint/index/RLS/pool/timeout actually present?);
- the smallest safe fix (constraint, index, query rewrite, role grant, TLS, TTL/invalidation, migration plan);
- a regression test (constraint test, query plan check, cross-tenant test, cache invalidation test).

Never run destructive SQL, `EXPLAIN ANALYZE` on production without permission, `KEYS *`, `FLUSHALL`, or
credential tests against live systems. For live database review, use a read-only replica/role and the
authorised window from `12-dynamic-testing-wstg.md`.

## 9. Engine modules

| Engine | Module |
|---|---|
| PostgreSQL | `databases/postgresql.md` |
| MySQL / MariaDB | `databases/mysql-mariadb.md` |
| SQLite | `databases/sqlite.md` |
| SQL Server | `databases/sqlserver.md` |
| Oracle | `databases/oracle.md` |
| MongoDB | `databases/mongodb.md` |
| Redis / Valkey / Memcached | `databases/redis-valkey.md` |
| Elasticsearch / OpenSearch | `databases/elasticsearch-opensearch.md` |
| Cassandra / Scylla | `databases/cassandra-scylla.md` |
| DynamoDB | `databases/dynamodb.md` |
| ClickHouse | `databases/clickhouse.md` |
| Neo4j | `databases/neo4j.md` |

## 10. Tooling

`audit.py db` is the built-in static pass. Optional external tools are listed under `database`/`cache` in
`tooling/tools.json` and are **consent-first**: SQLFluff, Squawk, Atlas, Prisma, Drizzle, Alembic, Flyway,
Liquibase, Sqitch, dbmate, tbls, psql, mysql, sqlite3, sqlcmd, sqlpackage, mongosh, redis-cli, valkey-cli,
cqlsh, clickhouse-client, pg_dump, pt-query-digest, pgbadger, Schemaspy, sqlmap (authorised targets only).
Show the plan (`audit.py scan --plan`) and ask the owner before running any of them.
