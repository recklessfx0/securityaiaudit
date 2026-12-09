# ClickHouse

## Detect

`clickhouse-client`, `clickhouse-server`, `config.xml`/`users.xml`, `clickhouse` Python/Node/Go drivers, DDL
files, Docker `clickhouse`, materialised views, Kafka/MySQL/PostgreSQL engines.

## Security and network

- `users.xml`/RBAC: per-service users, no `default` user without password, no `access_management` for app,
  quotas, readonly where appropriate; `SHOW GRANTS`.
- `listen_host` private; no public 8123/9000; TLS for HTTP/native; firewall; reverse proxy auth.
- `default_profile`/`readonly`; row policies and column-level grants for multi-tenant data; `SET` restrictions.
- External table engines (`MySQL`, `PostgreSQL`, `S3`, `URL`, `Kafka`) can read/write external systems; review
  credentials, network, and injection.
- `file()`/`url()`/`s3()` table functions with user input (SSRF/local file read); disable/limit.
- Audit log (`system.query_log`, `system.session_log`) retention and access; no secrets in query text.

## Schema and design

- `ORDER BY` is the primary index: choose columns by real filters and cardinality; `PARTITION BY` for retention/
  pruning; avoid too many partitions and tiny parts.
- `LowCardinality`, `Nullable` only where needed, `DateTime64`, `Decimal` for money, `UUID`/`String` keys.
- ReplacingMergeTree/collapsing/aggregating engines for state; deduplication semantics and `FINAL` cost.
- Materialised views: target table, aggregation correctness, backfill; Kafka engine exactly-once caveats.
- Multi-tenancy: tenant in `ORDER BY`/partition; row policies; test cross-tenant queries.
- TTL for retention; codecs/compression; large strings; arrays/maps.

## Queries and loading

- `SELECT *`, no `LIMIT`, `FINAL`, unbound `IN`, high-cardinality `GROUP BY`, `ORDER BY` without index prefix,
  `LIKE '%x%'`, functions on key columns; `EXPLAIN`/query_log.
- Insert batching: many small inserts create too many parts; use large batches/async inserts; backpressure.
- Distributed tables: shard key, `GLOBAL` joins, `IN`/`JOIN` memory, `max_memory_usage`, spill to disk.
- Read-only user for audits; `max_execution_time`, `max_result_rows`, quotas; avoid `SYSTEM` commands.
- N+1 from app loops; use batch inserts and aggregate queries.

## Operations

- `system.parts`, `system.merges`, `system.mutations`, `system.replicas`, `system.query_log`, `system.errors`;
  disk, memory, CPU, replication lag, part counts, mutation backlog.
- Backups (`BACKUP`/`clickhouse-backup`), restore test, replica/failover, keeper coordination.
- Schema migrations: versioned DDL, online changes, `ON CLUSTER`, rollback.

## Dangerous configuration

Public 8123/9000, default user/no password, `access_management` on app, `file`/`url`/`s3` table functions with
user input, external engines with embedded passwords, no backups, `FINAL`/unbounded scans on huge tables,
mutations without review.

## Audit queries (read-only)

```sql
SHOW USERS; SHOW ROLES; SHOW GRANTS FOR app;
SELECT * FROM system.settings WHERE name IN ('max_memory_usage','max_execution_time','readonly');
SELECT database, table, sum(bytes_on_disk), count() FROM system.parts WHERE active GROUP BY database, table ORDER BY 3 DESC LIMIT 20;
SELECT query, query_duration_ms, memory_usage FROM system.query_log ORDER BY query_duration_ms DESC LIMIT 20;
SELECT * FROM system.replicas;
```

## Tools

`clickhouse-client`, `clickhouse-backup`, `clickhouse-local` for offline files, `tbls` (ClickHouse support where
available), IaC scanners; never run `SYSTEM`/`OPTIMIZE`/mutations on production without permission.
