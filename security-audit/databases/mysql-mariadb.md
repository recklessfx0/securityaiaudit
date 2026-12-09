# MySQL / MariaDB

## Detect

`my.cnf`, `mysqld.cnf`, `*.sql` migrations, `mysql`/`mysqldump`, Node `mysql`/`mysql2`, Python
`mysqlclient`/`pymysql`/`aiomysql`, PHP `mysqli`/`pdo_mysql`, Java JDBC `jdbc:mysql`, Docker `mysql`/`mariadb`.

## Authentication, roles, network

- `mysql.user`: no anonymous users, no `%` host for privileged accounts, no blank passwords, no app user with
  `ALL PRIVILEGES`/`GRANT OPTION`/`SUPER`/`FILE`/`PROCESS`.
- `bind-address` not `0.0.0.0` on a public interface; firewall/security group; `require_secure_transport=ON`;
  TLS 1.2+; app uses `ssl-mode=VERIFY_IDENTITY` and a CA.
- Disable `local_infile` unless required; no `LOAD DATA LOCAL INFILE` from user paths.
- Separate migration account; per-service runtime accounts; strong `caching_sha2_password`/`ed25519` auth.

## Schema and design

- InnoDB for transactions/FKs; primary keys; FK columns indexed; unique constraints; `NOT NULL`; `utf8mb4`.
- `DECIMAL` for money; `DATETIME(6)`/`TIMESTAMP` with time zone policy; avoid `ENUM` for evolving domain data.
- Composite indexes follow the leftmost prefix; avoid redundant indexes; index `ORDER BY`/`GROUP BY` paths.
- `TEXT`/`BLOB` out of hot tables; separate large objects; row size and `max_allowed_packet`.
- Soft delete partial indexes (`deleted_at IS NULL`) are not native in MySQL; use generated columns or a
  separate active table/unique strategy.
- Multi-tenant keys and composite unique constraints; test cross-tenant queries.
- Charset/collation consistency; `utf8mb4_0900_ai_ci` vs binary comparisons (case/accents can bypass checks).

## Queries, loading, indexes

- `SELECT *`, missing `LIMIT`, large `OFFSET`, leading wildcard `LIKE`, functions on indexed columns, implicit
  casts, `OR`, `NOT IN`, and filesort/temporary tables are candidates; verify with `EXPLAIN ANALYZE`.
- N+1 in ORMs (Hibernate, Sequelize, TypeORM, Eloquent, ActiveRecord); eager loading/batching.
- Connection pool bounded; `wait_timeout`, `max_execution_time`, `innodb_lock_wait_timeout`; proxy (ProxySQL)
  and read/write split consistency.
- `INSERT ... ON DUPLICATE KEY UPDATE`, `REPLACE INTO` (delete+insert side effects), and `SELECT ... FOR UPDATE`
  scope; transaction isolation (`REPEATABLE READ` gap locks).
- Bulk load with multi-row inserts/`LOAD DATA`; avoid per-row loops.

## Migrations

- Online DDL support varies by version/operation; `ALGORITHM=INPLACE, LOCK=NONE` where possible, otherwise
  gh-ost/pt-online-schema-change with a tested plan.
- `ADD COLUMN NOT NULL` without default/backfill; type changes; index builds on large tables; `DROP`/`TRUNCATE`.
- Expand/contract; dual writes; backfill in batches; rollback/forward-fix; no long transactions.
- Seed data no real credentials/PII.

## Caching and operations

- Redis/Memcached query/object caches: TTL, invalidation on write, tenant/user key scoping, stampede control.
- Backup: `mysqldump`/`mysqlpump`/XtraBackup, binlogs/PITR, encrypted, tested restore, offsite.
- Monitoring: slow query log, Performance Schema (`events_statements_summary_by_digest`), `SHOW PROCESSLIST`,
  `SHOW ENGINE INNODB STATUS`, replication lag, connections, disk, backup age.
- `performance_schema` on; `long_query_time` sane; log rotation.

## Dangerous configuration

`skip-grant-tables`, `local_infile=ON`, `bind-address=0.0.0.0`, `require_secure_transport=OFF` on untrusted
networks, `sql_mode` without `STRICT_*`/`NO_ZERO_DATE`, `secure_file_priv=''`, `FILE` privilege granted,
`log_bin_trust_function_creators=1`, `old_passwords`, `default_authentication_plugin=mysql_native_password`.

## Audit queries (read-only)

```sql
select user, host, plugin, super_priv, file_priv, grant_priv from mysql.user;
show grants for 'app'@'%';
select table_schema, table_name, engine, table_rows from information_schema.tables where table_schema not in ('mysql','information_schema','performance_schema','sys');
select * from sys.schema_unused_indexes;
select * from sys.statements_with_full_table_scans order by total_latency desc limit 20;
show replica status;
```

## Tools

`mysql`, `mysqldump`, `mysqladmin`, `pt-query-digest`, `pt-online-schema-change`, `gh-ost`, `SQLFluff`
(MySQL dialect), `Atlas`, `tbls`, `Schemaspy`; `sqlmap` only against an authorised target.
