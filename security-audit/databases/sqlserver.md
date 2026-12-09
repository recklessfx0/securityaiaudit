# SQL Server

## Detect

`*.sql` migrations, `appsettings*.json`, EF Core migrations, `sqlcmd`, `sqlpackage`, `Microsoft.Data.SqlClient`,
`System.Data.SqlClient`, JDBC `jdbc:sqlserver`, Docker `mssql`.

## Authentication, roles, network

- Windows/Entra auth or strong SQL logins; no `sa` in the app, no blank/default passwords, no shared accounts.
- Least privilege: `db_datareader`/`db_datawriter` only where needed; separate migration/DDL account; no
  `sysadmin`/`securityadmin`/`CONTROL SERVER` for the app; review `EXECUTE AS`/`IMPERSONATE`.
- `xp_cmdshell` disabled; `Ole Automation`, `xp_regread`, `xp_dirtree`, `xp_fileexist`, `BULK INSERT` and
  `OPENROWSET` reviewed; CLR enabled only with signed assemblies.
- TLS enforced (`Force Encryption`), certificate trusted, no `TrustServerCertificate=True` in production.
- Network private; no public 1433; firewall allowlist; TDE/BitLocker/Always Encrypted for sensitive data.

## Schema and design

- Primary keys, FKs (indexed), unique constraints, `NOT NULL`; avoid `sql_variant`/`datetime`; use
  `datetime2`/`datetimeoffset`, `decimal` for money, `nvarchar` with lengths, `uniqueidentifier`/bigint keys.
- `rowversion` for concurrency; soft-delete filtered indexes; included columns/covering indexes; columnstore
  for analytics.
- Temporal tables/audit tables for sensitive changes; RLS/tenant predicates for multi-tenancy; test them.
- `MERGE` pitfalls (concurrency, trigger side effects); `OUTPUT` clauses; `SCOPE_IDENTITY`.
- Encryption: TDE, Always Encrypted for PII/payment, key/certificate backup, column encryption.

## Queries, loading, indexes

- `SELECT *`, missing `TOP`/pagination, `OFFSET` large, `LIKE '%x%'`, functions on indexed columns, implicit
  conversions, parameter sniffing, `OPTION (RECOMPILE)` as a band-aid.
- N+1 in EF Core/ORMs; `Include`/projection/batching; avoid lazy loading in serializers.
- Connection pool, command timeout, `MAXDOP`, lock escalation, deadlocks, blocking chains; `READ_COMMITTED_SNAPSHOT`.
- `sp_whoisactive`/Query Store/Extended Events for slow queries and waits.
- Bulk load with `SqlBulkCopy`/`bcp`; batched deletes; index maintenance/statistics.

## Migrations

- Expand/contract; `ADD COLUMN NOT NULL` with default/backfill; online index operations (Enterprise) or
  maintenance windows; lock/blocking review; `DROP`/`TRUNCATE` and type changes need backups.
- EF Core `dotnet ef migrations script --idempotent`; review generated SQL, not just the model.
- No `sa`/sysadmin migration account; migration history table access controlled.

## Caching and operations

- Redis/query cache invalidation; EF second-level cache (if used); `READ_COMMITTED_SNAPSHOT`/tempdb.
- Backups: full/diff/log, encryption, `RESTORE VERIFYONLY`, offsite/immutable, tested restore; backup of
  certificates/TDE keys.
- Monitoring: Query Store, wait stats, blocking, deadlocks, error log, SQL Agent jobs, disk, backup age.

## Dangerous configuration

`xp_cmdshell=1`, `sa` enabled with weak password, public 1433, `TrustServerCertificate=True`,
`Integrated Security` with over-privileged service account, `clr enabled=1` with unsigned assemblies,
`Ole Automation Procedures=1`, `Ad Hoc Distributed Queries=1`, `cross db ownership chaining=1`,
`remote admin connections=1` without need, `BUILTIN\Administrators` sysadmin.

## Audit queries (read-only)

```sql
select name, is_disabled, type_desc from sys.server_principals where type in ('S','U','G');
select r.name, m.permission_name, m.state_desc from sys.server_role_members rm join sys.server_principals r on r.principal_id=rm.role_principal_id join sys.server_principals m on m.principal_id=rm.member_principal_id;
select name, value_in_use from sys.configurations where name in ('xp_cmdshell','clr enabled','Ole Automation Procedures','Ad Hoc Distributed Queries','cross db ownership chaining');
select database_id, name, state_desc, recovery_model_desc from sys.databases;
select * from sys.dm_exec_query_stats order by total_elapsed_time desc;
```

## Tools

`sqlcmd`, `sqlpackage`, `SQLFluff` (T-SQL dialect), `tbls`, `Schemaspy`, `EF Core` migration scripts; `sqlmap`
only against an authorised target.
