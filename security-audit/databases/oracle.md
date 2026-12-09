# Oracle

## Detect

`tnsnames.ora`, `sqlnet.ora`, `ojdbc*.jar`, `cx_Oracle`/`oracledb`, `Oracle.ManagedDataAccess`, PL/SQL,
`sqlplus`, `expdp`/`impdp`, JDBC `jdbc:oracle`.

## Authentication, roles, network

- No default accounts (`scott/tiger`, `system/manager`, `sys/change_on_install`), no app user with `DBA`,
  `SYSDBA`, `SYSOPER`, `CREATE ANY`, `ALTER ANY`, `DROP ANY`, `SELECT ANY TABLE`, `EXECUTE ANY PROCEDURE`.
- Profiles: password limits, lockout, expiry; no shared schema accounts; separate migration account.
- `sqlnet.ora`: `SQLNET.ENCRYPTION_*`/`SQLNET.CRYPTO_CHECKSUM_*` required; TLS (`TCPS`) for app/replication;
  no `SQLNET.AUTHENTICATION_SERVICES=(NONE)` unless intentional.
- Listener: private network, no public 1521, listener password/administration restricted, `VALID_NODE_CHECKING`.
- Database links (`CREATE DATABASE LINK`) and `UTL_HTTP`/`UTL_TCP`/`UTL_FILE`/`DBMS_SCHEDULER` reviewed.

## Schema and design

- Primary keys, FKs (indexed — Oracle does not auto-index referencing columns), unique constraints, `NOT NULL`;
  `NUMBER`/`TIMESTAMP WITH TIME ZONE`; avoid `LONG`/`LONG RAW`; `VARCHAR2(n CHAR)`; `CLOB`/`BLOB` out of hot tables.
- `NUMBER(p,s)` for money; no float for currency; check constraints; virtual columns; identity columns.
- Indexes: B-tree, bitmap (low cardinality, not OLTP hot), function-based, descending, invisible; index
  partitioning; avoid redundant indexes.
- Partitioning by range/list/hash; local/global indexes; interval partitioning; retention.
- RLS (`DBMS_RLS`) for tenant isolation; VPD policies; test cross-tenant access.
- Auditing: unified auditing policies for DDL, privilege changes, sensitive tables; `AUDIT_TRAIL` review.

## Queries, loading, indexes

- `SELECT *`, no `ROWNUM`/`FETCH FIRST` limit, large `OFFSET`, functions on indexed columns, `LIKE '%x%'`,
  implicit conversions, `OR`, `NOT IN`; verify with `EXPLAIN PLAN`/`DBMS_XPLAN`.
- N+1 in ORMs; batch/bulk (`FORALL`, `INSERT ALL`, SQL*Loader); array fetch size.
- Connection pool, `SQLNET` timeouts, `RESOURCE_MANAGER`, `PROFILE` limits; open_cursors.
- Transactions: `COMMIT` frequency, undo/redo, lock scope, `SELECT FOR UPDATE`; autonomous transactions.

## Migrations and operations

- DDL locks and invalidations; `ALTER TABLE` on large tables; online redefinition (`DBMS_REDEFINITION`) plan.
- Backup: RMAN, archivelog, encrypted backups, tested restore; Data Pump exports; controlfile/spfile backups.
- Monitoring: AWR/ASH/ADDM, `V$SESSION`, `V$SQL`, `V$LOCK`, alert log, listener log, tablespace usage,
  archive log space, backup status.
- No production data in dev/test; masking.

## Dangerous configuration

Default accounts/unlocked, `remote_login_passwordfile=EXCLUSIVE` with weak password, `O7_DICTIONARY_ACCESSIBILITY=TRUE`,
`AUDIT_TRAIL=NONE`, public execute on sensitive procedures, `UTL_HTTP`/`UTL_FILE` granted to app, database links
with embedded credentials, listener without password/ACL, unencrypted client traffic.

## Audit queries (read-only)

```sql
select username, account_status, default_tablespace, profile from dba_users order by username;
select grantee, privilege from dba_sys_privs where grantee not in ('SYS','SYSTEM');
select grantee, owner, table_name, privilege from dba_tab_privs where grantee not in ('SYS','SYSTEM');
select name, value from v$parameter where name in ('audit_trail','remote_login_passwordfile','o7_dictionary_accessibility');
select * from dba_audit_trail order by timestamp desc fetch first 50 rows only;
```

## Tools

`sqlplus`, `expdp`/`impdp`, `SQLFluff` (Oracle dialect where supported), `tbls`, `Schemaspy`; never run
`UTL_HTTP`/database links against unapproved hosts during an audit.
