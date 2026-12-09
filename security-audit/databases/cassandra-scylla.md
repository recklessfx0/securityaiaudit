# Cassandra / Scylla

## Detect

`cassandra.yaml`, `scylla.yaml`, `cqlsh`, DataStax drivers (`cassandra-driver`, `gocql`, `DataStax` Java,
`CassandraCSharpDriver`), CQL files, Docker `cassandra`/`scylladb`.

## Security and network

- `authenticator: AllowAllAuthenticator` is anonymous access — a critical exposure on any reachable node.
- `authorizer: AllowAllAuthorizer` or `CassandraAuthorizer` without per-role grants; review roles
  (`cqlsh -e "LIST ROLES"`), superuser, `CREATE`/`ALTER`/`DROP`/`SELECT`/`MODIFY` per keyspace/table.
- TLS for client and internode (`server_encryption_options`, `client_encryption_options`) with certificate
  verification; no `require_client_auth: false` on untrusted networks.
- `rpc_address`/`listen_address` private; no public 9042/7000; firewall; JMX exposed with auth/TLS or not at all.
- `start_native_transport: true` only where needed; `native_transport_port` public is a finding.
- Audit logging (AuditLog/ECAudit/Scylla audit) for auth and DDL; log access controlled.

## Data modelling

- Query-first modelling: partition key determines distribution; clustering columns determine order; avoid
  hot partitions, unbounded partitions, and `ALLOW FILTERING` on large tables.
- Denormalise with materialized views/secondary indexes only when their cost is understood; MV consistency caveats.
- Primary key design: high-cardinality partition key, bounded rows per partition; time-bucketed partitions for
  time series; TTL for retention.
- Data types: `decimal`/`varint` for exact money, `timestamp`, `uuid`/`timeuuid`; avoid large blobs/collections.
- Tombstones, compaction, repair, gc_grace_seconds; deletes can hurt read performance.
- Multi-tenancy: tenant in partition key, not a filter after a scan; test cross-tenant access.
- Consistency levels (`ONE` vs `QUORUM`/`LOCAL_QUORUM`), quorum loss, lightweight transactions (Paxos) cost.

## Queries and performance

- `SELECT *`, `ALLOW FILTERING`, unbound `IN`, huge `IN` lists, secondary index scans, `token()` misuse,
  paging without `fetch_size`, large result sets.
- Batch statements: only for same-partition atomicity; large batches are an anti-pattern.
- Prepared statements; avoid string-built CQL; injection via collection values/identifiers.
- Compaction strategy (STCS/LCS/TWCS), repair schedule, hinted handoff, streaming, disk/IO.
- Connection pool per host, request timeout, speculative execution, backpressure.

## Operations

- Snapshots (`nodetool snapshot`) + incremental backups, offsite, restore test; `nodetool`/`nodetool repair`;
  `nodetool status`, `tablestats`, `tpstats`, `compactionstats`; disk/CPU/GC; alerts.
- Rolling upgrades/restarts; topology changes; decommission; never run repair/cleanup without understanding load.

## Dangerous configuration

`AllowAllAuthenticator`, `AllowAllAuthorizer`, public native transport, TLS off, JMX open, anonymous access,
`ALLOW FILTERING` in application queries, unbounded partitions, no repair/backups, consistency `ONE` for money.

## Audit commands (read-only)

```bash
cqlsh -e "LIST ROLES;"
cqlsh -e "SELECT * FROM system_auth.roles;"
cqlsh -e "DESCRIBE KEYSPACES;"
cqlsh -e "SELECT keyspace_name, table_name FROM system_schema.tables;"
nodetool status
nodetool tablestats
```

## Tools

`cqlsh`, `nodetool`, `scylla` admin tools, DataStax drivers, `tbls` (Cassandra support where available); tests
must use a read-only role and an authorised environment.
