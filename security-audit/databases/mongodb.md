# MongoDB

## Detect

`mongod.conf`, `mongoose`, `pymongo`, `motor`, `MongoClient`, `mongosh`, `mongodump`, Node `mongodb`,
Docker `mongo`, Atlas connection strings.

## Authentication, roles, network

- Authentication enabled (`security.authorization: enabled`), no anonymous access; per-service users with
  least privilege (`readWrite` on one DB, not `root`/`clusterAdmin`/`userAdminAnyDatabase`).
- `bindIp` not `0.0.0.0` on a public interface; private network/Atlas IP access list; TLS required
  (`net.tls.mode: requireTLS`), CA validation; no `tlsAllowInvalidCertificates`.
- SCRAM-SHA-256 (or x.509); no shared credentials; secrets from a manager; rotate.
- Review `db.grantRolesToUser`, `db.createUser`, `$external` users, `local` DB auth bypass, and key files.
- Encryption at rest (Atlas/Enterprise/WiredTiger encrypted storage) and backup encryption.

## Schema and design

- Schema validation (`$jsonSchema`, `validator`) for critical collections; required fields, types, enums,
  bounds; `validationLevel`/`validationAction`.
- Indexes: single/compound (ESR rule: equality, sort, range), unique, partial, TTL, text, wildcard only when
  needed; index on tenant/user/foreign keys; `explain("executionStats")` for real plans.
- Embed vs reference: unbounded arrays/document growth is a design risk; 16 MB document limit; large blobs in
  GridFS/object storage.
- Sharding: shard key cardinality, monotonic keys/hot shards, targeted vs scatter-gather queries.
- Multi-tenancy: tenant key in every query/index; test cross-tenant access; never trust client tenant IDs.
- Data types: `Decimal128` for money, dates as BSON dates, avoid mixed types; timezone policy.
- Soft delete/TTL/retention; PII fields and field-level encryption.

## Queries and loading

- No unbounded `find()`; use projection, `limit`, `skip`/range pagination, `batchSize`; avoid `$where`,
  `$function`, `$accumulator`, `$regex` with user input, and operator injection (`{$gt:""}`).
- N+1 from Mongoose populate/ORM; use `populate` with projection/lean, aggregation `$lookup`, batching.
- Aggregation pipelines: `$match`/`$sort` before `$lookup`, allow disk use only intentionally, `$graphLookup`
  depth limits.
- Transactions/replica set; write concern/journaling; read preference and consistency; retryable writes.
- Connection pool (`maxPoolSize`, timeouts), `serverSelectionTimeoutMS`, `socketTimeoutMS`.

## Security-specific

- NoSQL injection through query objects from JSON body (`req.body` as filter), `$where`, `mapReduce`;
  allowlist fields/operators; validate types.
- `db.adminCommand({listDatabases:1})` exposure; `$clusterTime`/roles; audit log (`auditLog`) enabled.
- Backup: `mongodump`/Atlas snapshots, encrypted, tested restore, PITR (oplog) where required.
- Monitoring: `serverStatus`, `db.currentOp()`, slowms/profiler, `collStats`, index usage (`$indexStats`),
  replication lag (`rs.status()`), Atlas alerts.

## Dangerous configuration

`security.authorization: disabled`, `bindIp: 0.0.0.0`, no TLS, `tlsAllowInvalidCertificates`, root app user,
public Atlas access list, profiler off with no slow log, no backups, unvalidated schemas for money/PII,
`$where` enabled for user input, unbounded arrays.

## Audit commands (read-only)

```javascript
db.getUsers(); db.getRoles({showPrivileges:true});
db.adminCommand({listDatabases:1});
db.currentOp({active:true});
db.getCollectionNames().forEach(c => print(c, db[c].getIndexes()));
db.getCollection("users").aggregate([{$indexStats:{}}]);
rs.status();
```

## Tools

`mongosh`, `mongodump`/`mongorestore`, `mongoexport`/`mongoimport`, `mtools`, `Schemaspy` (MongoDB support where
available); `mongoaudit`/`NoSQLMap` only against an authorised target.
