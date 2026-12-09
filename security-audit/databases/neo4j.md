# Neo4j

## Detect

`neo4j.conf`, Cypher (`*.cypher`), `neo4j` Python/Java/JS/Go drivers, `py2neo`, `neomodel`, `apoc`, Docker
`neo4j`, Neo4j Aura connection strings.

## Security and network

- Authentication enabled; no default `neo4j/neo4j`; per-service users with least-privilege roles (reader,
  publisher, architect, admin); no app admin.
- TLS for Bolt/HTTP (`dbms.ssl.policy.*`), certificate verification; private network, no public 7474/7687;
  firewall/security group; HTTP disabled if only Bolt is used.
- `dbms.security.auth_enabled=false` is anonymous access — critical.
- APOC: `apoc.import.file.enabled`, `apoc.export.file.enabled`, `apoc.load.*`, `apoc.cypher.runFile`,
  `apoc.do.when` with user input — restrict procedures and file/URL access.
- `LOAD CSV` with user-controlled URL (`file://`, `http://`, `ftp://`) — SSRF/local file read.
- Audit logging (`dbms.logs.security.*`, query log), retention, access control; no secrets in Cypher logs.

## Graph modelling

- Constraints/uniqueness (`CREATE CONSTRAINT ... FOR (n:Label) REQUIRE n.id IS UNIQUE`), indexes for lookup
  properties, relationship direction/types; avoid supernodes (high-degree nodes) and unbounded traversals.
- Labels/relationship types from user input are injection vectors (identifiers cannot be parameterised);
  allowlist.
- Property types: no arrays of heterogeneous types, no huge strings/lists; JSON strings only when needed.
- Multi-tenancy: tenant node/label/property in every pattern; test cross-tenant traversals; Neo4j RLS/Bloom
  filters.
- Soft delete/retention; PII properties; encryption at rest (Enterprise/Aura) and backup encryption.

## Queries and loading

- Unbounded variable-length paths (`[:REL*]`), Cartesian products, `MATCH (n)` full scans, `collect()` of huge
  results, `ORDER BY` without index; `PROFILE`/`EXPLAIN` on representative data.
- Parameterised Cypher; never string-concatenate values; allowlist labels/relationship types/property keys.
- N+1 from app loops; `UNWIND` batches; `CALL {} IN TRANSACTIONS` for large writes; periodic commit.
- Transactions: explicit transactions, retry on deadlock, lock scope, long-running graph traversals.
- `LOAD CSV`/APOC import: size limits, URL allowlist, no `file://` outside import dir, cleanup.

## Operations

- Backup: `neo4j-admin database backup`/dump, restore test, offsite, encryption; Aura snapshots.
- Monitoring: `SHOW DATABASES`, `SHOW TRANSACTIONS`, `SHOW QUERIES`, `dbms.listQueries`, page cache, heap, GC,
  store size, transaction log retention, cluster replication (Enterprise).
- Upgrades and store format; read replicas/failover; recovery.

## Dangerous configuration

`auth_enabled=false`, default credentials, public 7474/7687, TLS off, APOC file/URL import enabled for app,
`LOAD CSV` from user URLs, admin app user, no backups, unbounded traversals, dynamic labels from user input.

## Audit queries (read-only)

```cypher
SHOW USERS; SHOW ROLES; SHOW ROLE admin AS ROLES;
SHOW DATABASES;
SHOW TRANSACTIONS;
SHOW QUERIES;
CALL db.constraints();
CALL db.indexes();
MATCH (n) RETURN labels(n), count(*) ORDER BY count(*) DESC LIMIT 20;
```

## Tools

`cypher-shell`, `neo4j-admin` (backup/inspect on a copy), `APOC` (read-only procedures), `Neo4j Bloom` (human
review), `Schemaspy` where supported; never run `MATCH (n) DETACH DELETE n` or unbounded writes.
