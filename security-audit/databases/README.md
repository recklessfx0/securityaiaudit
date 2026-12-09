# Database modules

Engine-specific checks for the cross-cutting database audit. Load `16-databases.md` first, then the modules
for every engine detected in `inventory.json`.

| Engine | Module | Typical evidence |
|---|---|---|
| PostgreSQL | `postgresql.md` | `postgresql.conf`, `pg_hba.conf`, migrations, `psql`, Prisma/Sequelize/TypeORM/Django/SQLAlchemy |
| MySQL / MariaDB | `mysql-mariadb.md` | `my.cnf`, `mysqld.cnf`, migrations, `mysql`, `mysqldump` |
| SQLite | `sqlite.md` | `*.sqlite`, `*.db`, `*.sqlite3`, app config |
| SQL Server | `sqlserver.md` | `*.sql`, `appsettings.json`, EF migrations, `sqlcmd`, `sqlpackage` |
| Oracle | `oracle.md` | `tnsnames.ora`, `ojdbc`, `cx_Oracle`/`oracledb`, PL/SQL |
| MongoDB | `mongodb.md` | `mongod.conf`, Mongoose/PyMongo/Motor, `mongosh` |
| Redis / Valkey / Memcached | `redis-valkey.md` | `redis.conf`, `ioredis`, `redis-py`, `redis-cli`, cache code |
| Elasticsearch / OpenSearch | `elasticsearch-opensearch.md` | `elasticsearch.yml`, client config, index mappings |
| Cassandra / Scylla | `cassandra-scylla.md` | `cassandra.yaml`, `cqlsh`, CQL, DataStax drivers |
| DynamoDB | `dynamodb.md` | `@aws-sdk/client-dynamodb`, `boto3`, IaC, access patterns |
| ClickHouse | `clickhouse.md` | `clickhouse-client`, `config.xml`, DDL, materialised views |
| Neo4j | `neo4j.md` | `neo4j.conf`, Cypher, `neo4j` driver, APOC |

Each module covers authentication/roles/network/TLS, schema and index design, query/loading behaviour,
migrations, caching interactions, backups/monitoring, dangerous configuration, audit queries, and optional
tools. `audit.py db <target>` generates static candidates; every candidate still needs REFUTE and evidence
before it becomes a finding.
