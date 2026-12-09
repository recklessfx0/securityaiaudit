# Elasticsearch / OpenSearch

## Detect

`elasticsearch.yml`, `opensearch.yml`, `@elastic/elasticsearch`, `opensearch-py`, `elasticsearch` (Python),
`elasticsearch-rest-client`, `kibana`/`dashboards`, index templates/ILM, Docker images.

## Authentication, roles, network

- Security plugin enabled (`xpack.security.enabled: true` / OpenSearch security); no anonymous access.
- Per-service users/roles, index-level privileges (no `superuser`/`all` for the app); API keys scoped and
  rotated; no credentials in frontend code.
- TLS for HTTP and transport; certificate verification on; no `verification_mode: none`; private network,
  no public 9200; reverse proxy auth for dashboards; Kibana not exposed anonymously.
- Disable/secure scripting if not needed (`script.allowed_types`), no inline scripts from user input.
- Audit logging enabled; snapshot repository access controlled.

## Index design and mapping

- Explicit mappings for critical fields; no dynamic mapping for user-controlled input (mapping explosion,
  field caps, disk DoS). Disable/limit `dynamic`, `fielddata`, deep object nesting.
- `keyword` vs `text`, `date` formats, `scaled_float`/`integer` for money, `nested` only when needed.
- Index templates, aliases, ILM/ISM retention; shard count and size (avoid thousands of tiny shards); routing.
- `_source` exposure: does it contain PII/secrets? `_source` filtering, synthetic source, field-level security.
- Document IDs: predictable IDs reveal existence; tenant filtering in every query; no reliance on client filters.
- Reindex/alias switch for mapping changes; no destructive delete-by-query without backup.

## Queries and loading

- `match_all`/unbounded `size`, deep pagination (`from`+`size` limits, `search_after`), expensive wildcards,
  regexp, script queries, `terms` with huge lists; search timeout and `terminate_after`.
- Aggregations on high-cardinality fields; fielddata on text; nested/join costs.
- Bulk indexing (`_bulk`) with bounded batches, backpressure, refresh/durability settings.
- Query injection: user input into query DSL/script/template; allowlist fields, escape query strings.
- Search result leakage: tenant filters, field-level security, aliases pointing at wrong indices.

## Caching

- Request cache, query cache, filesystem cache, shard request cache; cache invalidation on refresh/merge;
  stale reads; cache sizing vs heap; avoid caching authenticated/tenant-specific results in shared caches.
- Application-side cache of search results: TTL, invalidation, tenant scoping.

## Operations

- Heap ≤ 50% RAM, no swap, `bootstrap.memory_lock`, disk watermarks, shard allocation, snapshots (SLM/ISM),
  restore test, cluster health, JVM GC, thread pools, slow logs.
- Security: never expose `_cat/indices`, `_cluster/settings`, `_nodes` publicly; review CORS and proxy paths.

## Dangerous configuration

`xpack.security.enabled: false`, `verification_mode: none`, public 9200, anonymous access, `script.inline`
with user input, dynamic mapping on public input, `cluster.remote` to untrusted clusters, snapshots to a public
bucket, no backups, no audit log.

## Audit commands (read-only)

```bash
curl -s -u "$USER:$PASS" https://host:9200/_cat/indices?v
curl -s -u "$USER:$PASS" https://host:9200/_security/user
curl -s -u "$USER:$PASS" https://host:9200/_security/role
curl -s -u "$USER:$PASS" https://host:9200/_cluster/health?pretty
curl -s -u "$USER:$PASS" https://host:9200/_nodes/stats/jvm,fs,thread_pool?pretty
```

## Tools

Elasticsearch/OpenSearch APIs, `curl`, `esrally` (only with permission; load-generating), `Schemaspy` where
supported; never run destructive cluster APIs against production.
