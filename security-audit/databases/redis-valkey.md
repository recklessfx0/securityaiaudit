# Redis / Valkey / Memcached

## Detect

`redis.conf`, `sentinel.conf`, `valkey.conf`, Node `ioredis`/`redis`, Python `redis`/`aioredis`, PHP
`predis`/`phpredis`, Go `go-redis`, `memcached`, `redis-cli`/`valkey-cli`, Docker `redis`/`valkey`/`memcached`.

## Authentication and exposure

- Redis/Valkey: `requirepass`/ACL users, `protected-mode yes`, `bind` private interface, firewall; TLS
  (`tls-port`, `tls-auth-clients`) for untrusted networks; no `rename-command` security by obscurity.
- ACL: per-service users, command/key/channel restrictions; no `+@all ~*` for app; disable/rename
  `FLUSHALL`, `FLUSHDB`, `CONFIG`, `KEYS`, `DEBUG`, `MODULE`, `SHUTDOWN`, `MONITOR` where practical.
- Memcached: SASL auth when exposed beyond localhost, `-l` private bind, UDP off, firewall, no public 11211.
- Never expose Redis to the internet; the default port is scanned constantly. Check cloud security groups.

## Data design and caching

- Key strategy: namespace (`app:tenant:user:entity:id`), bounded length, no raw PII/secrets in keys; hash tags
  for cluster slot locality.
- TTL on every cache key that can go stale; jitter to avoid synchronized expiry; negative caching bounded.
- Invalidation on write/delete/permission change; versioned keys; write-through vs cache-aside consistency.
- Cache stampede: single-flight/lock, stale-while-revalidate, request coalescing.
- Sensitive data: sessions/tokens/PII must not be readable across tenants; prefer opaque server-side sessions;
  no authorization decisions cached without invalidation.
- Eviction policy (`allkeys-lru`, `volatile-*`, `noeviction`) must match the use case; `noeviction` can cause
  write errors; monitor `evicted_keys`, `keyspace_hits/misses`, memory.
- Persistence: RDB/AOF settings vs data-loss tolerance; backup/restore test; replication/failover (Sentinel/
  Cluster) split-brain; `maxmemory` and fragmentation.

## Dangerous commands/patterns

`KEYS *`, `SCAN` over huge keyspaces on hot paths, `FLUSHALL`/`FLUSHDB` from app code, `CONFIG SET` at runtime,
`MONITOR` in production, `DEBUG SLEEP`/`SEGFAULT`, `EVAL`/`FUNCTION` with user input (Lua sandbox escapes),
`SORT` with `STORE`, `MIGRATE`, `MODULE LOAD`, `SAVE`/`BGSAVE` path writes, `ACL SETUSER` from app.

## Loading and performance

- Pipelining/batching; avoid one round trip per key in loops; `MGET`/`MSET` where appropriate.
- Big keys/hot keys: monitor `redis-cli --bigkeys`, `--hotkeys`, latency; split large hashes/sets.
- Lua scripts bounded; cluster multi-key operations need hash tags; cross-slot errors.
- Client pool, timeouts, retries with backoff; cache failure policy (fail-open vs fail-closed) explicit.

## Audit commands (read-only)

```bash
redis-cli INFO server clients memory stats replication keyspace
redis-cli CONFIG GET requirepass protected-mode bind maxmemory maxmemory-policy appendonly save
redis-cli ACL LIST
redis-cli --scan --pattern 'app:*' | head
redis-cli --bigkeys
redis-cli --latency
```

## Tools

`redis-cli`, `valkey-cli`, `memcached-tool`, `redis-benchmark` (only with permission; load-generating), cloud
cache insights; `redis-rdb-tools` on a copy, never a live production file without authorisation.
