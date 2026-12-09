# DynamoDB

## Detect

`@aws-sdk/client-dynamodb`, `aws-sdk` DynamoDB, `boto3` `dynamodb`, `DynamoDBv2`, Terraform/CloudFormation/CDK
DynamoDB resources, `amazon/dynamodb-local`, `dynamodb-admin`.

## Security and access

- IAM least privilege: no `dynamodb:*` or `Resource: "*"` for app roles; scope actions/tables/attributes;
  separate read/write/admin roles; condition keys (`aws:PrincipalTag`, `dynamodb:LeadingKeys`) for tenant
  isolation where appropriate.
- No long-lived access keys in code/CI; use IAM roles/OIDC; rotate; no table ARNs/account IDs in public repos.
- Encryption at rest (AWS owned/customer KMS), TLS in transit, VPC endpoints/private access; no public
  internet path if avoidable.
- Point-in-time recovery (PITR), backups, deletion protection, resource policies, CloudTrail data events.
- DynamoDB local exposed with real data; stream consumers with over-broad permissions.

## Data modelling

- Access patterns first; partition key high cardinality, sort key for range queries; avoid hot partitions and
  unbounded item collections; single-table design documented.
- Item size ≤ 400 KB; large blobs in S3; avoid large lists/maps that grow forever; sparse indexes/GSIs.
- GSIs/LSIs: projection, throughput, eventual consistency; index explosion; backfill.
- Transactions (`TransactWriteItems`) for money/credits/stock; conditional writes and idempotency; optimistic
  locking with version attributes; no read-modify-write without conditions.
- TTL for retention; streams for events; DynamoDB Streams retention and consumers.
- Multi-tenancy: tenant in key or leading key; test cross-tenant access; never trust client tenant IDs.
- Data types: avoid floats for money (use strings/integers), consistent date formats, no mixed types.

## Queries and loading

- `Scan` in hot paths is a red flag; prefer `Query` with key conditions; paginate (`ExclusiveStartKey`), limit
  page size; parallel scan only with a reason.
- `FilterExpression` runs after read — it does not reduce consumed capacity; review.
- Projection expressions to avoid large attributes; `ConsistentRead` only when needed.
- Batch writes (`BatchWriteItem`, 25 items) and `BatchGetItem`; unprocessed items retry/backoff.
- Capacity: on-demand vs provisioned, auto-scaling, throttling, hot keys, adaptive capacity; cost anomalies.
- Connection reuse; SDK retries/backoff; timeouts; pagination loops.

## Caching

DAX/ElastiCache/app cache: TTL, invalidation on writes, tenant scoping, stale reads, cache stampede; don't cache
authorization decisions without invalidation.

## Operations

- CloudWatch: consumed/read/write capacity, throttles, errors, latency, item counts; alarms; PITR/backup status;
  Streams iterator age; global tables replication lag; cost.
- Restore drills; deletion protection; table ownership/tags; drift from IaC.

## Dangerous configuration

Wildcard IAM, no encryption, public VPC endpoint/access, PITR off, deletion protection off, `Scan` on hot paths,
no conditional writes for money, unbounded item collections, no TTL/retention, no CloudTrail data events.

## Tools

AWS CLI (`aws dynamodb describe-table`, `get-item`, `query` with a read-only role), `dynamodb-admin` (local),
IaC scanners (Checkov/Trivy), `Schemaspy` where supported; never run `Scan` on a production table without
permission/cost review.
