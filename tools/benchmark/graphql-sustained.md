# GraphQL sustained workload foundation

This independent driver adds a functional foundation for longer GraphQL
comparisons. The existing `graphql.mjs --verify` and `--smoke` commands keep
their original behavior. Only synthetic identities and an explicitly disposable,
certificate-verified PostgreSQL 17 or 18 endpoint may be used.

```sh
export ARKENIVA_POSTGRES_DISPOSABLE=1
# ARKENIVA_POSTGRES_URL is supplied by the private fixture environment.
node tools/benchmark/graphql-sustained.mjs --verify \
  --scenario nested-loader --output /private/graphql-verified
```

The database URL must select loopback PostgreSQL with `sslmode=verify-full` and
an absolute `sslrootcert` path. Credentials, bearer tokens, TLS keys, customer
rows and query variables are never report fields. Each invocation owns a random
schema, signing authority and temporary TLS identity; cleanup drops only that
schema and closes its listeners and pools. The external output directory must
be new and has mode 0700. Evidence files have mode 0600.

## Implemented workload slice

Choose one explicit `--scenario`:

- `simple-query`: one authenticated scalar over the actual HTTP/HTTPS listener.
- `nested-loader`: 100 tenant-isolated customers and their orders, with exactly
  two observed native PostgreSQL business-query dispatches per request. Each
  request has a new loader cache; duplicate customer IDs belong to two tenants.
- `mutation`: a fresh durable PostgreSQL receipt followed by an explicit
  idempotent retry. The same result is returned and only one row is inserted.
  This measures receipt insertion/retrieval, not a complete business transaction.
- `depth-denial`: a valid but over-depth document rejected before any business
  resolver or SQL dispatch. Expected GraphQL rejection is a successful denial
  observation, distinct from an unexpected transport or operation error.

Every profile first verifies both tenants, real signed-token admission, a forged
token, a read-only mutation, identical idempotency keys in separate tenants,
an application failure before SQL, and private-field denial without evaluating
the getter. HTTPS additionally verifies rejection of an untrusted CA and a wrong
hostname, then performs another healthy request. No TLS verification is disabled.
The default protocol is HTTPS; `--protocol http` explicitly selects plain HTTP.

Both paths return the same controlled parent DTO: public row data is enumerable,
while the actual `privateNote` getter is nonenumerable. Native Mercurius serializes
parent data for its loader cache, so an enumerable getter would execute during
cache-key production even when that field was not selected. The explicit
unauthorized field query and zero getter-read assertions remain enabled. This
fixture does not claim native safety for arbitrary enumerable getters; existing
framework security tests for such getters are independent and unchanged.

The four profiles use identical data, selected SQL and pool limits:

- `BASELINE`: direct Fastify/Mercurius, jose verification and native pg, with
  explicit tenant, scope and field checks, stock depth validation and stock
  request-scoped Mercurius loaders.
- `FRAMEWORK`: public GraphQL, PostgreSQL, security and API capabilities, with
  telemetry and technical metering disabled.
- `STANDARD`: actual telemetry with sampling 0.1 and durable JSONL metering.
- `DETAILED`: detailed telemetry with sampling 1 and the same workload.

The native baseline does not reproduce all framework weighted-complexity,
result-boundary, provenance and lifecycle policies. It is a declared workload
reference, not evidence of complete security-policy equivalence. This driver
cannot establish the provisional relative overhead budgets. No private framework
validator is copied into the native path.

## Duration and evidence

`--verify` performs only real functional controls, with resource measurements
reported as `null`. `--smoke` adds one second of warmup and two measured seconds
per profile. `--measure` selects 60 seconds of warmup and 180 measured seconds
per profile at the explicitly declared fixed load; it does not calibrate capacity.
`--rate` is bounded to 1–50 operations/second and `--concurrency` to 1–16 for
this first slice. Offers that arrive late or find all slots occupied are counted
and prevent a successful comparison; they are never silently queued or retried.

All measured latency observations are streamed to an exclusive bounded private
JSONL file rather than sent through the supervisor's one-MiB IPC channel. Each
numeric record contains a sample index, tenant slot, elapsed milliseconds and
normalized operation-error flag. Capacity exhaustion fails the run instead of
truncating observations. The parent verifies exact bytes, digest and record count.
Raw files and private `UNVERIFIED` profile checkpoints remain after a failed gate;
the final report is created only after all four profiles pass.

The client and server share the worker process, so worker CPU/RSS cover both.
Supervisor observations additionally cover its complete process lifecycle.
PostgreSQL, the parent signing authority and the OTLP collector are excluded;
these resources are not exact per-request or per-tenant costs. Resource windows
freeze before the shared bounded GC-delivery drain and final export/artifact I/O.
Raw-file writes during the workload remain part of the worker resource scope.

Actual OTLP JSON is retained after bounded private-value and metric-label checks.
Technical events retain their existing HTTP parent/GraphQL child relationship;
child events must not duplicate network byte counters. Queue drops and exporter
failures prevent success. Detailed spans are actual SDK exports, not synthetic
observations added to make the benchmark pass.

## Remaining acceptance

This slice does not implement or validate the required 100/500/1000-concurrency
open/closed-loop matrix, WSS idle/100-connection and shared-broker measurements,
HTTP/2 fallback, the complete malicious-complexity/failure-load matrix, dedicated
runner calibration, five independent repetitions, confidence intervals, absolute
latency floors or the one-hour soak. No full-duration campaign is claimed by
adding this driver. All artifacts retain `releaseGate:false`.
