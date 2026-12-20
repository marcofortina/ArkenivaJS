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
per profile at the explicitly declared load; it does not calibrate capacity.
The default `--load open` retains fixed-rate offers, the existing 1–16 client
range and 1–50 operations/second range for all scenarios. For `simple-query`,
explicit `--concurrency 100`, `500` or `1000` is also supported. Open-loop scalar
runs accept an explicit offered rate up to 10,000 operations/second with these
larger client limits. Late offers and saturation are counted and prevent a
successful comparison; they are never silently queued or retried.

`simple-query --load closed` starts exactly the declared number of client loops,
each owning at most one active operation. There is no offered-rate argument in
this mode: each client starts a new independent scalar operation after its
previous native HTTP request has physically retired, until the time window ends.
Outstanding operations then drain, with their actual completion/error counts and
drain duration reported separately. The driver does not promise a throughput.

```sh
node tools/benchmark/graphql-sustained.mjs --smoke \
  --scenario simple-query --load closed --concurrency 100 \
  --output /private/graphql-100-clients
```

The HTTP/HTTPS Agent's socket limits match the declared concurrency. Independent
native `ClientRequest` observations record started/completed/error/status counts,
current and peak requests in flight, active socket peak and Agent queue peak.
Logical operation peaks and per-client operation counts are separate. A nonzero
Agent queue prevents success; a requested limit is never reported as the achieved
request concurrency. Idle pooled sockets and active HTTP requests are distinct.
Server admission and security limits remain enabled, so larger client selections
may correctly fail rather than produce an apparently healthy comparison.

All measured latency observations are streamed to an exclusive bounded private
JSONL file rather than sent through the supervisor's one-MiB IPC channel. Each
numeric record contains a sample index, tenant slot, elapsed milliseconds and
normalized operation-error flag. Capacity exhaustion fails the run instead of
truncating observations. `--max-observations` explicitly sets the per-window
operation capacity from 1 to 1,000,000 (default 200,000); `--max-raw-bytes` sets
the independent raw-file bound from 128 bytes to 64 MiB (default 16 MiB). Larger
campaigns require deliberate choices for both limits. Neither limit adapts to
the server's results. Exhaustion fails after admitted work retires and cannot
return a short window as a valid 180-second measurement. The parent verifies
exact bytes, digest and record count.
`--max-export-bytes` separately declares each profile's accepted OTLP payload
capacity from 1 to 128 MiB (default 32 MiB). Select it deliberately before a
longer or higher-concurrency run; it never grows in response to traffic. The
collector retains its 1 MiB per-request bound, private-value and metric-label
checks, and rejects overflow without appending that export. Reports include the
declared limit and actual accepted payload bytes. This is a capture quota,
separate from SDK queue capacity, trace sampling and measurement acceptance.
Raw files and private `UNVERIFIED` profile checkpoints remain after a failed gate;
the final report is created only after all four profiles pass.

Raw capture schedules at most one asynchronous append chain per 64 KiB chunk,
rather than one per observation. The final partial chunk drains before close.
This bounds queued capture objects by the declared byte quota while preserving
every admitted record's exact bytes, order, count and digest. A separate
32 MiB heap regression uses 200,000 explicitly synthetic records; those values
are not application performance observations.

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

Sustained usage capture retains 32 stock 10 MiB JSONL rotations and streams all
members oldest-first through the existing ownership/privacy/parentage reader.
It rejects more than one million rows or 256 MiB of usage data. Event IDs and
operation IDs are checked independently for duplicates across all rotations.
Child byte counters, missing parents and changed files remain invalid.
Exact parent/child counts must match authenticated HTTP completions, and all rows
must match the SDK's enqueued and exported totals. Complete missing pairs cannot
qualify even when the remaining records form valid parent/child relationships.
Reports bind every usage member by byte count, row count and SHA-256. A new
completion attempt clears previously verified technical usage before checking it.

A failed exporter flush retains its fixed backend error code and an actual
SDK/meter counter snapshot before cleanup. A missing snapshot remains `null`;
it is never replaced with zero loss. Technical usage remains `null` until its
parent/child validation completes. A later cleanup failure is recorded separately
and preserves the original failed phase. All such profiles remain unsuccessful
and cannot produce the four-profile final report.

## Remaining acceptance

The driver implements the required simple-query concurrency selections and both
load modes. Native HTTPS transport tests and a finite authenticated 100-request
integration case are distinct from sustained acceptance. The complete supported
runtime 100/500/1000 open/closed-loop matrix still requires actual controlled
campaigns; selecting a concurrency is not proof it was reached. WSS
idle/100-connection and shared-broker measurements,
HTTP/2 fallback, the complete malicious-complexity/failure-load matrix, dedicated
runner calibration, five independent repetitions, confidence intervals, absolute
latency floors and the one-hour soak remain pending. No full-duration campaign is claimed by
adding this driver. All artifacts retain `releaseGate:false`.
