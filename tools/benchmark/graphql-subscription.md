<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it> -->

# GraphQL subscription foundation

This optional benchmark uses actual certificate-verified WSS connections, signed
RS256 credentials and the public AuthService tenant authority. It addresses the
subscription row in `07-quality-ci/13-r8-graphql-performance.md`. Its application
source is explicitly **process-local and test-only**. It does not establish shared
production delivery, two-pod behavior, broker recovery or durable browser receipt.

```sh
node tools/benchmark/graphql-subscription.mjs --verify /absolute/external/new-directory
ARKENIVA_GRAPHQL_BENCHMARK_DISPOSABLE=1 node tools/benchmark/graphql-subscription.mjs --smoke /absolute/external/new-directory
```

`--verify` executes three rounds, each containing two trusted tenant publications
and exactly 100 independently observed client deliveries. `--smoke` uses twenty
rounds. Both compare zero connections with 100 idle authenticated subscriptions,
then exercise delivery and controlled backpressure. They create fresh signed
authority/TLS material and remove it during teardown; the source repository and
global trust configuration are not changed. Every profile also rejects a modified
signature, a foreign Origin and an untrusted certificate before acquiring a source.

The four profiles are BASELINE (direct Fastify/Mercurius), FRAMEWORK (minimal R8),
STANDARD (normal sampling 0.1 and technical usage) and DETAILED (sampling 1).
The reference uses the same public signature/tenant authority, TLS identity,
subscription schema, origin allowlist, field scope checks, 100-connection cap and
four-event application source queue. It freshly verifies subject, issuer, tenant
and scope through AuthService at subscription start and each delivered event.
It has no periodic idle revalidation timer; R8 retains its configured 10-second
revalidation. It does not reproduce all R8 framing,
admission, revalidation, result and physical-operation guards. Its timings must
not be presented as policy-equivalent incremental framework overhead.

`graphql-ws` is loaded from the existing declared GraphQL dependency. It owns the
client protocol; native `ws` supplies actual TLS verification. No private
framework validator or protocol implementation is copied into the comparison.

The separate `--sustained` implementation uses a 60-second warmup and a
180-second measured phase per profile, at one two-tenant publication round per
second. This declares 100 intended client deliveries per second; it does not
discover maximum sustainable capacity. The full command is intended for an
explicitly approved controlled runner. Implementing it does not mean it has run
or passed. Five complete repetitions and the one-hour soak remain separate.

## Observations and limits

- Each measured receipt has its own connection index, event index and elapsed
  latency in a private, exclusive-create `MODE-delivery.jsonl`. The controller
  verifies every hash, row count, finite latency and unique connection/event
  pair. Timing starts when each client arms its expectation just before the two
  tenant publications; it includes scheduling, authentication, resolver, transport
  and client handling rather than wire-only delay. Raw latencies are not
  transported over worker IPC. A verify profile
  retains 300 rows, smoke 2,000 and sustained 18,000, bounded by 2 MiB each.
  Completed receipts are appended and fsynced per round before later SDK checks;
  fulfilled receipts from an incomplete round also survive a later failure.
- The two tenants receive distinct sequence numbers. Exact payload ordering,
  counts and absence of unsolicited results are checked independently at the
  stock clients. Successful publication alone is never counted as delivery.
- Idle-zero and idle-hundred resource windows report process-wide CPU, memory,
  event-loop delay/utilization and timestamp-filtered GC. The enclosing worker
  window includes its server, clients, setup, warmup, delivery, raw receipt fsync,
  SDK flush and server/client teardown. Resource endpoints precede GC delivery
  drain, final raw-handle close and sidecar finalization. A separate Linux supervisor reports the complete worker lifecycle
  and physical descendant retirement, including shared module/native import
  footprint. Both reference and R8 workers preload the same comparison module, so
  their memory includes that shared import footprint rather than isolated package
  RSS. The issuer/OTLP collector parent and
  external broker resources are excluded. Memory is not allocated to an
  individual connection or tenant; overlapping windows are not additive.
- The slow-consumer control holds one application event resolver and pauses its
  actual WSS peer. Five further publications fill the source queue to four and
  cause one explicit local source drop/termination. A healthy peer receives
  seven exact events, including recovery. This proves bounded application-source
  backpressure. It does **not** prove kernel send-buffer saturation or quantify
  network-level slow-reader capacity.
- Usage parsing includes the active JSONL and every contiguous rotated member,
  oldest first. It requires owned private regular files with one hard link,
  no-follow opens and stable bigint identity/size/nanosecond metadata. Parsing is
  streaming, strict UTF8, at most 64 MiB total, 30,000 public-schema events and
  64 KiB per complete line. Public exporter defaults remain 10 MiB and five
  retained rotations; a focused test uses the public 64 KiB minimum and sufficient
  retention to prove complete parent/child counts across actual rotation. The
  parser copies unchanged stock usage bytes into the private profile directory;
  no public event schema is modified.
- Standard/detailed profiles require real SDK exports with zero collector,
  telemetry and metering losses. Every technical source/event child must have
  its actual connection parent with matching request/tenant provenance; children
  must not duplicate network-byte counters. No tenant CPU/RAM or monetary cost is
  inferred. The existing collector rejects sensitive values and high-cardinality
  metric dimensions and retains bounded private OTLP evidence (32 MiB/profile).
- All source handles, client WSS connections and server TLS connections must
  physically retire. Failed profiles retain their completed numeric raw receipts,
  finalized resources, original safe failure code and separate cleanup failures.
  Per-profile controller observations are checkpointed as UNVERIFIED before
  strict parent acceptance and before the final aggregate. A failure in a later
  profile or exclusive-create output leaves prior profiles intact. The final
  aggregate is written only after collector/authority cleanup and source continuity.
  Unsuccessful or incomplete observations are not accepted as measurements.

The reusable example `SharedCounterProvider` is bounded to four application
sources and requires an independently authenticated MessageBus. The current
local foundation does not modify that guide, increase its production scope or
label a local source as shared. A future mTLS NATS campaign must use the actual
approved broker fixture and independently verify two-process delivery, isolation,
revocation/revalidation, restart and handle retirement.

Focused functional verification:

```sh
node --test --test-concurrency=1 tools/benchmark/test/graphql-subscription-workload.integration.test.mjs
```

This executes all four profiles with 100 real connections each. It checks 300
normal deliveries plus eight slow-control deliveries per profile, real denial
controls, source queue bounds, healthy recovery and exact technical parenting.
These finite functional cases are not controlled-runner performance acceptance.

## Artifact context and failure evidence

Canonical context includes `scenarioId`, actual start Git/dirty identity, Node and
SDK versions, hardware, declared load profile, mode, start time, sample and run
iteration counts, measurement coverage and supported/unsupported resource fields.
Unknown runner quotas, affinity, governor and virtualization remain null. Verify
artifacts have `measured:false`; test-only classification and `releaseGate:false`
remain explicit in every mode.

Numeric latency JSONL, public usage JSONL and stock OTLP bodies retain their
original formats. Private hash-bound sidecars carry the canonical context and
record/sample units. `worker-start.json` and `profile-start.json` precede work;
`worker-result.json`, `profile-observations.json` and `artifact-bindings.json`
preserve partial outcomes. Successful controller checks additionally create
`profile-accepted.json`, still UNVERIFIED until the aggregate completes. A failed
campaign writes `campaign-UNVERIFIED.json` and leaves `report.json` absent.

Focused corrected-evidence tests exercise actual public rotation, an actual SDK
HTTP 500 after completed deliveries and a genuine exclusive-create parent write
failure after an earlier profile passed. A separate isolated child forces an actual
JSONL-lock unlink `EACCES` after all deliveries, restores its owned directory
permissions and proves raw/resource retention with separate primary/cleanup
cause codes. They also reject rotation holes,
symlinks/hardlinks, malformed UTF8 and incomplete/oversized records. These are
functional failure controls, not a shortened substitute for a full campaign:

```sh
node --test --test-concurrency=1 tools/benchmark/test/graphql-subscription-evidence.unit.test.mjs tools/benchmark/test/graphql-subscription-evidence.integration.test.mjs
```

## Report qualification

New reports distinguish numeric collection from measurement qualification.
For GraphQL HTTP/HTTPS, H2/fallback and local WSS, `--verify` and `--smoke`
produce `classification: "FUNCTIONAL_PROBE"`, `measured: false` and
`releaseGate: false`. Actual retained timings remain unchanged. WSS verify
has timed delivery/resource observations; an H2 verify profile has no steady
samples or traffic resource window and reports `timed: false`.
Only an explicitly selected `--measure` (HTTP/H2) or `--sustained` (WSS)
qualifies as `CONTROLLED_MEASUREMENT` with `measured: true`. That declaration
still does not establish calibration, sufficient repetitions, capacity,
production equivalence or release acceptance. Artifact helpers never promote
resource presence alone to measurement eligibility. Historical artifacts keep
their original bytes and qualification fields.
