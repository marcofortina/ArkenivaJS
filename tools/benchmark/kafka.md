<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it> -->

# Native Kafka producer and independent receipt verification

Build the workspace and select the existing reviewed native SDK cache for the
current Node ABI; this harness does not install or rebuild native dependencies.
Load the owned disposable two-partition Kafka fixture with verified TLS/SASL,
its private secret directory and the prescribed topic/ACLs. The compacted topic
must retain the full campaign: the owned fixture sets
`min.compaction.lag.ms=3600000`, which exceeds this bounded campaign. Do not run
against a topic whose compaction or deletion can remove records before independent
verification:

```sh
pnpm --filter @arkenivajs/benchmark-foundation kafka --verify /private/kafka-verification
pnpm --filter @arkenivajs/benchmark-foundation kafka --smoke /private/kafka-smoke
```

Four isolated profiles compare the pinned native producer with the public Kafka
service, including actual standard/detailed SDK instrumentation. Every client
verifies the server certificate and authenticates using the owned fixture's SASL
identity. Both paths require all-replica acknowledgments and an idempotent
producer; neither can create topics.

Every profile publishes a binary value, an empty value and a tombstone using one
key. Repeated headers preserve binary, empty and null values, including inert
prototype-like names. An independent native consumer starts before publishing,
reads the actual records, verifies every byte and commits exact next offsets.
Its observed partition/offset pairs must match every producer acknowledgment.
A wire tenant hint remains untrusted metadata and cannot create a verified
application tenant context.

The native reference implements only this fixed producer corpus. It omits the
public wrapper's complete capture, admission, cancellation, lifecycle and
uncertain-outcome policy. Observer commits do not establish public consumer,
redelivery, transactional or end-to-end exactly-once parity. Existing module
integration suites cover broader consumer, failure, restart and security behavior.

The observer's bounded loopback receipt bridge requires a private bearer value.
Separate tests deny unauthenticated receipt claims and reject the explicitly
test-only secret resolver in production. Reports and actual SDK exports must
exclude credentials, private keys, payloads, tenant hints and connection details.
Shutdown closes all native producers, the observer consumer and the bridge.
The independently owned broker fixture retains responsibility for its topic
and consumer-group cleanup.

`--verify` retains the original three-record corpus without latency samples.
`--smoke` adds 20 warmup publications and exactly 100 retained Tinybench samples
per profile. Every sequential timed callback awaits and validates the actual
producer receipt. It cycles the same binary, empty and tombstone values under
the same profile key, with identical repeated nullable headers. There is no
application callback retry. Raw samples measure publish-to-receipt elapsed time,
including receipt checks and bounded metadata capture; they do not time a
consumer business action.

After sampling, outside the measured callback, the worker submits its exact
partition/decimal-offset pairs to the independently running native observer.
The observer checks every value and header, commits actual next offsets and
matches every receipt, including warmup. It retains at most 123 receipt rows
per profile (492 total) in smoke mode and three per profile in verify mode;
receipt requests remain byte bounded. Completion counters reconcile actual
Tinybench sample and warmup counts and separately report value bytes for both.
Protocol observation reports contain counts and byte totals, without private
profile keys, payloads or offsets.

Child resource observations cover each process during warmup and sampling.
Process CPU includes native librdkafka threads; RSS includes native process
allocations, while JavaScript heap does not measure native buffer allocation.
The parent observer and broker process resources remain separately unknown
(`null`), and observer commits occur outside the timed workload. These readings
cannot establish complete resource parity, broker replication performance under
fault, application commitment or exactly-once delivery. The owned fixture has
replication factor one; `acks:all` tests that configured policy without claiming
multi-replica fault tolerance.

Reports retain `releaseGate: false`; complete broker/client resource accounting,
dedicated-runner budgets, five paired repetitions and one-hour soak acceptance
remain separate work. Unsupported modes reject before fixture allocation.

## Checked receipt windows

With the same owned TLS/SASL fixture, select a single checked workload:

```sh
ARKENIVA_KAFKA_BENCHMARK_DISPOSABLE=1 pnpm --filter @arkenivajs/benchmark-foundation kafka --sustained-smoke --operation publishReceipt --rate 5 --batch 1 --output /private/kafka-window
```

The short mode uses one second of warmup and two seconds of steady work per
profile. `--sustained-measure` selects one 60/180-second controlled trial.
Rates are integers from 1 through 20; batch size is 1. STANDARD sampling is 0.1
and DETAILED sampling is 1. Existing verification and bounded smoke stay available.

Every timed callback waits for the broker receipt. Outside its inner timer,
the authenticated native observer must match that exact partition and decimal
offset after its manual commit call completes. The next offer remains refused
until matching completes. No application publication retry is introduced.
Binary, empty and tombstone values and repeated nullable headers cycle through
the original fixed corpus. Wire tenant hints never establish trusted identity.

The observer retains only the three initial verification rows or one pending
window row per profile, plus last-offset cursors. It rejects replayed, unordered,
foreign-partition or malformed receipts without widening the existing HTTP body
or pending-request limits. Completion requires all expected records and four
matched profiles, with no pending receipt rows. Only bounded numeric byte counts
remain in the worker until completion; payloads and wire identities are not
exported in reports.

Complete offered-call timings include independent observation and matching.
Separate whole-lifecycle supervision includes native publisher threads and
process RSS; parent observer and broker resources remain unknown and separate.
Native consumer commit completion is not application commitment or proof of
end-to-end exactly-once delivery. No calibrated capacity, overhead, repeated
campaign, one-hour soak or release gate is established by these trials.

The existing `test:integration:kafka` command also runs checked windows and real
negative observer cases. Private phase/lifecycle checkpoints remain unverified
until their actual results, exporter quality and physical cleanup pass review.

Checked windows also retain one finite millisecond sample for each completed
native observer `commitOffsets` call, including initial verification and warmup.
These separate arrays and their p50/p95/p99 describe the independent native
observer, not public framework consumer or business-handler latency.

After the four windows finish, a native administrator reads topic high-watermarks
and the observer group's committed offsets. Each observed partition must match
the exact next offset recorded after the completed manual commit. The report
exports only partition numbers and the nonnegative lag in records; it omits raw
offsets, group identities and connection information. Partitions without an
observed owned record remain explicitly unobserved. These successive broker
queries are not an atomic snapshot and concurrent foreign writes may increase
lag. Missing, malformed or mismatched broker observations fail the checked run.
Admin queries and disconnects happen outside publisher measurement windows.

## Separate coordinator observations

Timed legacy probes and checked windows retain per-profile `coordinatorResource`
records for CPU, sampled RSS/heap, event-loop utilization/delay and GC. This
separate parent lifecycle includes the native receipt observer/administrator,
collector, orchestration and observer overhead, including parent librdkafka
threads. Native fixture startup/retirement, final protocol/lag readback,
comparison completion checks and report writing are outside that boundary.
Untimed verification keeps its report shape without these fields.

Workers, Python supervision, child processes and the external broker are
excluded. Parent RSS includes native memory; JavaScript heap excludes native
buffers. Individual observer/administrator and broker costs remain unknown;
aggregate coordinator accounting does not isolate them. Keep resource scopes
separate; do not sum overlapping observations, infer exhaustive peaks or assign
shared costs to tenants. Original verified TLS/SASL, exact binary/empty/tombstone
records and nullable headers, broker receipt matching, independent consumed
offsets, SDK privacy and physical worker retirement remain mandatory.

`ARKENIVA_KAFKA_COMPARISON_TEST_DIRECTORY` may retain private disposable test
reports in a fresh absolute directory outside the source tree. The test creates
it privately; default temporary reports are removed. Load profiles, sample
counts, privacy/SDK gates and repeated/soak acceptance requirements are unchanged.
These observations establish no business commitment, policy-equivalent consumer
semantics, calibrated capacity or complete infrastructure/resource parity.
