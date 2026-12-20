<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it> -->

# Native Kafka consumer and broker-visible commit comparison

Use the existing reviewed SDK cache for the selected Node ABI and the owned
TLS/SASL two-partition fixture and its pre-provisioned
`orders.consumer-benchmark-<Node-major>-<mode>` topics for Node 22, 24 or 26
and modes `baseline`, `framework`, `standard`, `detailed`. Separate owned topics
isolate each profile from other suites, prior profiles and parallel Node clients. Require both `ARKENIVA_KAFKA_DISPOSABLE=1` and
`ARKENIVA_KAFKA_BENCHMARK_DISPOSABLE=1`; keep reports outside the repository.
No native dependency is installed or rebuilt by this harness.

```sh
node tools/benchmark/kafka-consumer.mjs --verify /private/kafka-consumer-verify
node tools/benchmark/kafka-consumer.mjs --sustained-smoke --operation deliverAndCommit --rate 5 --batch 1 --output /private/kafka-consumer-window
```

Four profiles compare the pinned native consumer and the public framework
consumer with instrumentation off, standard and detailed. Both use manual
commits, one callback at a time, the same verified TLS/SASL identity, and the
original binary, empty and tombstone corpus with repeated nullable headers.
The wire tenant hint never establishes a verified application tenant. The
native reference matches the public consumer's bounded queue, fetch sizes and
10 ms fetch-queue backoff; it does not increase prefetch capacity.

An independent native producer injects exactly one record for the active offer.
The actual compared handler validates its bytes and metadata and returns.
An independent native administrator must then observe a group commit covering
the exact injected offset. The next offer remains refused until the result is
validated. No application publication or business-handler retry is introduced.
Read-only probes are bounded and do not change offsets. A later committed offset
may cover foreign records in the partition, so exact equality is not required
for a group that consumes the complete topic.

Timing covers both authenticated loopback requests, native publication,
consumer delivery, handler verification and broker commit visibility. Separate
handler-return-to-commit-observation samples include bridge and probe latency;
they do not represent the isolated duration of the native commit call.
The independently running producer, administrator and broker resources remain
unknown and separate from the measured consumer worker. Public wrapper startup,
trust checks, admission and cancellation policies have no complete native parity.

Verification uses three actual records per profile. Short windows use
1/2-second phases; a single
`--sustained-measure` trial uses 60/180-second phases. Rates are integers 1..20,
batch size is 1, STANDARD sampling is 0.1 in windows and DETAILED is 1.
One pending record and last-offset cursors are retained per profile. Numeric
visibility samples are bounded to 4803 per profile. Reports omit private keys,
credentials, payloads, tenant hints, raw offsets, group and connection identities.
The owned fixture must retain the corpus with `min.compaction.lag.ms=3600000`.

These checks do not prove a business transaction, end-to-end exactly-once
delivery, calibrated overhead or a release gate. Five paired repetitions and
the one-hour soak remain separate owner-deferred work.

## Separate coordinator observations

Checked timed windows retain per-profile `coordinatorResource` records for CPU,
sampled RSS/heap, event-loop utilization/delay and GC. This separate parent
lifecycle includes aggregate native producer/administrator, authenticated control
bridge, collector, orchestration and observer overhead, including parent
librdkafka threads. Fixture startup/retirement, final protocol checks, comparison
completion checks and report writing are outside that boundary. Untimed
verification keeps its report shape without these fields.

Workers, Python supervision, child processes and the external broker are
excluded. Parent RSS includes native memory; JavaScript heap excludes native
buffers. Producer/administrator and broker costs remain individually unknown;
aggregate coordinator accounting does not isolate them. Keep resource scopes
separate; do not sum overlapping observations, infer exhaustive peaks or assign
shared costs to tenants. Original verified TLS/SASL, exact native injections,
binary/empty/tombstone data, repeated nullable headers, actual handler counts,
independently observed group commits and physical retirement remain mandatory.

The existing private disposable test directory setting may retain the checked
reports; default temporary reports are removed. Load profiles, sample counts,
privacy/SDK gates and repeated/soak acceptance requirements are unchanged.
These observations establish no isolated native commit-call latency, business
transaction, exactly-once effect, calibrated capacity or complete resource parity.
