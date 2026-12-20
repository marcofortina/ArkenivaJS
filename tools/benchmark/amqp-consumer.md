<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it> -->

# Native AMQPS consumer settlement and redelivery comparison

Use the existing owned RabbitMQ fixture with verified AMQPS and restricted
service credentials. Set `ARKENIVA_AMQP_FIXTURE` to its private metadata file and
`ARKENIVA_AMQP_BENCHMARK_DISPOSABLE=1`. Keep reports outside the repository.

```sh
node tools/benchmark/amqp-consumer.mjs --verify /private/amqp-consumer-verify
node tools/benchmark/amqp-consumer.mjs --sustained-smoke --operation consumeAck --rate 5 --batch 1 --output /private/amqp-consumer-ack
node tools/benchmark/amqp-consumer.mjs --sustained-smoke --operation consumeNackRequeue --rate 5 --batch 1 --output /private/amqp-consumer-requeue
```

Four profiles compare the pinned amqplib consumer and the public consumer with
instrumentation off, standard and detailed. All use the same verified TLS,
restricted credentials, pre-existing topology, prefetch 1, nonpersistent 1024-byte
body and scalar headers. A wire tenant hint cannot establish verified identity.
The administrator creates only random owned test resources; compared clients
cannot provision topology. Queue limits remain 128 messages and 128 KiB, with
rejected overflow.

Each offer independently publishes one message with a real native confirm.
`consumeAck` validates the actual delivery and locally submits one ack.
`consumeNackRequeue` submits one nack with requeue, observes the matching actual
redelivery and then locally submits one ack. It never republishes the message.
A single pending result retains admission until validation. Verification checks
ack, requeue/redelivery and ack again before sampling.

Inner timing includes native injection, publisher confirm, delivery verification
and local settlement; the requeue case includes redelivery. At completion, the
consumer service retires before independent checks for empty queues and zero
consumers. Local submissions and final queue observations do not constitute a
broker ack receipt, business commitment or end-to-end exactly-once delivery.
The native baseline omits complete public capture, admission, single-use handle,
cancellation and recovery policies.

Short windows use one second of warmup and two seconds of steady work. A single
`--sustained-measure` trial uses 60/180 seconds. Rates are integers 1..20, batch
size is 1, STANDARD sampling is 0.1 and DETAILED sampling is 1. Worker CPU/RSS
include the separate native injection/observation connection. Parent collector,
administrator and broker resources remain separate and unknown. Raw phase and
physical lifecycle checkpoints stay unverified until counts, privacy, exporter
quality and cleanup pass review. Reports omit payloads, credentials, tenant hints,
message identities and connection/topology values. No calibrated overhead,
capacity, repeated-campaign, one-hour soak or release gate follows from a probe.

## Separate coordinator observations

Checked timed windows retain per-profile `coordinatorResource` records for CPU,
sampled RSS/heap, event-loop utilization/delay and GC. This separate parent
lifecycle includes collector, orchestration, parent connection callbacks and
observer overhead. Topology setup/retirement, final empty-queue checks,
comparison completion checks and report writing are outside that boundary.
Untimed verification keeps its report shape without these fields.

Workers, Python supervision, native child processes and the external broker
are excluded. Administrator and broker costs remain individually unknown;
aggregate coordinator accounting does not isolate them. Keep resource scopes
separate; do not sum overlapping observations, infer exhaustive peaks or assign
shared costs to tenants. Original verified AMQPS, restricted credentials, exact
message/header checks, local ack/nack semantics, matching redelivery, empty
queues and physical worker/topology retirement checks remain mandatory.

The existing private disposable test directory setting may retain the checked
reports; default temporary reports are removed. Load profiles, sample counts,
privacy/SDK gates and repeated/soak acceptance requirements are unchanged.
These observations establish no broker acknowledgment receipt, durable business
commitment, calibrated capacity or complete infrastructure/resource parity.
