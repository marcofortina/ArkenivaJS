<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it> -->

# Core capability resolution comparison

Timed smoke and checked windows also retain a separate `coordinatorResource`
for every profile. This aggregate includes the collector, orchestration and
observer overhead from before worker launch through physical worker retirement
and any supervised lifecycle checkpointing. It excludes child processes, the
Python supervisor, external processes, comparison completion checks and final
report writing. Worker resource fields retain their scopes; verification
reports retain their original shape without coordinator fields. These local
observations add no lookup metrics, spans or exporter-delivery exercise.

Coordinator observations report CPU seconds, interval-sampled RSS/heap bytes,
event-loop utilization/delay and in-window GC. Resource boundaries freeze
before bounded GC delivery draining; absent delay samples remain null. Sampled
memory can miss brief peaks. Do not combine RSS scopes or treat whole-profile
observations as individual lookup, batch, tenant or measured worker-window costs.

Build the workspace and choose a fresh absolute external report directory:

```sh
pnpm --filter @arkenivajs/benchmark-foundation core --verify /private/core-verification
```

Four isolated profiles compare native Map lookup with actual public
`app.resolve`/`app.tryResolve`, including installed standard/detailed SDK profiles.
Checks preserve the same immutable capability identity, optional absence and
required absence errors. Each framework process also verifies rejection before
READY and after CLOSED, before acknowledging completion to the parent.

Capability lookup deliberately emits no per-lookup span or metric. The tool
does not add synthetic instruments to make exports appear. The actual installed
SDK must report zero lookup instruments/spans and the collector receives no
lookup bodies. This scenario does not exercise exporter delivery. The private
capability value is also excluded from the structured report.

`--verify` records functional evidence without samples. `--smoke` measures two
batch operations after 100 warmups, with at least 1000 samples each. Every batch
performs 256 lookups and consumes the returned values. Reported latency and
throughput are per batch, not individually timed nanosecond lookup samples.
The fixed hot key permits normal JIT optimization and does not represent dynamic
tenant dispatch. Native Map omits framework lifecycle/dependency checks and
typed errors; whole child CPU and sampled memory include measurement overhead.

Both modes retain `releaseGate: false`. Full application startup/shutdown,
export delivery, dedicated-runner performance budgets, five paired repetitions
and a one-hour soak remain separate workloads and acceptance work.

## Checked lookup windows

Choose one operation and a fresh private output directory:

```sh
pnpm --filter @arkenivajs/benchmark-foundation core --sustained-smoke --operation resolve-256 --rate 5 --batch 1 --output /private/core-window
```

Select `resolve-256` or `try-resolve-256`. Each offer runs the existing batch of
256 actual lookups and consumes its returned aggregate. The outer batch size
must be 1. The short functional trial has one second of warmup and two seconds
of steady work per profile; `--sustained-measure` selects one 60/180-second trial.
Rates are integers from 1 to 20 offered lookup batches per second.

Every aggregate is validated after its inner timer stops. Warmup and steady
numeric checkpoints retain `validation: UNVERIFIED` before acceptance. Errors,
pending work and scheduling or saturation drops reject the trial. Latency
samples describe 256-lookup batches, and helper-call counts describe completed
batches; multiply by 256 for logical lookup counts. Individual lookup tails
and maximum capacity are not observed. Process resources include scheduling,
checks and asynchronous SDK work, while parent/collector resources stay outside.

Native Map/public lifecycle differences remain explicit. No synthetic lookup
telemetry is added, and zero collector bodies are expected. Single-trial
observations do not establish calibrated overhead, variance, release acceptance
or the deferred repeated campaigns and soak. Original modes remain available.
