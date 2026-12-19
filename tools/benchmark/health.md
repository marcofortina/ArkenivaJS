<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it> -->

# Readiness probe comparison

Build the workspace and choose a fresh absolute report directory outside it:

```sh
pnpm --filter @arkenivajs/benchmark-foundation health --verify /private/health-verification
```

Four fresh sequential Node processes run the same owned loopback HTTP dependency
probe: direct Node HTTP, the public health plugin, and the actual standard/detailed
telemetry SDK profiles. Each verifies eight healthy readiness snapshots, changes
the fixture dependency to HTTP 503, confirms failed readiness while liveness stays
live, and restores the dependency. The fixture counts actual requests and changes;
neither a callback stub nor a fabricated readiness result can satisfy verification.

Reports and SDK exports exclude the fixture address and response marker. The
framework emits its actual readiness-duration histogram, without adding synthetic
per-probe spans. Native HTTP responses are fully consumed and connections closed.
Only the parent-owned loopback fixture exposes the bounded readiness control.

`--verify` records functional evidence without latency or resource samples.
`--smoke` exercises one sequential asynchronous `ready` workload per profile with
20 warmup iterations and at least 100 completed samples. Process CPU, sampled
RSS/heap, event-loop and GC observations cover the whole child measurement phase,
not a tenant or individual probe. Both modes keep `releaseGate: false`.

The direct baseline invokes the same actual HTTP callback and reports its result.
Framework registry ownership, startup probes, automatic plugin checks, concurrent
probe coalescing, deadline cleanup and lifecycle policy remain additional work.
This comparison does not measure HTTP health-route middleware, distributed service
latency, startup/shutdown overhead or cancellation under load. It does not replace
dedicated-runner performance budgets, five repetitions or a one-hour soak.

## Explicit checked windows

After building, choose one operation and a fresh private absolute output directory:

```sh
pnpm --filter @arkenivajs/benchmark-foundation health --sustained-smoke --operation ready --rate 5 --batch 1 --output /private/health-window
```

Replace `--sustained-smoke` with `--sustained-measure` for one controlled trial
with 60 seconds of warmup and 180 seconds of steady offered work per profile.
The short functional mode uses one and two seconds. Rates are integers from 1
to 20 offers per second; each offer performs exactly one operation. The four
profiles run sequentially, and every actual result is validated after its
inner timer stops. Inner-operation and complete offered-call samples remain
separate; this is not an individual-call tail or calibrated capacity claim.

Private numeric phase checkpoints are written with `validation: UNVERIFIED`
before acceptance checks. All offers must complete without errors, pending
work or scheduling/saturation drops. A completed controlled trial does not
replace rate calibration, resource comparisons, repeated campaigns or release
gates. The original `--verify` and `--smoke` modes remain available.

The parent reconciles actual HTTP probe requests before writing the final
report. At five offers per second the short trial requires exactly 99 probes,
and the controlled duration requires 4,839. Counts include the existing nine
preflight probes per profile and one additional startup probe in each of the
three framework profiles. Four observed failures, eight readiness changes and
a restored dependency are mandatory. Every offered result must be an immutable
ready snapshot with no failing checks. The external dependency's resource use
is outside child process measurements.

The separate `coordinatorResource` includes the owned readiness HTTP fixture
and collector as one coordinator-process aggregate. It does not isolate fixture
costs or observe real external dependency processes. CPU, bounded memory,
event-loop and GC coverage follows the benchmark README's lifecycle rules,
separately from the child workload window and without per-probe attribution.
