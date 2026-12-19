# Process diagnostics comparison

Build the workspace, then use a fresh absolute output directory outside the repository:

```sh
pnpm --filter @arkenivajs/benchmark-foundation diagnostics --verify /private/diagnostics-verification
```

The tool starts four fresh sequential Node processes: bare native counters,
the public diagnostics plugin, and the actual standard/detailed SDK profiles.
Each verifies twenty frozen snapshots against native CPU bounds, the current
process identity, real UTC timestamps and positive native memory values.
The worker's optional delay histogram is disabled. Interval event-loop utilization may
be absent before any activity; different processes need not report equal ratios.

`--verify` records functional evidence with `measured: false`, no latency samples
and no worker resource measurement result. `--smoke` exercises the optional sampling
path with Tinybench: one snapshot operation, 1,000 warmup iterations and at least
10,000 completed samples per profile. Sampling is exploratory tool verification,
not release performance acceptance; every report retains `releaseGate: false`.

Separate coordinator observations retain process CPU, bounded memory, event-loop
utilization/delay and GC across each profile lifecycle, including collector work.
These are defined in the benchmark README; they do not enable the worker's delay
histogram or replace its measured process window. Short unsampled coordinator
delay remains `null`, and child or external process resources are not included.

CPU counters are cumulative process measurements, memory values are instantaneous,
and comparison resources cover the entire isolated process. They cannot be
attributed to a tenant or request. There is no application input corpus. No
artificial spans or metrics are added to the snapshot method; standard/detailed
modes use the actual SDK and retain its export/drop checks. With this pure
snapshot operation the owned collector receives no telemetry bodies; zero
exports are expected and do not demonstrate exporter delivery.

The baseline uses the same native process and perf-hooks sources, freezes its
snapshot and tracks the same interval semantics. Framework construction,
validation and lifecycle remain additional work. No five-repetition campaign,
one-hour soak, dedicated-runner budget or production performance claim is made.

## Explicit checked windows

After building, choose one operation and a fresh private absolute output directory:

```sh
pnpm --filter @arkenivajs/benchmark-foundation diagnostics --sustained-smoke --operation snapshot --rate 5 --batch 1 --output /private/diagnostics-window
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

Every offered snapshot must contain immutable data fields, the current process
identity, a valid UTC timestamp bounded by the actual local clock, monotonic
CPU counters bounded by native process reads, positive memory values and a
valid optional event-loop utilization ratio. Snapshot payloads are not retained
in reports. No per-snapshot telemetry is fabricated; zero collector bodies
remain expected for this workload.
