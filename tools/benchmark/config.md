# Configuration service comparison

Build the workspace and select a fresh absolute output directory outside Git:

```sh
pnpm --filter @arkenivajs/benchmark-foundation config --verify /private/config-verification
```

Four sequential isolated Node profiles exercise flat native YAML/Ajv values,
the public configuration plugin and actual standard/detailed SDK modes. The
fixed corpus has no secrets. Defaults, YAML, explicit environment data and
runtime values verify their precedence without changing `process.env`.
Preflight also checks nullable/missing keys, immutable earlier snapshots,
validated reload and unchanged state after a rejected reload.

The sampled service operations are `get`, `require`, `has`, `snapshot` and
`reload`. Configuration construction, YAML parsing, schema compilation and
filesystem work occur before sampling. A uniform asynchronous wrapper is used
for every operation in every mode because reload is asynchronous. Diagnostic
callbacks discard metadata in this scenario; no audit-delivery claim is made.
No artificial per-read spans or counters are added.

`--verify` records functional evidence with `measured: false`, no timing samples
and null resource results. `--smoke` only tests the optional sampling path with
100 warmup iterations and at least 1,000 completed samples per operation/profile.
Every report retains `releaseGate: false`; no acceptance or repeated campaign
is inferred. The fixed data marker must not reach telemetry or reports.

Timed smoke and checked windows also retain a separate `coordinatorResource`
for every profile. This aggregate process observation includes the loopback
collector and worker lifecycle coordination. It records CPU, sampled RSS/heap,
event-loop utilization/delay and GC; workers and external processes are excluded.
It is not the worker's sampled operation interval or a per-operation allocation.
Memory peaks use 50 ms samples and may miss shorter peaks. `--verify` retains its
original nonmeasured report shape, without coordinator observations.

Tests may set `ARKENIVA_CONFIG_LOGGING_SMOKE_TEST_DIRECTORY` to an existing fresh
private absolute directory outside Git to retain both configuration and logging
smoke/verification reports for inspection. Assertion failures still fail the test.

The baseline uses YAML 2.9.1, Ajv 8.20.0 and flat frozen values for this corpus.
It does not implement production secret handling, environment grammar, protected
paths, preflight coordination, audit policy or general nested reload semantics.
Those framework guarantees remain additional work and retain their runtime tests.
No security-policy equivalence, loading benchmark, release budget, five-repeat
campaign or one-hour soak evidence is claimed.

## Explicit checked windows

Choose one operation and a fresh private absolute report directory:

```sh
pnpm --filter @arkenivajs/benchmark-foundation config --sustained-smoke --operation reload --rate 5 --batch 1 --output /private/config-window
```

The short functional trial uses one second of warmup and two seconds of steady
work per profile. `--sustained-measure` selects one controlled 60/180-second
trial. Rates are integers from 1 to 20 offers per second. Four fresh process
profiles run sequentially with the existing native/public/SDK implementations;
standard sampling is 0.1 and detailed sampling is 1. All actual returned values
are checked outside the inner operation timer. Complete offered-call samples
also include result validation and scheduling ownership.

Private numeric phase files retain `validation: UNVERIFIED` before acceptance.
Errors, pending work and scheduling or saturation drops reject the trial.
Single-trial observations do not establish calibrated capacity, production
resource overhead, repeated-run variance, individual-call tails or release
acceptance. Original `--verify` and `--smoke` remain available.

Select `get`, `require`, `has`, `snapshot` or `reload`. Read operations permit
batches of 1 to 256 actual calls. Reload requires batch 1 and reads the committed
count after each awaited reload; readback is included in both baseline and
framework operation timing. A failed reload cannot produce successful readback.
Alternating values are verified across warmup and steady phases. Snapshot
values must match the immutable fixed corpus; reports retain no configuration
payloads. Legacy reload sampling keeps its original workload.
