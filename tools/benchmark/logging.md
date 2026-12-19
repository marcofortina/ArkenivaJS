# Acknowledged structured logging comparison

Build the workspace and choose a fresh absolute output directory outside Git:

```sh
pnpm --filter @arkenivajs/benchmark-foundation logging --verify /private/logging-verification
```

Four fresh sequential Node profiles exercise Pino 10.4.0 directly, the public
logging plugin and actual standard/detailed SDK modes. Every profile uses the
same synchronous acknowledging Writable destination with JSON parsing and
privacy checks. Preflight verifies actual redacted output, immutable input
fields, child bindings and level filtering against received rows.

`--verify` records `measured: false`, no timing samples and null resource results.
`--smoke` tests two operations, `info` and `childInfo`, with 100 warmup iterations
and at least 1,000 samples each. A final flush checks actual rows against sampled
and warmup work. It records byte/row acknowledgements and verifies the public
logger's real drop, write-failure, flush-failure and pending-byte counters.
Bare Pino has no invented equivalents for those framework counters.

The private fixture value must not appear in received JSON, telemetry or the
report. Redaction parity is limited to this fixed nested structured field;
the framework retains its broader message scrubbing, safe error handling,
context isolation, bounds and lifecycle policy. No artificial per-log spans or
metrics are added. SDK export/drop checks remain active.

Destination JSON parsing and validation costs are included equally in every
profile. Synchronous destination acknowledgement is not disk/fsync durability
or proof of a remote log collector. Construction and final flush are outside
per-call timing; process resources remain aggregate values. Reports always use
`releaseGate: false`. No asynchronous-backpressure, production transport budget,
five-repeat campaign or one-hour soak acceptance is claimed.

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

## Explicit checked windows

Choose one operation and a fresh private absolute report directory:

```sh
pnpm --filter @arkenivajs/benchmark-foundation logging --sustained-smoke --operation info --rate 5 --batch 1 --output /private/logging-window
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

Select `info` or `childInfo` with batch 1. Each actual destination row is parsed,
counted and checked for message, service identity, child binding and redacted
credentials. A filtered or unwritten offer fails validation. End-of-profile
flush reconciles exact offered writes with destination counts and checks the
public drop/failure/pending counters. The acknowledging destination remains
synchronous and in memory; these are not filesystem durability measurements.
