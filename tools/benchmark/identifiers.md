# Identifier comparison

The UUID workload compares the public identifier service with `node:crypto`
`randomUUID()` and `uuid@14.0.3`, including the same canonical/version policy for
parsing and validation. UUIDv7 uses explicit options in both implementations.
Identifiers are not authorization tokens, and the uniqueness preflight is only
a bounded sanity check.

Run functional verification after building the workspace:

```sh
pnpm --filter @arkenivajs/benchmark-foundation identifiers --verify /private/new-identifier-verification
```

The absolute output directory must be new, outside the checkout, with an existing
parent. Four sequential child processes exercise `BASELINE`, `FRAMEWORK`,
`STANDARD` and `DETAILED`. Each checks actual generation, canonical parsing and
invalid versions. Verification writes `measured:false` and no timing results.

An explicitly requested exploratory measurement uses `--smoke` instead of
`--verify`. Tinybench warms up each operation for 1,000 iterations and retains
10,000 samples. Reports contain nanosecond latency quantiles, operations per
second and aggregate child-process CPU, memory, event-loop and GC observations.
Sampling and timer overhead remain part of this short microcomparison. CPU and
memory are process totals, not resource usage attributed to an individual UUID.

Identifier methods have no automatic per-operation telemetry. The standard and
detailed profiles install the actual telemetry SDK without adding artificial
spans or counters. Export quality and received payload counts are reported even
when no payload is emitted. Input identifiers never appear in reports or labels.

Both commands set `releaseGate:false`. Neither one repetition nor the functional
preflight establishes a performance budget, randomness proof, distributed UUIDv7
ordering or production acceptance. Complete comparative campaigns, five repeated
runs and soak evidence require their separate approved execution profile.

## Explicit sustained operation batches

```sh
node tools/benchmark/identifiers.mjs --sustained-smoke --operation uuidV4 --rate 5 --batch 256 --output /private/uuid-batch-smoke
node tools/benchmark/identifiers.mjs --sustained-measure --operation uuidV4 --rate 5 --batch 256 --output /private/uuid-batch-duration
```

Choose one declared operation: `uuidV4`, `uuidV7`, `parseV4`, `parseV7`,
`validateV4`, `validateV7` or `rejectNoncanonical`. Rates are integers from
1 through 20 offered batches/second; a batch contains 1 through 256
helper calls. All four modes use the same operation, fixture, batch size,
rate and concurrency one. Work and result checks share admission; late or
saturated offers are discarded and counted without queues or retries.

The short mode uses a one-second warmup and two-second steady phase and
remains `FUNCTIONAL_PROBE`, `measured: false`. The duration mode requires
60 seconds of warmup and 180 seconds of steady traffic per mode, declares
`CONTROLLED_MEASUREMENT`, and takes approximately sixteen minutes plus
setup. Both retain `releaseGate: false`; neither runs five repetitions or
a one-hour soak. These explicit modes leave existing `--verify` and
`--smoke` behavior unchanged.

Semantic result checks run outside the inner batch timer. The timer includes
callback dispatch, bounded result capture and synchronous-result guards. UUIDs
must be canonical and of the requested version, with no duplicates inside
the current batch; parsed values must have exact fields and remain frozen.
Validation results must match the selected predicate. A fixed result vector
is cleared after each batch. Reports and private `warmup-observations.json`
and `steady-observations.json` checkpoints retain numeric timing and count
observations, without UUID results. Checkpoints remain `UNVERIFIED` and are
written before their strict load gates.

`sampleCount` counts batches. Inner latency percentiles describe complete
batches, while throughput separately counts completed batches and validated
helper calls. **Individual-call tail latency is not observed**; dividing a
batch percentile by its size does not establish an individual-call p95.
The existing direct-call microcomparison remains separate.

Steady process resources cover scheduling, result retention/validation,
GC and actual background SDK work. Parent/collector and external-server
resources are excluded; sampled RSS is not PSS or an exact instantaneous
peak. STANDARD defaults to trace sampling 0.1 and DETAILED to 1 in these
explicit modes. Pure identifier methods still add no artificial per-call
spans. The native baseline receives the same result checks. These data do
not establish randomness, global uniqueness, maximum capacity, calibrated
instrumentation overhead or production release acceptance.
