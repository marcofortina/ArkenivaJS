<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it> -->

# Native JSON workflow verification

Build the workspace and choose a fresh absolute external report directory:

```sh
pnpm --filter @arkenivajs/benchmark-foundation json --verify /private/json-verification
```

Four isolated profiles compare native Node JSON/Ajv with the public JSON service
and actual standard/detailed SDK instrumentation. The schema compiler uses the
same pinned Draft 2020-12 backend and reviewed equality patch. Checks cover parse,
deterministic compact/pretty serialization, valid/invalid schema results and one
deployment-approved mapping using grammar version 1.0.0.

The corpus preserves leading-zero identifiers, nested Unicode text, array order
and empty arrays. It verifies explicit boolean conversion, concatenation,
coalescing, an omitted missing field and an existing null field. An invalid
identifier must expose the stable `/id` schema path. Every workflow leaves its
input unchanged. Public results also retain immutable descendants and safe
prototypes; malformed input, dangerous keys and unknown catalogs are rejected.
Reports and actual SDK exports must exclude payload values.

The native baseline validates through Ajv and applies one ordinary fixed
application projection for this exact corpus. It does not implement the general
versioned mapping interpreter. It omits framework hostile-object capture,
interpreter/resource limits, worker isolation, deadlines and lifecycle policy;
this comparison cannot establish arbitrary-mapping equivalence.

`--verify` keeps the functional verification without measurements. `--smoke`
performs 20 warmup and 100 measured calls for each of parse, stringify, validate
and transform, in each of the four profiles. All profiles use the same finite
corpus. Exactly 480 results per profile are retained under that fixed bound and
checked after timing against independently constructed expected values. Completion
rejects altered or missing results, excess callbacks and input mutation. Actual
Tinybench millisecond samples are retained, excluding warmup samples. Fixed-size
result capture is included in each operation's latency in both implementations.

Measured profiles use the [Linux supervisor](./supervised-resources.md). Original
worker measurement-window CPU/RSS/heap, event-loop and GC observations remain
separate from whole-lifecycle Node resources. Lifecycle CPU includes Node worker
threads, bridge/worker startup, verification, warmup, measurements, result checking,
export and physical cleanup. The Python observer, parent and collector are excluded.
Sampled summed process RSS can repeat shared pages and miss brief peaks; it is not
unique physical memory. Inaccessible or truncated observations fail the comparison.
Both modes retain `releaseGate: false`; calibrated dedicated-runner budgets, five
paired repetitions and one-hour soak acceptance remain separate work. `--full`
remains unsupported.

## Checked operation windows

Use one declared operation and a fresh private output directory in an owned VM:

```sh
ARKENIVA_JSON_WINDOW_DISPOSABLE=1 pnpm --filter @arkenivajs/benchmark-foundation json --sustained-smoke --operation transform --rate 5 --batch 1 --output /private/json-window
```

Select `parse`, `stringify`, `validate` or `transform`. The short functional
mode offers one second of warmup and two seconds of steady work in each of the
four profiles. `--sustained-measure` selects one controlled trial with 60 seconds
of warmup and 180 seconds of steady work. Rate is an integer from 1 to 20 and
batch size must be 1. The long mode explicitly selects the sustained resource
profile and its finite 300-second worker budget; existing smoke keeps its
original profile and limits.

Every returned value is checked outside the inner operation timer against the
same fixed corpus and independently constructed expected projection. Leading
zeros, array order, null and omitted fields retain their existing verification.
Only one returned result is held at a time. Completion reconciles actual calls
and checked results, rejects callbacks for unselected operations and verifies
that the source input remains unchanged. No payload or returned value is saved
in a report or SDK export.

Warmup/steady numeric checkpoints and separate lifecycle observations retain
`validation: UNVERIFIED` before acceptance. A refused supervised worker cannot
produce an accepted report. All owned processes must retire and resource reads
must remain complete. Standard sampling is 0.1, detailed sampling is 1, and SDK
drop/export/privacy checks remain active.

Inner timings, full offered-call timings, worker process windows and complete
supervised lifecycle counters retain distinct scopes. Process CPU includes its
worker threads and process RSS includes their memory; coordinator heap values
are not a sum of worker-thread heaps. The Python observer, parent and collector
remain outside the process resource coverage. No arbitrary-mapping equivalence,
calibrated overhead, capacity, repeated-run variance or release claim is made.
The original bounded verification and four-operation smoke remain available.

## Separate coordinator observations

Timed smoke and checked windows retain per-profile `coordinatorResource`
observations for CPU, sampled RSS and heap, event-loop utilization and delay,
and GC. They cover the coordinator profile lifecycle, including collector work
and observer overhead. Untimed verification keeps its existing report shape.

The scope excludes worker processes and threads, the Python process-tree
observer and external processes. Keep these records separate from measured
worker windows and supervised whole-lifecycle observations; do not sum
overlapping scopes or treat sampled memory as exhaustive peaks. These
observations do not establish tenant allocation, calibrated production budgets,
five paired repetitions or one-hour soak acceptance.
