<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it> -->

# Actual PostgreSQL query comparison

Timed smoke and checked windows also retain a separate `coordinatorResource`
for every profile. This aggregate includes the collector, orchestration and
observer overhead from before worker launch through physical worker retirement
and any supervised lifecycle checkpointing. It excludes child processes, the
Python supervisor, PostgreSQL, comparison completion checks and final report
writing. Worker and process-tree resource fields retain their scopes;
verification reports retain their original shape without coordinator fields.

Coordinator observations report CPU seconds, interval-sampled RSS/heap bytes,
event-loop utilization/delay and in-window GC. Resource boundaries freeze
before bounded GC delivery draining; absent delay samples remain null. Sampled
memory can miss brief peaks. Do not combine RSS scopes or treat whole-profile
observations as query, tenant or measured worker-window costs. PostgreSQL
server resource costs remain unknown.

Build the workspace, load the owned disposable TLS fixture environment and choose
a fresh absolute external report directory:

```sh
pnpm --filter @arkenivajs/benchmark-foundation sql-query --verify /private/sql-query-verification
```

Four isolated profiles compare native `pg`/`pg-cursor` with the actual public SQL
service, including standard and detailed telemetry. Real PostgreSQL 17 or 18
returns integer/text rows, repeated bound values and a bigint above the safe
JavaScript integer range. Quotes and SQL punctuation remain bound text. Native
pool inspection verifies that every checkout has been released. Actual SDK exports
and reports must exclude connection details and binding values.

The native baseline uses fixed positional statements corresponding to this exact
read-only named-bind corpus. It resets sessions, enforces UTF8 and verified TLS,
and reads at most two rows through a cursor before closing it. It does not replace
the framework bind compiler with text substitution. Framework capture, admission,
fingerprinting, cancellation and lifecycle policy remain additional work.

`--verify` records functional checks without samples. `--smoke` measures at least
100 actual query completions per profile after 20 warmups, with concurrency one
and a pool capped at two connections. Child CPU and sampled memory include the
measurement machinery; database-server CPU is not measured.

Both modes retain `releaseGate: false`. This small SELECT corpus does not establish
transaction correctness, write outcomes, all-driver equivalence, dedicated-runner
performance budgets, five paired repetitions or one-hour soak acceptance.

## Checked verified-TLS SELECT windows

The checked path validates each actual bound row before completing a fixed
offer. It preserves the named/repeated bindings, quoted marker, native session
reset, two-row cursor bound and two-connection pool. No row corpus is retained.
At most 4800 sequential callbacks are admitted per profile; overflow, changed
rows, unmatched validation, malformed counts or occupied pool checkouts reject
completion. Disposal also closes observation admission and rejects late rows.

```sh
pnpm --filter @arkenivajs/benchmark-foundation sql-query --sustained-smoke --operation queryOne --rate 5 --batch 1 --output /private/sql-window
```

The existing explicit disposable PostgreSQL environment and verified CA remain
mandatory. Functional windows use one-second warmup and two-second steady
phases. `--sustained-measure` uses strict 60/180-second phases. STANDARD/DETAILED
sampling is .1/1. Original bigint precision, named binding and wrong-SAN
controls remain separate from timing. Whole supervised lifecycle observations
must prove actual worker retirement. Parent collector and PostgreSQL server
costs remain excluded; transactions, writes, all-driver parity, calibrated
budgets, five repetitions and one-hour soak remain separate acceptance work.
