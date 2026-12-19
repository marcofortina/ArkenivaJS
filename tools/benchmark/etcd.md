<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it> -->

# Native etcd revision, watch and lease verification

Build the workspace and load the private environment for the
[owned authenticated mTLS fixture](../../packages/database-etcd/test/fixtures/README.md):

```sh
python3 packages/database-etcd/test/fixtures/run.py /private/etcd-environment.json \
  pnpm --filter @arkenivajs/benchmark-foundation etcd --verify /private/etcd-verification
python3 packages/database-etcd/test/fixtures/run.py /private/etcd-environment.json \
  pnpm --filter @arkenivajs/benchmark-foundation etcd --smoke /private/etcd-smoke
```

Four isolated profiles compare pinned `etcd3@1.1.2` with the public provider and
actual standard/detailed SDK instrumentation. Actual server operations preserve
binary values and exact bigint revision/version metadata. Concurrent CAS calls
using the same revision have exactly one winner. Three watch events retain
order, bytes and revisions. A real lease attaches a key, accepts keepalive and
is explicitly revoked; independent native TTL readback first observes aging,
then an acknowledged increase after keepalive. Native readback confirms key removal and
server lease retirement.

Both paths capture explicit private client identities and CA material before
connecting, disable unary retry policies and require verified localhost mTLS.
Healthy native/public controls precede wrong-hostname and unauthorized-client
rejection checks. The native reference uses ordinary driver builders, native
watch responses and a lease with automatic keepalive disabled; its explicit
keepalive is one native request, while the public API starts its managed loop.
This verifies effects, without claiming identical background renewal scheduling.

An independent parent observer checks four distinct random profile namespaces
absent before claiming ownership and empty after cleanup. Cleanup deletes only
those exact owned namespaces. Reports and actual SDK exports exclude keys, prefixes, values,
connection strings and identity paths. Prefixes do not authenticate tenants.

The native valid-corpus reference omits portable input admission, cancellation
ownership, stream gap handling and lease ownership policy. Compaction,
disconnect/reconnect, expiry duration and multi-member failover remain separate
conformance scenarios. `--verify` preserves its existing watch, concurrent CAS,
lease-aging/renewal and negative TLS/identity controls without latency sampling.

`--smoke` adds one narrow scenario: a create-only transaction using
`compareAndSwap({expectedRevision: 0n, ...})` on a fresh owned key for every
callback. Each profile executes 20 warmup callbacks and exactly 100 retained
Tinybench samples. Every sequential callback awaits the actual successful
transaction acknowledgment. There is no harness callback retry or hidden queue.
One extra create-only CAS against an existing key must return false after timing;
it must not change the bytes or version of that key.

The parent independently reads every created key through a separate pinned
native `etcd3` client after all profiles finish. Each range is limited to 121
records (120 expected plus one overflow sentinel), 32 KiB of observed key/value
bytes and a 64 KiB gRPC receive limit. It verifies exactly 480 keys overall,
their exact binary values, version one and positive modification revisions that
increase with each profile's sequential callbacks. Revisions stay as bigint;
global revisions need not be adjacent. Only numeric summaries reach reports.
The keys are then removed and every exact owned namespace is independently
checked empty; cleanup is also attempted in `finally` on failure.

This measures fresh-key CAS creation, not update-CAS, watch/lease throughput,
multi-member concurrency or failover. Worker process resource observations
exclude the parent readback client and external etcd server; those resource
costs remain explicitly unknown (`null`). Reports retain `releaseGate: false`;
no complete resource parity, calibrated performance budget, five repetitions
or one-hour soak acceptance is claimed. Unsupported modes reject before opening
a native connection.

## Checked mutual-TLS create-only CAS windows

Each fixed offer awaits one actual create-only transaction acknowledgment under
the existing verified client identity. At most 4800 sequential callbacks are
admitted per profile. Overflow, unmatched validation, malformed counts or late
acknowledgments reject completion. An existing-key create still has to fail
without altering the original value. Closing observation admission does not
claim rollback of an already acknowledged transaction.

```sh
ARKENIVA_ETCD_BENCHMARK_DISPOSABLE=1 pnpm --filter @arkenivajs/benchmark-foundation etcd --sustained-smoke --operation casCreate --rate 5 --batch 1 --output /private/etcd-window
```

Functional warmup/steady phases last one/two seconds. `--sustained-measure` uses
strict 60/180-second phases with STANDARD/DETAILED sampling .1/1. The original
100/20 smoke path, application deadlines, disabled retries, broker quota and
transaction limits remain unchanged. Original byte/revision, watch, lease and
CAS-race controls stay untimed.

Before final reporting an independent native parent reads every retained key
and checks exact four-byte values, version one and increasing bigint revisions,
then removes only its four preverified owned namespaces and closes its client.
Checked readback is bounded at 4800 keys, 1MiB gRPC response and 512KiB aggregate
key/value bytes; truncated or incomplete ranges reject acceptance. Legacy
readback retains its original 120-key, 64KiB response and 32KiB byte limits.
Whole supervised worker retirement is required. Parent/server resources remain
unknown. Update-CAS, watch/lease performance, compaction, partitions, multi-member
behavior, calibrated budgets, five repetitions and one-hour soak remain separate
acceptance work; a namespace prefix does not establish tenant authorization.

## Separate coordinator observations

Timed smoke and checked windows also retain per-profile `coordinatorResource`
records for CPU, sampled RSS and heap, event-loop utilization and delay, and GC.
They cover the coordinator profile lifecycle, collector work and observer
overhead. Untimed verification keeps its existing report shape.

Initial native range probes and the final independent revision readbacks and
key cleanup occur outside these per-profile windows. Their separate native
observer cost remains unavailable, as recorded by `parentObserverResources`.
The coordinator scope excludes workers, native child processes, the Python
process-tree observer and external etcd servers. Keep these records separate
from worker and process-tree observations; do not sum overlapping scopes or
infer exhaustive memory peaks or tenant allocation. Exact revision/version
checks and final key retirement remain mandatory. These functional observations
provide no calibrated capacity, full-policy overhead or release acceptance.
