<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it> -->

# Redis cache comparison

Build the workspace and use the private environment runner from the
[owned Redis fixture](../../packages/database-redis/test/fixtures/README.md):

```sh
python3 packages/database-redis/test/fixtures/run.py /private/redis-environment.json \
  pnpm --filter @arkenivajs/benchmark-foundation cache --verify /private/cache-verification
```

The harness requires explicit disposable-fixture opt-in, authenticated Redis TLS
on the owned loopback forward and a supplied CA. Native `redis` and the public
Redis/cache plugins run in four fresh isolated processes, including actual
standard/detailed SDK exports. Direct raw commands independently inspect the
versioned JSON envelope, finite native TTL, expiry and corrupt-state preservation.
Cache reads must return fresh values; successful and repeated deletion return
their actual distinct outcomes. No in-memory adapter participates.

Each invocation owns one random namespace. Cleanup removes only its four exact
keys before closing its connection; finite TTL also bounds interrupted residue.
Reports and exports exclude values, key namespace, credentials, local addresses
and CA paths. No credential environment mapping is retained in reports.

`--verify` records functional evidence without latency or resource samples.
`--smoke` exercises 20 warmup and at least 100 sequential acknowledged
set/get/delete roundtrips per profile, with actual value/deletion assertions.
Each recorded operation is three commands, not three independently timed samples.
Whole child CPU and sampled memory include client work, wrapper serialization,
instrumentation and measurement overhead; Redis server CPU is not measured.

The baseline performs Ajv envelope validation on this fixed valid JSON corpus.
Framework recursive traversal/capture limits, cancellation, admission, lifecycle
and observation policies add work. Their full hostile-input policy is not
duplicated by the baseline. This does not measure tenant authorization or
multi-pod concurrency. Both modes retain `releaseGate: false`; performance budgets,
five paired repetitions and a one-hour soak remain separate acceptance work.

The Redis integration CI job runs `test:integration:cache` on all supported Node
lines. It validates both bounded harness modes and a healthy wrong-SAN endpoint;
those tests verify execution and TLS rejection, without accepting timing budgets.

Timed smoke and checked windows also retain a separate `coordinatorResource`
for every profile. This aggregate process window includes the loopback telemetry
collector and worker lifecycle coordination through physical retirement. It
excludes workers, Python and the Redis server. Coordinator CPU, 50 ms sampled
RSS/heap, event-loop utilization/delay and GC must not be assigned to individual
operations or tenants, combined with worker RSS, or equated with the operation
interval. Short memory peaks may be missed. `--verify` retains its original
nonmeasured shape without coordinator observations.

`ARKENIVA_CACHE_SMOKE_TEST_DIRECTORY` may select a fresh private absolute external
directory to retain actual smoke and verification reports. Failed assertions
still fail the test and cannot create verified results. TTL, Redis admission,
command/result checks and physical cleanup remain unchanged.

## Checked fixed-offer cache windows

Use the existing explicitly disposable Redis fixture with its private
`ARKENIVA_REDIS_URL` and verified CA. Select one acknowledged set/get/delete
roundtrip per offer and a fresh external absolute report directory:

```sh
node tools/benchmark/cache.mjs --sustained-smoke --operation roundtrip \
  --rate 5 --batch 1 --output /absolute/external/cache-window-probe

node tools/benchmark/cache.mjs --sustained-measure --operation roundtrip \
  --rate 5 --batch 1 --output /absolute/external/cache-window-trial
```

The disposable marker `ARKENIVA_REDIS_DISPOSABLE=1` is mandatory. The probe
uses one second of warmup and two seconds of steady work; the single
controlled trial uses 60/180 seconds per isolated profile. Rates are integers
from 1 to 20 and batch size is one. Each callback reuses the existing native
Redis/Ajv or public cache workload with the original versioned JSON envelope
and 30-second TTL. It awaits set, checks the exact decoded get result and
requires an acknowledged successful deletion. Every completed result must
also pass the outer validation counter.

Before completion, the actual native connection must remain ready and all
four owned key slots must independently read back as absent. These four
readbacks are outside the inner callback latency. Counters reconcile warmup,
steady, completed and validated calls without retaining private results.
STANDARD/DETAILED sampling is .1/1. Legacy verification and smoke remain
unchanged, including actual expiry, corrupt-state preservation and wrong-SAN
TLS rejection controls.

The Redis CI job sets `ARKENIVA_CACHE_WINDOW_TEST_DIRECTORY` to a private
directory outside the checkout. It retains only JSON from that directory
in a separate cache artifact for each Node version for 14 days. When a
worker fails, inspect the last phase, saturation and scheduling drops,
worker failure stage and lifecycle observations. Partial observations stay
`UNVERIFIED`. Collecting them never overrides a failed probe.

Inner timings include actual acknowledged Redis calls and decoded-result
checks. Whole worker/supervised lifecycle resources exclude Redis server
CPU/memory. The fixed valid corpus does not establish complete policy or
resource equivalence, tenant or multi-pod behavior, calibrated capacity or
overhead, repeated campaigns, soak acceptance or release readiness.
