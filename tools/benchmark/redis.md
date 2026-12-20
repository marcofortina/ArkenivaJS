<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it> -->

# Native Redis portable-operation comparison

Timed smoke and checked windows also retain a separate `coordinatorResource`
for every profile. This aggregate includes the collector, orchestration and
observer overhead from before worker launch through physical worker retirement
and any supervised lifecycle checkpointing. It excludes child processes, the
Python supervisor, Redis servers, initial/final native key probes and final
report writing. Worker and process-tree resource fields retain their scopes;
verification reports retain their original shape without coordinator fields.

Coordinator observations report CPU seconds, interval-sampled RSS/heap bytes,
event-loop utilization/delay and in-window GC. Resource boundaries freeze
before bounded GC delivery draining; absent delay samples remain null. Sampled
memory can miss brief peaks. Do not combine RSS scopes or treat whole-profile
observations as per-operation, per-tenant or measured worker-window costs.

Build the workspace and use the private environment runner for the
[owned Redis fixture](../../packages/database-redis/test/fixtures/README.md):

```sh
python3 packages/database-redis/test/fixtures/run.py /private/redis-environment.json \
  pnpm --filter @arkenivajs/benchmark-foundation redis --verify /private/redis-verification
```

Four isolated processes compare native `redis` with the public provider and
actual standard/detailed SDK profiles over verified authenticated TLS. They
check exact UTF-8 including a leading BOM, both NX outcomes, native TTL/expiry,
counter state and actual deletion counts. A separately connected native
subscriber must observe the published message; the returned subscriber count
must be one. This is ephemeral Pub/Sub, not durable processing acknowledgement.

Every invocation owns a random namespace. Shutdown deletes only its four exact
keys and closes the controlled subscriber. An independent final client uses
permitted native GET commands to prove absence before reporting zero remaining
keys. The application ACL is never widened for the comparison. Reports and
exports exclude values, keys/channels, credentials, CA paths and endpoints.

`--verify` emits no latency/resource samples. `--smoke` exercises 20 warmup and at
least 100 completed sequential set/get/increment/delete sequences per profile.
Each recorded roundtrip is four portable operations, not four separately timed
samples. An independent native read verifies the counter against the actual
acknowledged invocation count, including warmup. Control reads and Pub/Sub setup
remain outside sampling. Whole child CPU and sampled memory describe the client
process; Redis server CPU is not measured.

The valid-corpus baseline uses small UTF-8 values and safe integer operands.
It does not duplicate the wrapper's Lua byte/UTF-8/integer guards, admission,
cancellation or lifecycle policy. Both modes retain `releaseGate: false`.
Dedicated-runner budgets, five paired repetitions and a one-hour soak remain
separate acceptance work. The Redis CI job also tests wrong-SAN rejection in
the native path and through the framework comparison.

## Checked ephemeral portable roundtrips

The checked scenario `roundtrip-ephemeral-keys` uses two additional private keys
per profile. Every fixed offer awaits four confirmed portable operations: SET
of the original marker with a 30-second TTL, exact GET, INCRBY of a fresh key
returning one, and DEL of both keys returning two. Both keys are absent before
admission and after each roundtrip. This is a separate corpus from the legacy
cumulative-counter smoke, whose data, TTL and 100/20 callback path are unchanged.
No legacy counter TTL is extended, renewed or reset to permit longer windows.

```sh
ARKENIVA_REDIS_BENCHMARK_DISPOSABLE=1 pnpm --filter @arkenivajs/benchmark-foundation redis --sustained-smoke --operation roundtrip-ephemeral-keys --rate 5 --batch 1 --output /private/redis-window
```

Functional warmup/steady phases last one/two seconds. `--sustained-measure` uses
strict 60/180-second phases with STANDARD/DETAILED sampling .1/1. At most 4800
sequential callbacks are admitted. Changed values, wrong outcomes, unmatched
validation or malformed counts reject completion. Closure stops further steps,
awaits actual held work and deletes only the two preverified owned keys; it does
not claim rollback of acknowledged commands.

Native completion reads check both ephemeral keys absent. Before final reporting
the parent independently checks all six declared keys absent after worker
retirement. Startup refusal preserves preexisting data. Original UTF8/BOM, NX,
TTL/expiry, counter and PubSub controls remain untimed. Whole supervised worker
retirement is required. Portable operation counts do not describe internal Lua
or wire-command counts. Parent/server resources, cumulative-counter equivalence,
complete policy parity, calibrated budgets, five repetitions and one-hour soak
remain separate acceptance work.

CI retains bounded JSON observations from the checked windows on success or
failure, including incomplete numeric phase, worker-failure and lifecycle
checkpoints when available. They stay private outside the checkout and expire
after fourteen days. Failed checkpoints remain `UNVERIFIED`; a missing passing
report, worker refusal or nonzero quality counter still fails the test. The
default five-offer regression remains available. CI explicitly selects one
offer per second with `ARKENIVA_REDIS_WINDOW_TEST_RATE=1`; the test accepts only
the canonical strings `1` and `5`, defaulting to `5` when unset. This is a declared
functional probe on shared runners, not evidence that a rejected five-offer
trial met its offered load. Every offered roundtrip must still complete, validate
all four acknowledgments and reconcile native absence checks. Any scheduling or
saturation drop, error, missing result or quality failure still rejects the probe.
The one/two-second phases, deadlines, TTL, admission and cleanup rules are
unchanged. Direct CLI rates and sustained measurement modes are unaffected.
Retention alone does not establish a cause for a failed observation.
