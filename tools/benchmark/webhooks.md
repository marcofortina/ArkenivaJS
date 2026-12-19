<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it> -->

# Durable webhook signature verification comparison

Build the workspace and use the private environment runner for the
[owned PostgreSQL fixture](../../packages/database-postgres/test/fixtures/README.md).
Both `DATABASE_URL` and the fixture's explicit disposable flag are required.

```sh
pnpm --filter @arkenivajs/benchmark-foundation webhooks --verify /private/webhook-verification
```

Four isolated profiles compare direct Node HMAC-SHA256 with the public webhook
plugin and actual standard/detailed SDK instrumentation. An authenticated owned
loopback bridge supplies a test principal, an ephemeral random external test key
and the actual PostgreSQL atomic nonce store. The child never receives database
credentials. The bridge checks its bearer credential, allowed operations and
nonce namespace at runtime. Other transactional-store operations fail closed.

Native/public signatures must agree on raw body bytes including whitespace and
the final LF. Verification must reject a compact reserialization, accept the
original bytes exactly once and reject replay. Independent SQL readback requires
four persisted nonce rows from eight claim attempts, rather than trusting child
receipts. Reports and SDK exports exclude payload, bearer, key, principal and
tenant values. The parent waits for actual provider work before dropping only
its fresh owned SQL schema and erasing its test key.

This valid-corpus verification does not duplicate the framework's full hostile
input, rotation, clock-window, admission or lifecycle policy in the baseline.
Provider bridge calls add local HTTP overhead shared by both paths. They do not
recommend a production authentication or secret-store deployment. No outbound
delivery, retries, receipt durability or TLS transport performance is measured.

`--verify` emits no latency or resource samples and keeps `releaseGate: false`.
Integration tests use actual SQL and also reject unauthorized bridge access and
unsupported namespaces.

## Short measured component comparison

Run measurements only inside the owned disposable QEMU runner, with the existing
verified-TLS PostgreSQL fixture and private environment runner. Set
`ARKENIVA_WEBHOOKS_BENCHMARK_DISPOSABLE=1` in addition to
`ARKENIVA_POSTGRES_DISPOSABLE=1`; database credentials stay in the private parent
fixture. No additional dependency or service is required.

```sh
ARKENIVA_WEBHOOKS_BENCHMARK_DISPOSABLE=1 \
  pnpm --filter @arkenivajs/benchmark-foundation webhooks --smoke /private/webhook-smoke
```

Each of the same four isolated profiles measures one sequential
`sign-and-durable-verify` scenario with Tinybench: 20 warmup callbacks followed by
100 retained measured latency samples. Each callback creates a fresh random
24-byte nonce, signs the same unchanged padded payload and awaits a successful
actual atomic SQL nonce claim. It is not a cached verification or repeated claim
of one already-consumed nonce. The last successful receipt remains private to
the worker until an untimed replay rejection, then is discarded. Generated
nonces, signatures, raw payloads and secret bytes never enter reports or SDK
exports.

The report includes actual raw sample values in milliseconds, quantiles,
throughput and worker resource observations. Completion cross-checks actual
successful callbacks against the retained sample count plus warmup count. The
parent independently reads the persisted SQL rows and verifies actual provider
claim, authorization and secret-read counters against totals derived from those
callbacks and the initial verification corpus. A normal smoke yields 400
measured samples plus 80 warmup callbacks across all profiles; the initial
verification and final replay checks remain outside the latency samples.
`durable-observation.json` records the independent totals without nonce keys or
receipts.

Timed latency includes the awaited local provider bridge and PostgreSQL work.
CPU, RSS, heap, event-loop and GC observations cover only the worker process;
they exclude the parent bridge and database server. They cannot establish whole
pipeline resource costs. Workers retain the existing 256 MiB old-space limit,
30-second per-profile deadline and bounded owned collector. Both STANDARD and
DETAILED use the shared helper's explicit diagnostic trace sampling ratio 1;
STANDARD here does not represent the normal production sampling policy.

Timed smoke and checked windows also retain a separate `coordinatorResource`
per profile. This aggregate process window includes the loopback telemetry
collector and the coordinator-hosted authorization/key/nonce provider bridge and
PostgreSQL client while that worker is active. It excludes workers, Python and
the PostgreSQL server. Fixture/key construction, final cross-profile durable
readback and provider/schema cleanup are outside this window. CPU, 50 ms sampled
RSS/heap, event-loop utilization/delay and GC retain their process scope; short
memory peaks may be missed. Do not combine RSS scopes or assign these aggregates
to individual requests or tenants. The coordinator cannot isolate provider work
from collector/observer work and does not establish full pipeline resource parity.
`--verify` retains its original nonmeasured shape without these observations.

`ARKENIVA_WEBHOOKS_SMOKE_TEST_DIRECTORY` may select an existing fresh private
absolute external directory to retain actual smoke and verification reports.
Failed assertions still fail the test and cannot create verified results. Nonce
preparation, signature framing, replay protection, provider policies and physical
cleanup remain unchanged.

This is a valid-corpus signing and durable verification **component** comparison.
The native adapter does not implement all framework hostile-input, rotation,
timestamp, admission or lifecycle policies, so the result cannot establish
policy-equivalent wrapper overhead. No outbound HTTP delivery, retry, handshake,
queue pressure, clock-window failure campaign, complete pipeline resource
accounting, calibrated budget, confidence interval or release acceptance is
claimed. The normative 60-second warmup, 180-second steady trials, five paired
repetitions and one-hour soak remain separate and deferred. The full campaign
flag is rejected, and unmarked smoke fails before fixture or report creation.

The dedicated measured integration case runs only when the explicit webhook
smoke marker is set. Ordinary unit checks use an untimed bounded in-memory
provider solely to test helper accounting; they provide no SQL durability or
performance evidence.

## Checked fixed-offer signing and durable verification

With the existing owned PostgreSQL TLS fixture configured, check one complete
signing/verification pair per offer:

```sh
ARKENIVA_POSTGRES_DISPOSABLE=1 ARKENIVA_WEBHOOKS_BENCHMARK_DISPOSABLE=1 \
  node tools/benchmark/webhooks.mjs --sustained-smoke \
  --operation sign-and-durable-verify --rate 5 --batch 1 \
  --output /private/webhooks-window
```

Batch size is exactly 1. The short mode uses 1 second of warmup and 2 seconds
of steady offers. Separately selected `--sustained-measure` uses one 60/180 trial.
Both modes reuse the original nonce preparation, HMAC framing, provider calls,
byte/metadata assertions and actual one-use SQL claims. Inner callback samples
include those operations; the additional returned-success check is outside
the inner timer. Every started/completed/validated pair must reconcile.

At most the final private receipt is retained for an untimed replay attempt,
which must be denied before completion. Before writing a final checked report,
the parent independently reconciles SQL rows and accepted/attempted claims,
authorizations and secret reads, and verifies the PostgreSQL TLS connection.
No key, signature, nonce, body or principal is exported. Safe durable receipts
and phase/lifecycle observations remain UNVERIFIED until independently reviewed.

STANDARD/DETAILED sampling is .1/1. Worker and supervised lifecycle resources
exclude the parent provider and PostgreSQL server; these resource costs remain
unknown. The native baseline omits full hostile-input, rotation, timestamp and
lifecycle policies. These observations establish no outbound delivery/retry,
production insecure-HTTP permission, complete policy/resource equivalence,
calibrated capacity/overhead, repeated campaign, soak or release acceptance.
Original verification and finite smoke settings remain unchanged.

CI explicitly selects one offer per second through
`ARKENIVA_WEBHOOKS_WINDOW_TEST_RATE=1`. The private integration test accepts only
the canonical strings `1` and `5`, retaining five offers by default when unset.
This declares a bounded functional probe on shared runners; it does not turn
a rejected five-offer trial into a passing observation or establish capacity.
Every offered pair must still complete and reconcile independently with actual
SQL claims, authorizations and secret reads. Replay denials, verified database
TLS, privacy, strict no-drop qualification, TTL, admission, phase durations and
deadlines are unchanged. Direct CLI rates and sustained measurement modes are
unaffected. A failed trial retains its original observations and classification.
