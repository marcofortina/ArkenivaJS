<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it> -->

# Native durable session-validation comparison

Build the complete workspace and load the owned disposable verified-TLS
PostgreSQL fixture environment:

```sh
pnpm --filter @arkenivajs/benchmark-foundation sessions --verify /private/sessions-verification
pnpm --filter @arkenivajs/benchmark-foundation sessions --smoke /private/sessions-smoke
```

Four isolated profiles compare a benchmark-only positive-session reference with
the public session service and actual standard/detailed SDK instrumentation. The
parent reuses signed primary authentication, durable authentication events and
external HMAC providers to issue four real public sessions. Explicit test-only
authority decisions preserve the original fixture MFA assurance. Workers never
receive HMAC keys or independently grant account/tenant authority.

Both paths validate the same durable protocol through actual HMAC, current owner
epoch and account authority. They reserve verification attempts and update idle
activity using native hashing and real PostgreSQL CAS. Every profile validates
twice and rejects a modified bearer secret. Original authentication/MFA times,
assurance, creation time and absolute expiry cannot advance during activity.
Independent parent readback verifies all refreshed rows and their actual stored
HMACs. Outage tests leave session rows untouched until storage, HMAC and authority
return; incrementing the actual owner epoch revokes otherwise valid tokens.
Production configuration rejects the explicit test-only ports.

The native reference implements only the declared valid-session protocol. It is
not a production session implementation. It omits full hostile-record and
invalid-token admission handling, complete freshness policy, cancellation,
retry jitter/classification and lifecycle policy. This comparison makes no
creation, renewal, individual revocation, full cross-pod or production-provider
equivalence claim. A session token may be validated repeatedly while active;
ordinary activity is never a new authentication or MFA event.

The bounded bearer-authenticated bridge exposes only validation namespaces and
providers. Reports and actual SDK exports must exclude bearer secrets, identities,
keyed digests and provider credentials. Shutdown settles provider work and removes
the parent's exact owned SQL schema and issuer resources.

`--verify` runs the positive and negative corpus without latency sampling.
`--smoke` adds 20 warmup validations and exactly 100 retained Tinybench latency
samples per profile. Each sample validates the same parent-issued active MFA
session and includes actual provider bridge round trips, HMAC, signed authority,
PostgreSQL reads, verification-attempt CAS and conditional activity CAS. The
existing trusted clock determines whether activity needs an update; the harness
does not force a new CAS, authentication or MFA event per sample. Measured
identities must preserve the original subject, issuer, tenant, authentication
time, MFA time and assurance.

Worker completion counts reconcile the real warmup and retained sample counts.
The parent independently checks all stored session HMACs and fixed absolute
expiry, then re-reads every verification-attempt row touched by the campaign.
Observed provider calls, successful attempt CAS and SQL count deltas must match
the actual successful validations plus the four rejected modified secrets.
Reports contain numeric protocol counts, never attempt-row keys or keyed MACs.

Child resource samples cover each worker measurement, including warmup and tool
import. `durable-observation.json` separately records actual process-wide parent
CPU, sampled RSS/heap, event-loop and GC observations across the whole campaign
after session issuance through independent readback. This includes child setup,
verification and teardown, the bridge, HMAC, authority, SQL client and collector.
It excludes fixture creation and final schema/issuer cleanup. Parent campaign
totals cannot be attributed to individual profiles or added to one profile's
resource costs. PostgreSQL server resources remain explicitly unknown (`null`).

This bounded single campaign is not complete resource parity or a release
measurement. Reports retain `releaseGate: false`; creation/renewal/revocation
measurements, dedicated-runner budgets, five paired repetitions and one-hour
soak acceptance remain separate work. Unsupported modes are rejected before
fixture allocation.

The internal parent observer retains its original synchronous `stop()` behavior
and report fields for compatibility callers. The session smoke now uses
`await stop.finishAsync()` for its parent campaign. It freezes CPU,
memory, utilization and elapsed time before two bounded Immediate delivery turns,
then includes only complete GC events inside that original window. The added
`gcDelivery` fields describe delayed inclusion and before/after/crossing-event
exclusions. Cleanup disconnects the observer; mixed or repeated closure is
rejected. Existing historical synchronous GC observations are not relabeled as
if they had used the new delivery drain.

New measured shared-worker reports also retain `gcDelivery`, counting only
collections wholly inside the original worker window. CPU, memory, elapsed time
and event-loop fields are captured before the delivery drain, and completion,
export and checkpoint work remains outside that worker window. Warmup and
measurement-tool import retain their existing inclusion. Unmeasured verification
continues to return `resource: null` and claims no GC measurement.

New reports bind the actual shared collector source files through SHA-256;
the durable observation separately binds the session parent and its helpers.
Provenance is additive and does not change previously retained reports.

Timed smoke reports also retain a separate `coordinatorResource` observation
for each complete parent-side profile lifecycle. It includes aggregate provider,
SQL-client, collector and observer JavaScript, with CPU, event-loop and GC
observations and 50 ms sampled RSS/heap peaks. It excludes workers, native child
processes, the Python observer and the external PostgreSQL server. Isolated
provider/server costs remain unknown. The existing parent-campaign observation
remains unchanged and overlaps these per-profile lifecycle scopes: do not sum
them or interpret sampled memory as exhaustive peaks or per-tenant allocation.
Initial fixture setup and final independent SQL reconciliation are outside the
coordinator profile boundary. Untimed verification keeps its existing record
shape without this additional field.

`ARKENIVA_SESSIONS_SMOKE_TEST_DIRECTORY` can retain bounded disposable test
evidence in a fresh absolute directory outside the benchmark tree. The test
creates it privately, retains verification and smoke reports, and preserves all
runtime authority, wrong-secret, epoch-revocation, activity-CAS, HMAC, privacy
and cleanup assertions. Default temporary evidence is removed as before.
Iteration counts, quotas, native-reference qualifications and deadlines remain
unchanged. This does not establish full resource-policy parity, calibrated
overhead, repeated campaigns, one-hour soak or release acceptance.
