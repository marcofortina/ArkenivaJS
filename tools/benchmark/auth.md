<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it> -->

# Native JOSE bearer-verification comparison

Build the workspace and choose a fresh absolute external report directory:

```sh
pnpm --filter @arkenivajs/benchmark-foundation auth --verify /private/auth-verification
```

Four isolated profiles compare pinned JOSE with the actual public security plugin,
including installed standard/detailed SDK profiles. The parent owns a real signed
JWT/JWKS issuer on an ephemeral HTTP loopback listener, explicitly allowed only
in test configuration. Both paths verify RS256 signatures, exact issuer/audience,
expiry, scope membership and the signed tenant claim. Invalid signatures, wrong
issuer/audience and expired tokens must fail. The independent issuer must observe
one actual JWKS request per isolated profile.

The native baseline uses JOSE verification and a fixed valid-claim projection.
It omits framework complete hostile-claim normalization, provenance tracking,
tenant authority, bounded transport, cancellation and lifecycle policy. Separate
public checks reject copied identity/tenant objects and revoke tenant provenance
on shutdown. Signed arbitrary assurance/ACR claims do not grant MFA without the
configured independent assurance resolver. No TypeScript shape establishes trust.

`--verify` records functional evidence without samples. `--smoke` measures at
least 1000 actual `verifyBearer` completions after 100 warmups per profile, using
the warmed JWKS cache and concurrency one. Actual successful/rejected verifier
counters must match completed calls. Child CPU and sampled memory include the
measurement machinery; issuer CPU is not measured. Reports exclude tokens and
claims.

This module deliberately adds no synthetic per-verification SDK instruments.
Installed SDK profiles report zero instruments/spans for this scenario, and the
collector receives zero bodies; exporter delivery is a separate workload.

Reports retain `releaseGate: false`. This test-only issuer establishes no
production insecure-transport permission, session/MFA assurance, key-rotation
acceptance, dedicated-runner budget, five paired repetitions or one-hour soak
acceptance.

## Checked fixed-offer bearer verification

An explicitly disposable runner can validate every actual signed identity and
tenant result without accumulating private claims:

```sh
ARKENIVA_AUTH_BENCHMARK_DISPOSABLE=1 node tools/benchmark/auth.mjs \
  --sustained-smoke --operation verifyBearer --rate 5 --batch 1 \
  --output /private/auth-window
```

Batch size is exactly 1. Functional windows use 1 second of warmup and
2 seconds of steady offers. Separately selected `--sustained-measure` uses one
60/180-second trial; neither mode changes the native JWT parameters or public
security policy. The existing synthetic token lifetime is sufficient for a
single four-profile trial, and each fresh profile warms its own JWKS cache.

Each returned identity must match the exact issuer, audience, subject and
scope. The actual service must accept the required scope and return the
expected tenant with the same identity reference. Public tenant provenance
must validate at runtime. A missing public provenance checker fails closed;
only the trusted native-baseline factory explicitly omits public provenance
checks and reports zero for that separate counter. Verifier success/rejection
counters must reconcile
with callbacks and the independent preflight denials. Before writing the final
comparison report, the parent requires exactly four JWKS requests and no
unexpected discovery or other requests. Only safe request counts are persisted.

Inner samples cover bearer verification; offered-call samples and worker
resources also include scope/tenant validation. The parent issuer and collector
remain outside supervised lifecycle resources. No synthetic SDK instruments
are added: the existing zero-instrument/zero-export behavior remains explicit.
Private phase and lifecycle checkpoints remain UNVERIFIED until independently
reviewed. Native fixed projections omit public authority, provenance, complete
claim normalization and transport policy, so these observations establish no
full-policy equivalence, production HTTP permission, MFA, rotation, calibrated
capacity/overhead, repeated-run variance, soak or release acceptance. Existing
verification and finite smoke modes retain their original settings.

## Separate coordinator observations

Timed smoke and checked windows also retain per-profile `coordinatorResource`
records for CPU, sampled RSS and heap, event-loop utilization and delay, and GC.
The profile lifecycle includes collector work, the coordinator-hosted test-only
loopback JWKS issuer while serving that profile, and observer overhead. Issuer
preparation, key generation, token signing and final aggregate protocol checks
are outside this window. Untimed verification keeps its existing report shape.

This scope excludes verifier workers, native child processes, the Python
process-tree observer and external processes. It does not isolate issuer cost
from other coordinator work. Keep resource scopes separate; do not sum
overlapping observations or infer exhaustive memory peaks or tenant allocation.
Actual SDK instrument and span counts remain zero; no synthetic verification
metrics are added. These functional observations establish no production
insecure transport, key rotation, calibrated capacity or release acceptance.
