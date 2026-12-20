<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it> -->

# Signed SAML ACS verification comparison

Build the workspace, including the SAML conformance fixture, then run:

```sh
pnpm --filter @arkenivajs/benchmark-foundation saml-acs --verify /private/acs-verify
ARKENIVA_SAML_BENCHMARK_DISPOSABLE=1 pnpm --filter @arkenivajs/benchmark-foundation saml-acs --smoke /private/acs-smoke
```

The four isolated profiles use pinned `@node-saml/node-saml@5.1.0`, the public
SAML plugin, and actual STANDARD/DETAILED SDK exports with diagnostic sampling1.
Each profile retains signed metadata, identity, replay, tampering and incorrect
audience controls from the existing SAML corpus. No domain algorithm changes.

Smoke prepares 120 distinct signed responses through the owned verified HTTPS
IdP before the timed callbacks. The IdP independently verifies every SP request
signature, issuer, destination and correlation before signing. Keep at most
8 MiB of private response bodies and 120 pending transactions per profile;
never export those bodies, identities or correlation identifiers. Both adapters
use the same certificates, payload structure and assertion policy inputs.
The collector rejects raw POST response fields, response XML and the public
base64-encoded response prefix. Real SDK export controls verify these refusals
alongside an accepted public control; no private document fingerprints are kept.

Each callback consumes one correlated response and checks the resulting identity
and untrusted tenant attribute. Exactly 20 warmups and 100 measured callbacks
run sequentially. Every response is consumed once. Finalization rejects replay
of a consumed response, checks all counts and clears the private corpus. Errors,
partial consumption, forged identity results, concurrency and late results fail
closed. The parent verifies all 492 signed requests and responses and removes
its private PKI before the comparison creates its final report.

Raw samples measure ACS consumption and identity checks. They exclude Redirect
creation, the HTTPS IdP exchange/signing preparation and the final replay check.
Public worker isolation and actual native response verification remain enabled.
Whole supervised lifecycle resources include preparation and cleanup; separate
coordinator observations include parent IdP and collector work. PKI preparation
is outside those profile boundaries. Keep overlapping resource scopes separate.
The finite whole-profile allowance is 300 seconds using the existing extended
supervision profile and its 50 ms process-tree sampling interval. This covers
all 120 request/IdP preparations and 120 ACS calls, not one operation. Operation
deadlines and the existing worker, payload and supervision bounds remain unchanged.
Preparation elapsed time is retained separately from ACS latency samples.

This finite functional comparison uses explicitly test-only correlation/replay
stores and no production browser session. It does not establish durable cross-pod
replay, matched open-loop load, failure-class timing, equivalent-policy overhead,
accreditation, repeated campaigns, one-hour soak or release acceptance. Reports
retain `measured: false` and `releaseGate: false`. Untimed verification preserves
the original twelve IdP exchanges without adding coordinator observations.

`ARKENIVA_SAML_ACS_TEST_DIRECTORY` retains test reports in a private absolute
directory outside the source tree. CI can retain bounded numeric JSON evidence;
all private protocol material and generated keys must still be removed.
Failed comparisons retain only numeric IdP counts as `UNVERIFIED` observations.

CI runs the ACS comparison on all supported Node lines with an explicit disposable
fixture and a mode-0700 evidence directory outside the checkout. Pinned artifact
upload retains bounded numeric JSON for fourteen days on success or failure;
missing evidence rejects the gate. Retained failed observations remain
`UNVERIFIED` and do not qualify a rejected profile as successful.

## Checked fixed-offer POST exchanges

```sh
ARKENIVA_SAML_BENCHMARK_DISPOSABLE=1 pnpm --filter @arkenivajs/benchmark-foundation saml-acs --sustained-smoke --operation signedPostRoundTrip --rate 1 --batch 1 --output /private/post-window
```

Each offer performs request creation, a verified HTTPS IdP exchange and signed
POST consumption. The owned IdP checks every SP signature and correlation.
The full exchange uses the existing checked fixed-offer scheduler; missing or
dropped offers and unvalidated returns reject the comparison. Functional
windows use one warmup second and two steady seconds. Controlled
`--sustained-measure` uses 60 warmup and 180 steady seconds. Keep batch size one.

The completion report also retains numeric `consumeResponse` latency samples
separately, excluding warmup calls, request/IdP preparation, local identity
assertions and final replay rejection. Their arrival times depend on the
preceding preparation and are not an independently fixed-rate ACS stream.
Complete-exchange latency and nested ACS latency have different scopes.

The observer retains at most one response body of 512 KiB, at most 4800 private
correlation identifiers and bounded numeric counters/samples. It retires the
preceding body before creating another exchange and clears private state on
completion or failure. Final replay rejection must have the actual public
replay code or the pinned SDK correlation-cache rejection; a generic provider
outage cannot qualify. Original identity, metadata, tampering, audience and
replay controls remain mandatory. The legacy 120-response/8 MiB prepared-corpus
limit and finite comparison stay unchanged. Only explicit checked-window
verification permits the larger IdP observation count.

STANDARD/DETAILED sampling is .1/1. Functional whole-profile budgets are
30 seconds; controlled profiles keep the existing 300-second envelope. Public
operation deadlines and worker isolation remain unchanged. Preserve separate
coordinator and supervised-worker resources without summing overlapping scopes.

`ARKENIVA_SAML_WINDOW_TEST_RATE=1` explicitly selects shared-runner functional
coverage. Unset or explicit `5` retains the five-offer default; other strings
fail. `ARKENIVA_SAML_ACS_WINDOW_TEST_DIRECTORY` retains private numeric phase
and final observations outside the checkout. Failed checkpoints remain
`UNVERIFIED`. No durable replay, full policy parity, calibrated overhead,
repeated-campaign, one-hour soak, accreditation or release acceptance follows
from short-window success.

CI also runs fixed-offer POST windows on every supported Node line at one
offer per second, preserving the existing finite ACS comparison. Its separate
mode-0700 evidence directory remains outside the checkout. Pinned artifact
upload retains numeric phase, failure and final observations for fourteen days
on either outcome and rejects missing evidence. Failed checkpoints remain
`UNVERIFIED`; the shared-runner probe does not qualify the five-offer default.
