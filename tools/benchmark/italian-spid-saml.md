<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it> -->

# Controlled registered SPID SAML comparison

This scenario uses actual SPID SAML flows rather than substituting generic SAML
Redirect creation for an Italian registered profile. The owned issuer reuses
the repository's existing `identity-spid` signed metadata and double-signed
response generators. These fixture helpers sign controlled protocol data with
the selected `xml-crypto` implementation; no private framework verifier is
copied. Build the workspace and its test fixtures before executing this
repository-only benchmark.

The HTTPS registry serves pinned, signed RP and IdP metadata and live
registration status. A separate ephemeral RP key and certificate sign real
Redirect requests. The issuer checks the request signature, destination,
issuer, ACS, LoA and correlation before generating a POST response whose
response and assertion are independently signed. The public SPID capability
verifies current registry participation, protected one-use transactions,
SPID-specific issuer/NameID/LoA/session rules and application-owned canonical
identity mapping. Signing keys, registry roots and IdP keys are generated for
the controlled fixture; no real account or fiscal identifier is involved.

The BASELINE profile uses stock `@node-saml/node-saml` signature, audience,
recipient and `InResponseTo` correlation verification. It omits the framework's
complete Italian registry/profile, protected state, canonical identity,
admission and lifecycle policies. Every report therefore keeps
`policyEquivalentBaseline: false` and `releaseGate: false`; it cannot establish
equivalent-policy overhead or accredited interoperability. The external state
bridge is bounded test memory, not a shared production database.

## Commands

Supply a fresh absolute report directory outside `source/` and an actual runner
manifest with the same bounded schema as the [OIDC driver](italian-eid.md):

```sh
node tools/benchmark/italian-spid-saml.mjs --verify --output /private/evidence/spid-saml-verify --environment /private/evidence/runner.json
ARKENIVA_EID_BENCHMARK_DISPOSABLE=1 node tools/benchmark/italian-spid-saml.mjs --smoke --output /private/evidence/spid-saml-smoke --environment /private/evidence/runner.json
ARKENIVA_EID_BENCHMARK_DISPOSABLE=1 node tools/benchmark/italian-spid-saml.mjs --measure --output /private/evidence/spid-saml-pilot --environment /private/evidence/runner.json --rates 1,2,4 --concurrency 2
```

Verification performs an unmeasured positive ceremony, rejects callback replay
and verifies current versus malformed signed metadata. Framework security
tests additionally deny revoked RP/IdP registration, unavailable storage,
unavailable authority, signed-response tampering, wrong audience and
insufficient LoA without publishing a canonical identity. The short smoke uses
one second of warmup and two seconds of fixed offers; it is diagnostic and
does not satisfy normative sustained durations.

Sustained mode first calibrates every supplied rate against all four profiles
and chooses the highest common qualifying rate. Each measured profile uses the
same offered rate and concurrency, a 60-second warmup and a 180-second steady
interval. Late and saturated offers remain counted drops; operations are never
queued or replayed to hide them. Rates are bounded from 1 to 10 per second and
concurrency from 1 to 8. Existing native admission, capacity, replay and state
quotas remain unchanged; a rate exceeding those policies must fail rather than
silently raising limits.

FRAMEWORK disables telemetry. STANDARD uses normal sampling 0.1 and DETAILED
uses sampling one. Actual exported `spid.handshakes` and `spid.trust.failures`
counts must reconcile with public operations and the malformed-metadata
control. Enabled queues must have no drops or export failures. Disabled modes
must send no exports. The owned collector checks real bodies for private
subjects, endpoints, tokens and key material before accepting them.

The direct SPID adapter is instrumented with these metrics, without operation
spans. Enabled profiles strictly require zero started, ended and active spans
and reject every actual trace payload. This reflects the prescribed adapter
scope; no synthetic span is inserted to satisfy a report assertion.

Private reports include raw operation latencies, offered/completed/error/drop
counts, percentiles, throughput, measurement-window CPU/RSS/heap/GC/event-loop
observations, full supervised process-tree resources and separate parent
lifetime resources. Parent registry, signing issuer, state/secret/authority
providers and collector costs are not attributed to worker CPU. Source hashes
include the actual compiled issuer helpers. Runner metadata records actual
image and resource limits or explicit unavailable values; it never changes
request or identity trust policy.

Each profile writes an `UNVERIFIED` private checkpoint even on failure. A final
report requires strict successful protocol, counter, export and load checks.
The parent independently reconciles every signed Redirect, issued response and
canonical mapping. Owned servers, child processes, temporary keys and captured
trust anchors retire in their owning cleanup paths. HTTPS verification remains
enabled and trust is confined to the supervisor's sealed child CA descriptor.

Resource window end, CPU, memory, ELU and event-loop values are frozen before
two bounded asynchronous GC delivery turns. `gcDelivery` records the original
window and excluded boundary events; only wholly in-window collections count.
Later export, checkpoint and delivery-drain work remains outside that window.

Five complete repetitions, statistical budget approval and the one-hour soak
remain separate deferred work. Official SPID interoperability and accreditation
are external gates. These controlled signed fixtures require no public IdP
account, physical identity device or unavailable government service.
