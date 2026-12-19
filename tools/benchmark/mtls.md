<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it> -->

# Native two-stage mTLS service identity verification

Build the workspace, including the private PKI conformance fixture, then run:

```sh
pnpm --filter @arkenivajs/benchmark-foundation mtls --verify /private/mtls-verification
ARKENIVA_MTLS_BENCHMARK_DISPOSABLE=1 pnpm --filter @arkenivajs/benchmark-foundation mtls --smoke /private/mtls-smoke
```

Four isolated profiles compare actual Node TLS/HTTP2 with the public mTLS plugin
and actual standard/detailed SDK exports. A separately owned HTTP/2 server uses
different signed client/server certificates and requires mutual authentication.
The native handshake proves certificate key possession and negotiates TLS 1.3
and HTTP/2. The client then passes the actual authenticated socket's peer DER to
an independently configured PKI authority. The server independently verifies its
actual client peer before processing the application request.

The existing conformance PKI fixture performs real OpenSSL chain, purpose and
CRL checks using its private root catalogue. A bounded, bearer-authenticated
loopback bridge exposes only client peer verification. No certificate URL can
select an issuer or network destination. Parent counters independently confirm
four authorized requests and four successful peer-policy checks for each role.
The native valid-profile reference checks hostname, exact approved URI identity
and the actual leaf fingerprint returned by that same PKI authority.

Negative controls first prove healthy native/public exchanges, then verify that
an invalid bridge credential, unavailable revocation authority and an actually
revoked server certificate permit no further application requests. Production
rejects the explicitly test-only providers. Credentials, certificate metadata,
fingerprints, identities and endpoints remain absent from actual SDK exports
and reports; no system trust store is changed.

The comparison exercises client material preparation/conversion and peer policy,
not the complete server conversion or certificate rotation API. The native
reference omits framework full material validation, generation provenance,
atomic reload, admission and cancellation ownership. This private test PKI is
not a production secret/trust provider or a mesh identity boundary.

Optional smoke requires the explicit disposable marker before PKI allocation or
evidence creation. Each profile retains 100 actual Tinybench samples after 20
warmup callbacks, with concurrency one. Every callback creates a new HTTP/2
connection, asserts actual TLS1.3 negotiation and non-resumption on the socket,
awaits the real asynchronous peer/CRL policy, consumes one exact authorized
response, and waits for physical session closure. No Agent, supplied TLS session
or connection pool can substitute an existing authenticated connection.

These samples include profile material preparation, handshake, peer-policy I/O,
HTTP/2 exchange and cleanup; they do not isolate native TLS handshake latency.
The parent independently requires 484 distinct non-resumed sessions and exactly
484 requests and successful peer checks per role, including four untimed
verification exchanges. Each session accepts exactly one application stream.
Completion requires no remaining parent sessions or provider work. Worker
results are private and bounded at120, with an explicit128 retention cap; all
responses must retain the original successful peer-policy and exchange evidence.

Worker CPU/RSS excludes the parent HTTP/2 server, PKI provider and its OpenSSL
descendants. Those parent resource observations remain explicitly unknown;
there is no complete process-tree resource parity claim. The existing30-second
profile controller limit remains unchanged. Reports retain `releaseGate: false`;
calibrated budgets, full matched-load campaigns, five repetitions and the
one-hour soak remain separate work.

## Checked fresh TLS offer windows

The explicitly disposable runner supports `--sustained-smoke` and
`--sustained-measure`, with `--operation freshHandshake`, a canonical integer
`--rate`, `--batch 1` and a fresh absolute external `--output` directory. The
functional probe uses one warmup second and two steady seconds; the controlled
window uses 60 warmup seconds and 180 steady seconds per profile.

Every offer reuses the existing real exchange: prepare native/public credentials,
open a fresh non-resumed TLS 1.3 mutual connection, negotiate HTTP/2, verify actual
socket-derived peers through independent OpenSSL chain/purpose/CRL checks for
both roles, read the exact authorized response and await physical session close.
Each callback and outer result validator checks the complete result. Numeric
accounting replaces a growing result list and permits at most 4800 checked calls
per profile. The legacy 120-callback smoke and 128-result bound remain unchanged.

The independent parent requires the exact expected request, client/server peer
verification and fresh-session counts, one stream per session, no resumption and
no rejected sessions or failed application requests. A checked campaign permits
at most 19204 sessions, including four verification handshakes. Excess attempts
remain explicit failures. Owned sessions/provider work must settle and listeners
and private PKI retire before the final report. STANDARD and DETAILED use trace
sampling ratios 0.1 and 1. Existing trust, revocation and request deadlines and
active-session/provider admission bounds remain unchanged.

Supervised worker lifecycle resources include the owned Node bridge, worker and
waited descendants. Parent HTTP/2 server, private trust provider and its native
OpenSSL descendants remain outside that process tree and explicitly unknown.
These windows do not isolate handshake latency or establish full resource/policy
equivalence. The short five-offer-per-second probe checks 60 exchanges plus four
verification sessions and 128 independent peer checks across four profiles.
Calibrated overhead, production provider equivalence, repeated trials and soak
acceptance remain separate.

Header waits and bounded response consumption share the existing three-second
request deadline. A stream closed before response headers must reject and retire
the owning session; it must not leave an unresolved response promise. The actual
excess-session rejection test exercises this path alongside healthy exchanges.

Timed smoke and checked windows also retain a separate `coordinatorResource`
observation for each complete parent-side profile lifecycle. It includes
aggregate HTTP/2 server, PKI-provider JavaScript, collector and observer overhead.
CPU, event-loop and GC observations accompany 50 ms sampled RSS/heap peaks.
Native OpenSSL children, workers, the Python process-tree observer and external
servers remain excluded. Isolated HTTP/2-server, PKI-provider and native-child
costs remain unknown. Do not sum these scopes or interpret sampled memory as an
exhaustive peak, per-operation measurement or tenant allocation. PKI setup and
final independent protocol reconciliation fall outside this profile boundary.
Untimed verification keeps its existing record shape without the added field.

`ARKENIVA_MTLS_SMOKE_TEST_DIRECTORY` can retain bounded disposable verification
and smoke evidence in a fresh absolute directory outside the benchmark tree.
The test creates it privately and preserves every actual peer, response,
non-resumption, privacy, completion and physical-retirement assertion. Default
temporary evidence is still removed. Rates, iteration counts and deadlines stay
unchanged; these observations do not establish full resource-policy parity,
calibrated overhead, a repeated campaign, a one-hour soak or release acceptance.
