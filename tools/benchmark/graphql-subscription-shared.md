<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it> -->

# Production-policy shared NATS/WSS: finite comparison foundation

This runner composes the existing application-owned `examples/graphql/src/shared-counter.ts` adapter, its built artifact, the public managed NATS client and actual production-configured authentication/GraphQL applications. It does not duplicate a provider, broker protocol or cryptographic implementation. The adapter's explicit `shared`/`production` wrapper is a trusted application deployment declaration. Its label alone establishes no safety: actual mTLS broker ownership, scoped credentials, trusted issuer/TLS, tenant provenance, cross-process delivery and retirement must pass the disposable integration before this foundation can be described as runtime-validated.

Run only in the root-provisioned disposable Linux VM/CI environment. Do not run the production-address launcher or broker fixture on the workstation. `packages/graphql/test/fixtures/run-production.py` documents the existing temporary address, IP-SAN certificate and child-local CA procedure; the operator owns address assignment/removal and the already pinned broker. This benchmark never starts/stops a broker or changes networking/system trust. No credentials or fixture values are supplied by this guide.

Required trusted environment inputs:

- `ARKENIVA_GRAPHQL_DISPOSABLE_NETWORK=1`, `ARKENIVA_GRAPHQL_PRODUCTION_FIXTURE=1`, `ARKENIVA_NATS_DISPOSABLE=1`.
- Existing `ARKENIVA_GRAPHQL_AUTHORITY_HOST`, `ARKENIVA_GRAPHQL_AUTHORITY_CERT`, `ARKENIVA_GRAPHQL_AUTHORITY_KEY` conventions. The address is already assigned by the operator and the certificate must match it.
- `ARKENIVA_GRAPHQL_SHARED_CA`: absolute PEM CA path for the owned authority/WSS/OTLP TLS listeners. The supervisor captures this trust once and supplies only its immutable child-local copy through `NODE_EXTRA_CA_CERTS`.
- `ARKENIVA_NATS_URL`: the existing private, scoped mTLS URL with `caFile`, `certFile`, `keyFile` and `prefix`. The existing transparent fault relay requires its actual loopback host. Use the VM-local broker port from the operator's fixture, not a laptop-forwarded port.
- `ARKENIVA_GRAPHQL_SHARED_CLOSED_NATS_URL`: an operator-verified closed local endpoint, differing from the approved broker URL only by port. This is a negative startup check, not permission to stop the real broker or contact an arbitrary endpoint.

With the built workspace artifacts already available, execute `node tools/benchmark/graphql-subscription-shared.mjs --verify --output /absolute/new/external-directory`. Its parent directory must already exist. `node --test --test-concurrency=1 tools/benchmark/test/graphql-subscription-shared.integration.test.mjs` exercises the same real fixture and fails when configuration is absent; it never reports a skipped broker test as a pass. Pure policy/evidence cases run independently through `node --test tools/benchmark/test/graphql-subscription-shared.unit.test.mjs` and establish no shared-delivery conformance.

Each profile starts two independent application processes using the same namespace and real signed identities for two tenants, then replaces the receiver through an ordinary process restart. A newly verified owner is obtained through public `AuthService` for every service-side publication. Fresh signed assertions are issued per profile without changing security TTLs or clocks. Each application uses the existing adapter's four-source/four-event bounds. The finite successful sequence offers six explicit counter publications and expects eleven targeted browser deliveries per profile, with no other-tenant delivery or replay after the receiver restart. These counts are assertions to be observed, not completed evidence until the actual integration passes.

The optional `--connections 100` selects the only additional reviewed corpus:
25 actual WSS peers per application across four independent processes,
evenly divided between the two tenants across the complete cohort,
with a 1,200 ms idle interval before live delivery. The idle receipt requires
exactly 100 open TLS connections, 100 active provider sources and 100 managed
broker subscriptions, with no received events or errors. Authentication and
origin negatives run before expansion, so a full connection limit cannot be
mistaken for an authorization denial. Each application explicitly selects
25 sources and connections; the example adapter still defaults to four sources
and refuses noninteger capacities outside 1–32. Per-source and transport event
queues stay bounded at four. The existing managed-bus maximum of 32 subscriptions per connection remains
unchanged. No production framework default or security policy is changed by
selecting the larger disposable fixture.

The same six publications produce 288 exact targeted deliveries per profile,
including 212 across independent processes. Receiver restart closes 25 peers
before opening 25 replacements; 100 is the simultaneous peak, while 125 clients
exist over the complete profile lifetime. All replacements must start without
historical data. The raw journal has an explicit 288-row/256 KiB bound and
retains each numeric delivery before subsequent failures. The four-connection
default keeps its 11-row/64 KiB bound. The integration suite exercises both
corpora in all four SDK profiles, using real mTLS NATS rather than a local-only
provider. `ARKENIVA_SHARED_TEST_DIRECTORY` optionally retains those private
receipts under an existing external parent instead of rerunning the campaign.

The existing production-network launcher also supports
`python3 packages/graphql/test/fixtures/run-production.py --shared-benchmark`.
It requires the already prepared private mTLS NATS environment and disposable
network opt-in, provisions its usual temporary IP-SAN authority, selects a real
unused non-listening loopback port and holds it through both connection corpora,
so another owned service cannot reuse the negative endpoint. The
authority address and certificate directory retire in `finally`, including on
test failure. Ordinary production package checks retain their original default
command. CI invokes this mode only after broker preparation and retains private
observations for 14 days on success or failure; credential and authority fixture
files are outside the observation tree and are never uploaded.

Before consumers subscribe, the existing native NATS test relay pauses genuine encrypted broker replies. Exactly one publication must return the existing `EK_TIMEOUT`/unknown-outcome result; it is never retried. The relay reconnects and only a separate public transport-health probe is retried. New subscriptions must receive no historical/uncertain value. Invalid signatures, absent scopes, untrusted WSS CA and invalid Origin must fail; the closed endpoint must reject startup. No broker durability guarantee, subscriber acknowledgement or exactly-once business delivery is inferred from Core NATS flush or WebSocket delivery.

The profiles are stock Fastify/Mercurius execution (`BASELINE`), protected GraphQL (`FRAMEWORK`), ordinary telemetry/metering with sampling ratio 0.1 (`STANDARD`) and detailed ratio 1 (`DETAILED`). Both reference and framework reuse the same real production `AuthService`, shared provider and managed broker transport. The reference enforces actual token/tenant/scope admission and per-event verification, but does not reproduce the framework's complete parser, field, lifecycle, periodic idle revalidation or metering policy. There is no claim of complete policy equivalence or calibrated adapter overhead. Shared module imports are loaded in all workers: BASELINE is native GraphQL execution, not a bare-upstream memory footprint. The broker itself is outside every measured process scope; no NATS pool or per-tenant resource attribution is invented.

Private observations preserve raw finite delivery times, per-pod source/bus/WSS counters, process CPU/RSS/GC windows and physical retirement. The complete supervisor lifetime is separate and nonadditive. Issuer/TLS collector parent work is excluded; the transparent fault relay and protocol clients belong to the coordinator's process tree. Stock OTLP and quiescent owned usage rotations are retained unchanged with source-bound canonical metadata sidecars. Source hashes include the reused example/provider and relay source plus built artifacts. Actual broker version/quotas need the operator's separately verified fixture/resource evidence; unsupported local fields remain null. Every artifact declares `measured:false` and `releaseGate:false`; only observations containing actual timed data declare `timed:true`. Primary and cleanup failures remain separate, prior successful profile files survive later failures and private JWTs/credentials/keys are refused before final acceptance.

This remains a finite functional comparison. The explicit 100-peer case checks
idle and live behavior, not sustainable event capacity, slow-consumer/kernel
saturation, normative-duration timing, five repetitions, one-hour soak or
release budgets. Actual production-broker execution is established only by
an independently verified VM campaign for the current source, not this guide.
