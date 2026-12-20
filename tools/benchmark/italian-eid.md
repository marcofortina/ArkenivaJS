<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it> -->

# Controlled Italian eID comparison

The `italian-eid.mjs` driver implements separate `spid-oidc` and `cie-oidc`
scenarios. An owned HTTPS issuer verifies real signed authorization requests,
PKCE S256 and private-key client assertions. Each unique code produces an
upstream signed ID Token and signed, encrypted UserInfo. The CIE fixture also
encrypts its ID Token according to the configured CIE profile. SPID ID Tokens
remain signed and unencrypted.

The three framework profiles call only public owning SPID/CIE capabilities.
They verify signed federation chains and current participation status, use the
public protected one-use state SPI, map the verified upstream identity through
the application authority and obtain a genuinely verified canonical tenant from
`AuthService`. The fixture uses isolated bounded test-memory state; it does not
measure a shared production state database. Synthetic subjects and attributes
carry no real personal data.

The BASELINE profile uses the existing `openid-client` and `jose` implementations
for the actual OIDC code/token/UserInfo exchange. It does **not** implement the
complete Italian federation membership, protected state, canonical identity,
admission or lifecycle policies. Reports explicitly set
`policyEquivalentBaseline: false`. Consequently these timings do not establish
an equivalent-policy framework overhead budget, even when all controlled
protocol checks pass. No private framework validator is copied into the native
reference.

## Functional and short diagnostic runs

Use an absolute, fresh report directory outside `source/`:

```sh
node tools/benchmark/italian-eid.mjs --verify spid-oidc /private/evidence/spid-verify
node tools/benchmark/italian-eid.mjs --verify cie-oidc /private/evidence/cie-verify
ARKENIVA_EID_BENCHMARK_DISPOSABLE=1 node tools/benchmark/italian-eid.mjs --smoke spid-oidc /private/evidence/spid-smoke
```

Verification is unmeasured. The short smoke retains 100 raw latency samples and
20 warmup operations per profile, with fixed concurrency one. Its STANDARD and
DETAILED sampling ratios are both one to expose diagnostic exports; this is
explicitly not the normal production STANDARD sampling profile.

Both selectors exercise a successful actual ceremony and reject a reused
callback before a second token exchange. Framework verification additionally
accepts a current signed provider configuration and rejects a malformed trust
statement. Independent parent token, UserInfo and canonical-mapping counters
must reconcile with completed operations. Dedicated integration cases cover
tampered ID Tokens, revoked relying-party membership, unavailable state and
denied authority without canonical identity publication. Native positive and
tampered-token tests execute independently from the public framework cases.

## Sustained controlled pilot

Supply explicit ascending candidate rates and a private environment manifest.
The manifest contains exactly these actual runner fields, with `null` for an
unavailable quantity:

```json
{
  "runnerType": "qemu-container",
  "imageDigest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "cpuQuota": 2,
  "memoryLimitBytes": 3221225472,
  "pidsLimit": 256
}
```

Replace the example image digest and limits with the actual controlled runner
values. Allowed runner types are `dedicated-host`, `qemu-container`,
`qemu-native` and `shared-host`. The manifest is captured through the existing
bounded no-follow descriptor reader with full-width metadata identity and
post-read stability checks. It is metadata, never a source of request policy,
credentials or arbitrary child environment variables.

```sh
ARKENIVA_EID_BENCHMARK_DISPOSABLE=1 node tools/benchmark/italian-eid.mjs --measure spid-oidc --output /private/evidence/spid-pilot --rates 1,2,4 --concurrency 2 --environment /private/evidence/runner.json
```

Calibration tries each supplied rate against all four profiles. It chooses the
highest common rate at which every profile completes every offered operation
without scheduling drops, saturation drops, failures or pending work. The
measured profiles use that same rate and concurrency, a 60-second warmup and a
180-second steady interval. Mode order is deterministically randomized by the
recorded seed. No request is queued or replayed to conceal a late offer.
Maximum admitted rate is 40 ceremonies per second and concurrency is bounded
by the public test policy's eight simultaneous operations. These are harness
bounds, not a capacity claim or a public identity-policy change.

STANDARD uses sampling 0.1; DETAILED uses sampling one. Enabled profiles must
export actual identity metrics without queue drops or export failures; disabled
profiles must export nothing. SPID handshake/trust-failure metrics and CIE
authentication-duration/federation-check metrics retain their runtime meanings.
CIE federation checks count public checks, not necessarily network refreshes;
the issuer separately counts actual metadata and participation-status requests.

Direct SPID/CIE capabilities emit the prescribed counters and histograms, without
per-operation spans. STANDARD and DETAILED must therefore report zero started,
ended and active spans; paced/sustained collectors additionally reject every
trace payload, including empty unsolicited trace bodies. Real metrics and queue
checks remain mandatory. The generic short diagnostic collector reports total
bodies without signal classification, so its independent trace-body coverage is
explicitly unavailable. No synthetic span is added to populate a report.

Each profile retains raw latency, errors and offered/completed/drop counts,
measurement-window CPU/RSS/heap/event-loop/GC observations, a separately
supervised complete process-tree resource record and separate parent lifetime
resources. Parent HTTPS issuer, state/secret/authority provider and collector
work is not attributed to the worker. Sampled summed RSS is not PSS or exact
simultaneous physical memory.

Every completed or failed profile writes a private `UNVERIFIED` observation
before final validation. A final report is written only after all selected
profiles pass strict controls. Raw subjects, tokens, authorization codes, key
material, callback URLs and private origins are not report fields. The owned
collector inspects real exports; logs containing private identities or tokens
fail the comparison. The CA is process-local: supervised children receive only
the shared supervisor's bounded, sealed captured trust anchor. No system trust,
TLS verification bypass, inherited startup options or application trust
override is used. Issuers, connections, child processes, temporary keys and
private trust copies retire in their owning `finally` paths.

Measurement and separate parent windows capture CPU, memory, elapsed time, ELU
and event-loop values before bounded asynchronous GC delivery draining. Only GC
entries wholly inside the original frozen window are included; delayed and
excluded boundary observations remain explicit in `gcDelivery`. Export,
checkpoint and drain activity cannot extend the measured resource window.

This driver provides one controlled pilot, not five repeated measurements,
statistical confidence, an approved overhead budget, a one-hour soak or
official accreditation. Full repetitions and the one-hour soak remain deferred
by the owner. SPID SAML requires its separate registered metadata, Redirect and
signed POST ACS scenario; generic SAML initiation does not prove that scenario.
Official SPID/CIE interoperability and accreditation remain external gates.
Physical CIE cards, live public identity accounts and government service
availability are not prerequisites for this controlled cryptographic fixture.

## Separate legacy coordinator observations

The short `--smoke` comparison also retains per-profile `coordinatorResource`
records for CPU, sampled RSS/heap, event-loop utilization/delay and GC. This
separate parent lifecycle includes aggregate HTTPS issuer, test-state/provider,
authority-port and collector work, together with orchestration and observer
overhead. PKI/fixture setup, final protocol checks/report writing and fixture
retirement are outside that boundary. Untimed `--verify` keeps its report shape.

Workers, native child processes and external services are excluded. Individual
issuer, provider and PKI costs remain unknown; aggregate coordinator accounting
does not isolate them. Keep resource scopes separate; do not sum overlapping
observations, infer exhaustive peaks or assign shared parent costs to tenants.
Existing paced/sustained parent observations retain their original scope.

`ARKENIVA_EID_SMOKE_TEST_DIRECTORY` may name an existing private absolute parent
outside the source tree. Each SPID/CIE disposable smoke test creates its own
fresh child there; default temporary reports are removed. Signed request,
PKCE, one-use code/callback, current federation, canonical authority and real
metrics-only SDK checks remain mandatory. Neither these observations nor the
controlled synthetic fixture establish live interoperability, accreditation,
durable production state, calibrated overhead or release acceptance.
