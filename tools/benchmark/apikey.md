# API key verification smoke measurement

This exploratory harness compares one positive API key verification through four
isolated worker processes. It requires a built workspace and the
[owned verified-TLS PostgreSQL fixture](../../packages/database-postgres/test/fixtures/README.md).
It implements no full campaign or soak command.

```sh
pnpm install --frozen-lockfile
pnpm build
pnpm --filter @arkenivajs/benchmark-foundation test
python3 packages/database-postgres/test/fixtures/run.py /private/postgres/environment.json pnpm --filter @arkenivajs/benchmark-foundation apikey --smoke /private/fresh-apikey-smoke
```

The private mapping supplies `DATABASE_URL` and
`ARKENIVA_POSTGRES_DISPOSABLE=1`. The normalized report directory must be fresh,
absolute and outside the repository, including through symlinked parents.
Credentials never enter command arguments or worker environment variables.
Reports/directories use private permissions. No packages are published.

## Matched work and profile boundaries

The parent creates one ephemeral credential through the public API after actual
signed OIDC authentication. Every worker receives the selected token, approved scope,
network policy and account binding over closed IPC. Native HMAC keys remain in
the parent fixture, together with the complete PostgreSQL state provider and
independent account authority. Each verification performs the same durable
attempt reservation, credential reads, HMAC proof, native CIDR check, fresh
authority decision, opaque owner-index derivation and final version check.

| Profile     | Behavior                                                                                              |
| ----------- | ----------------------------------------------------------------------------------------------------- |
| `BASELINE`  | Direct native-HMAC/subnet reference through the same shared provider workflow                         |
| `FRAMEWORK` | Public `ApiKeyService.verify`, finite admission/deadline/validation/audit path, telemetry uninstalled |
| `STANDARD`  | Public service with actual SDK metrics and 10% sampled operation spans                                |
| `DETAILED`  | Public service with actual SDK metrics, full operation tracing and closed-name provider spans         |

The baseline is a positive-corpus comparison reference, not an authentication
service for applications. It retains crypto, storage and authorization checks
without recreating the public adapter's complete hostile-input validation,
admission or audit machinery. The common store already uses the framework's
SQL abstraction over actual PostgreSQL. This isolates the additional credential
adapter cost, not the difference between bare HMAC and complete authentication,
or the SQL facade's own overhead. IPC/provider costs are common to all profiles.
Only the benchmark's fixed, approved corpus is measured.

Every profile warms up with five verifications, then offers 50 at a fixed rate
of 25/second with concurrency one. Missed/saturated offers are counted, with no
queue or catch-up burst. Runs fail on any operation error, drop or failed
conformance check. Provider calls and real PostgreSQL counter increments prove
that no profile skipped work:

| Provider boundary per profile | Acknowledged calls                                     |
| ----------------------------- | ------------------------------------------------------ |
| HMAC digest                   | 57: two bootstrap calls and 55 owner-index derivations |
| HMAC verification             | 55                                                     |
| Shared state read             | 165                                                    |
| Atomic attempt CAS            | 55                                                     |
| Independent authority         | 55                                                     |
| Total                         | 387, with exactly 55 durable attempt increments        |

The report records deterministic profile ordering, exact source-file hashes,
parent commit/dirty state, Node/OpenSSL/FIPS versions, PostgreSQL version and
hardware/affinity/governor information. Source files must not change while a
measurement runs. A report from uncommitted source keeps that fact; a later
commit does not retroactively change its recorded SHA.

## Measurements and privacy

Latency covers each verification promise; common result-conformance assertions
are outside the latency sample but inside resource windows. Reports retain all
50 latency samples plus p50/p95/p99/max, achieved throughput and input bytes.
These are method-input bytes, not HTTP wire traffic.

Child CPU/RSS/heap/GC/event-loop measurements include setup, warmup, paced waits,
SDK background work and flush. Memory uses 10 ms samples plus explicit
boundaries, not an exact allocation maximum. Parent CPU separately includes
native HMAC, SQL-provider/authority work, IPC validation and OTLP capture over
the window starting before the independent attempt-counter query and ending after
worker exit and the existing SQL/provider/conformance/OTLP checks. Parent RSS
uses boundaries only. Do not add those windows as precise per-request CPU or
tenant allocation.

New worker reports retain only GC entries whose entire native timestamp interval
is contained in the original setup-through-flush resource window. After CPU,
memory, elapsed time and event-loop fields are frozen, two bounded Immediate
turns drain delayed GC delivery. `gcDelivery` reports the exact window, delayed
in-window deliveries and excluded outside/crossing entries. Drain CPU, resident
allocations and event-loop work do not extend the frozen resource observations.
These fields do not establish exact allocation peaks or revise historical reports.
The actual collector regression fixtures force native GC and post-window work,
and verify observer cleanup after setup and flush-boundary failures.

The bounded loopback OTLP receiver permits eight active requests, 1 MiB per body
and 32 MiB total. Its 61-second keep-alive window outlasts the 60-second
worker watchdog so gaps between sampled traces cannot expire an idle socket
during the profile. The parent retires idle connections on worker exit and
closes all connections during teardown. The two-second request and header
limits and one-second SDK export deadline still apply.

The receiver inspects actual JSON exports for credentials, keyed
verifiers, account/tenant bindings and bootstrap material. The absence marker
`''` is not sensitive corpus content; all nonempty values and versioned verifier
components remain checked. Regression tests prove that empty metric descriptions
do not mask real whole-value or embedded secret leaks. Exporter drops/failures
must be zero. Repeated body counts are observed; an exact exporter retry counter
is unavailable and remains `null`.

Each completed worker result is also retained in a fresh
`<mode>-observations.json` file, including when strict validation rejects that
profile or a later profile fails. These files always say `validation: UNVERIFIED`
and `releaseGate: false`; they retain raw child samples, observed provider-call
counts and Git/source identities, and do not replace an accepted final report.
The checkpoint runs in the validation block's `finally`: accepted parent resource
snapshots are taken before checkpoint privacy checks, Git metadata reads,
serialization and file I/O. Child latency/resource windows are unchanged. Files
use mode `0600` and exclusive creation; a privacy or persistence failure stops the
run. The strict load, exporter, 387-call and 55-counter gates remain mandatory.
`report.json` is written only after all four profiles and final source checks pass.

The parent selects the requested credential before worker startup. A denial
worker receives only the altered credential. The parent checks each proof's
key ID and secret against the selected input before forwarding it to the real
provider. It inspects decoded OTLP and report keys and values directly for
the key ID and both secret components, including embedded text. This comparison
requires no token digest.

Other provider values use a fresh random 256-bit comparison key per profile
for HMAC-SHA256 leak detection. Only the worker and its parent share this key
over private IPC. It is separate from the provider keys. The parent checks
the worker's comparison set against the issued ID before accepting observations.
Both profile checkpoints and failure records reject private values and
comparison tags in serialized property names and values.

No raw corpus, OTLP bodies or sensitive comparison fingerprints are persisted in
reports or checkpoints. Worker diagnostics are never forwarded. Shutdown aborts
outstanding provider work and closes owned listeners, applications and schemas. The parent
has a 60-second worker watchdog. Providers are test-only native fixtures, not
production key-management certification.

Results have one run iteration, `confidenceInterval95:null` and
`releaseGate:false`. They do not establish capacity, calibrated regression
budgets, negative-path timing equivalence, performance of other API key methods,
five independent campaigns or the deferred one-hour soak.

## Diagnose provider latency

An explicitly disposable runner can capture one selected profile's parent-side
provider timings while retaining the existing five warmup verifications, fifty
fixed offers at 25/second, concurrency one and every strict loss/privacy gate:

```sh
ARKENIVA_APIKEY_PROVIDER_DIAGNOSTIC_DISPOSABLE=1 node tools/benchmark/apikey.mjs \
  --diagnose-providers STANDARD /private/existing-parent/new-provider-diagnostic
```

Select exactly one of BASELINE, FRAMEWORK, STANDARD or DETAILED. The normal
`--smoke` selection retains its four-mode order without collecting these extra
timings. Diagnostics perturb timing and cannot establish capacity or a release
verdict. A missed or saturated offer still fails, retaining only the existing
privacy-qualified unverified observations.

`providerDiagnostic.samples` contains only a bounded RPC ordinal, a closed
provider method name, elapsed milliseconds and success status. No provider
argument, result, credential, keyed value or error contents are captured. The
512-entry bound fails explicitly instead of truncating observations. Capture
must be complete and quiescent, and its sample count must match actual worker
provider calls before it can be retained.

These are parent-provider wall-time intervals, including asynchronous I/O and
parent scheduling. They exclude IPC travel and child-side work. Samples include
bootstrap and warmup calls as well as the offered workload. They are not SQL
server CPU measurements and must not be summed or subtracted from unmatched
child latency quantiles to claim an exact request-cost breakdown.

## Fixed wrong-secret denial corpus

An additional explicitly disposable comparison measures expected rejection for
one well-formed token whose owned key ID is retained and whose first secret
character differs:

```sh
ARKENIVA_APIKEY_DENIAL_BENCHMARK_DISPOSABLE=1 python3 packages/database-postgres/test/fixtures/run.py /private/postgres/environment.json node tools/benchmark/apikey.mjs --deny-smoke /private/fresh-key-denials
```

The existing positive smoke and its qualification gates remain unchanged. The
negative corpus independently uses five warmups and fifty fixed offers at
25/second with concurrency one. Expected HMAC rejection is reported as
`deniedOperations` / `denialRate`, with latency scenario
`apikey.verify-wrong-secret`. These denials are separate from unexpected
operation errors, scheduling losses and saturation. Successful authentication,
provider failures, malformed HMAC responses and forged error-code objects cannot
qualify an expected denial. The native reference recognizes only its own
wrong-proof errors; the framework uses its real `EK_APIKEY_INVALID` error.

A complete profile requires fifty denied offers and fifty-five durable attempt
increments including warmup. The shared provider boundary must acknowledge two
bootstrap digests, 110 state reads, 55 atomic CAS calls and 55 HMAC verifications:
**222 calls**, with no authority or owner-index work after a failed proof. The
same exact counts apply to the native and framework profiles. All existing
privacy, exporter, source, physical cleanup and strict loss gates still apply;
completed raw observations remain unverified until full qualification succeeds.

This single fixed wrong-secret corpus does not establish malformed-input,
unknown-key, expired/revoked-key or general negative-path timing equivalence.
It does not resolve a failed positive-corpus load gate, measure rotation or
other lifecycle operations, or establish calibrated capacity or release budgets.

Before each denial profile the parent verifies the original positive credential
and its exact account, tenant and approved scope. That control precedes the
worker attempt-counter baseline and is not one of its fifty-five denial calls;
its work remains inside the parent's aggregate resource window. This prevents a
missing or invalid fixture credential from masquerading as wrong-secret proof.
Enabled denial profiles also flush the real SDK after the five warmups, before
fixed offers begin. `exporterWarmupMs` records that preparation; uninstrumented
profiles use `null`. Child setup-through-flush and parent aggregate resource
windows still include this cold exporter cost. The original positive smoke does
not adopt this separate denial warmup policy.

## Explicit offered-rate calibration

The original `--smoke` remains fixed at 25 offers/second, five warmups, fifty
offers and concurrency one. A separate coordinator accepts a predeclared list
of at most five distinct integer rates from 1 to 25. For example:

```sh
ARKENIVA_APIKEY_CALIBRATION_DISPOSABLE=1 python3 packages/database-postgres/test/fixtures/run.py /private/postgres/environment.json node tools/benchmark/apikey-calibration.mjs --rates 5,10,25 --output /private/fresh-key-calibration
```

The plan is written before any candidate runs. Candidates execute exactly once
in the declared order, without adapting rates or retrying a failed rate. Each
owns a fresh signed-identity/key/store fixture and four fresh verifier workers;
the coordinator process and imported native modules are shared between
candidates. Every verifier still uses five warmups, fifty fixed offers,
concurrency one, the original provider deadlines and the same strict privacy,
export, 387-provider-call and 55-durable-attempt gates. The coordinator awaits
physical worker/fixture cleanup before starting another candidate.

A complete zero-error scheduling/saturation failure is retained as a rejected
candidate. Provider, persistence, source-continuity, privacy, malformed result or
export failures stop calibration. Arbitrary error-code objects cannot qualify a
capacity rejection. All original per-profile `UNVERIFIED` checkpoints remain
unchanged. The index names the highest rate accepted by all four profiles in
that runtime. Across runtimes, select only an intersection of actually accepted
rates; do not assume capacity observations are monotonic or interpolate a rate.

`--calibration-rate RATE OUTPUT` is the underlying explicitly marked candidate
entry point. It does not replace the original smoke selection or reclassify its
historical failed runs. The coordinator binds its plan and index to the common
source definitions, while each candidate retains the existing full provider
and durable-readback checks and raw latencies. Reports remain functional probes,
with one run, no confidence interval and `releaseGate:false`. Candidate
acceptance establishes neither maximum capacity nor calibrated policy-equivalent
overhead, repeated campaigns or a one-hour soak.

The integration target `test:integration:apikey-calibration` uses declared rates
`5,10,25` by default. `ARKENIVA_APIKEY_CALIBRATION_TEST_RATES` can explicitly select
the functional CI candidate list; it never changes the independent 25/s smoke.
The PostgreSQL 18 CI matrix predeclares `1,5,10`: the one-offer candidate
adds a low-load functional choice for shared runners. The five- and ten-offer
candidates remain in the plan with their complete acceptance or rejection
evidence. Every candidate keeps fifty offers, five warmups and the original
provider, durability, deadline, privacy and zero-drop requirements. Acceptance
at one offer per second does not qualify either higher load.
An optional fresh absolute external
`ARKENIVA_APIKEY_CALIBRATION_TEST_EVIDENCE_DIRECTORY` retains bounded owned JSON
before integration assertions, including failed or rejected candidates. The
default removes temporary reports.
