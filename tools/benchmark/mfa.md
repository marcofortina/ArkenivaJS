# Durable MFA measurements

The `mfa` command exercises TOTP verification, WebAuthn assertion verification and
atomic challenge create/claim against the disposable PostgreSQL fixture. Actual
signed OIDC identities, external test AEAD material and the controlled Chromium
authenticator are used. Cryptography remains in pinned otplib/SimpleWebAuthn; the
benchmark adds no authentication algorithm or public framework option.

Follow the [browser/database setup](../../examples/postgres/webauthn-browser.md),
build the workspace, then run through the database fixture's private environment:

```sh
export ARKENIVA_POSTGRES_DISPOSABLE=1
export ARKENIVA_WEBAUTHN_BROWSER_DISPOSABLE=1
export ARKENIVA_WEBAUTHN_BROWSER_URL=http://127.0.0.1:19222
pnpm --filter @arkenivajs/benchmark-foundation mfa --smoke /private/mfa-smoke
```

`DATABASE_URL` comes from the protected fixture; never put its value in commands
or tracked files. The output directory must be new, absolute and outside the
repository. Its parent must already exist. It retains private reports, raw
latency samples, JSONL meter events and controlled OTLP payloads, with directory
mode 0700 and file mode 0600. The HTTP frontend and OTLP sink are short-lived
loopback test servers; PostgreSQL and Chromium can remain in the isolated VM.
The pinned browser dependency is frontend/test tooling only.

Four isolated Node workers run in a reproducible seeded order:

- `BASELINE`: direct upstream positive-path verifier orchestration, with actual
  authority, shared attempt limits, decryption/signatures, replay/version CAS and
  one-use evidence. Backing SQL providers are identical across modes. The reference
  in `mfa-native.mjs` is a benchmark fixture, separate from the public factor API.
- `FRAMEWORK`: the public factor service with diagnostic export disabled.
- `STANDARD`: public service plus actual trace sampling at 0.1 and tenant-scoped
  usage accounting with durable JSONL export.
- `DETAILED`: sampling at 1 and additional provider spans under the same workload.

Challenge create/claim uses the same application-owned state SPI in all modes;
its comparison measures instrumentation around that SPI. Bare PostgreSQL-driver
overhead remains the separate [SQL benchmark](README.md). Native MFA verification
uses the same persistence queries/providers as the service, rather than comparing
a cryptographic primitive alone to a complete factor lifecycle.

Smoke uses two warmup and twenty timed operations per scenario/mode, with a
20-operations/second pacing target and concurrency one. The loop awaits input
preparation and verification serially. An overdue operation still executes;
its cumulative ideal due time is retained. This is a paced serial workload,
without an independently measured fixed offered load or dropped-slot count.
New reports keep `offeredOpsPerSecond`, `schedulingDrops` and `saturationDrops`
as `null` and state the pacing target/model separately. `latePreparations`
counts preparations more than 50 milliseconds past their ideal due time.
Input production/pacing is outside verification latency; whole-worker CPU
includes it and asynchronous exports.
The trusted **test clock** advances between proofs/batches, preserving OTP replay
and shared quota checks. These rates describe a controlled technical workload,
not a production per-account attempt allowance. Counterless WebAuthn uses the
same explicit owned-row bootstrap as the browser conformance fixture.
All three scenarios obtain a freshly signed and verified owner every five
preparations, including challenge create/claim. Renewal uses the existing
authority and preserves normal bearer expiry and tenant checks; it does not
advance the test clock for the challenge workload or extend token lifetimes.

Each record includes p50/p95/p99/max and raw latency, achieved throughput,
errors, CPU, sampled RSS/heap, event-loop delay/utilization, observed GC,
queue/drop/export counts, synchronous `MeterSession.end()` latency and pool
observations. Export batch digests count actual attempts/retries without retaining
event identifiers in reports. Unsupported/disabled observations use `null` or
explicit coverage descriptions. Memory sampling can miss short-lived peaks.
The MFA resource window freezes CPU, memory and event-loop observations before
two bounded event-loop turns drain pending GC records. Only collections fully
inside the original verification/preparation window contribute to `gc`.
`gcDelivery` records delayed inclusion and excluded boundary events; exporter
flush and post-window GC delivery work remain outside these resource counters.
Previously retained reports keep their original GC observation limitations.
Provide nonsecret `PG_FIXTURE_IMAGE` and `ARKENIVA_BENCHMARK_RUNNER` metadata when
available; an image string is declared metadata, not independently observed image identity.

Metering and actual OTLP JSON output are checked for the synthetic factor,
challenge, signature and evidence material before success. The bounded HTTP sink
acknowledges actual SDK exports; production collector/backend persistence is a
separate integration gate. Successful reports require zero operation errors,
event drops, export failures and detected material leaks.

`--full /private/mfa-full` prepares one independent run with at least 60 seconds
of warmup and 180 measured seconds per scenario/mode. It still has
`releaseGate:false` and the same serial preparation/verification pacing model.
These duration windows do not validate fixed-offer capacity or matched achieved
loads. Previously retained artifacts keep their original bytes.
Five independent full campaigns, a dedicated controlled
runner, equivalent offered/achieved load and variance calibration are required
before a release comparison. The one-hour soak remains independent. Run long
campaigns only when scheduled/authorized; the smoke command performs neither.
Single-run changes have no confidence interval and cannot establish the proposed
five-percent budgets. Raw results belong outside product Git.

## Report qualification

New short HTTP smoke, MFA smoke, CSRF verify/smoke and SPID SAML verify/smoke
reports declare `FUNCTIONAL_PROBE`, `measured: false` and `releaseGate: false`.
Their actual raw samples, resource windows, telemetry and security/provider
checks remain unchanged. `timed` records actual observations within each
artifact's stated scope; resource presence alone never establishes measurement
eligibility.

Genuine declared long modes retain `CONTROLLED_MEASUREMENT` and `measured: true`:
HTTP pilot/campaign use 60/180-second windows, HTTP soak uses 60/3600 seconds,
MFA full uses 60/180 seconds per scenario, and CSRF/SPID SAML measure uses
60/180 seconds per profile. Their short calibration probes remain functional,
even within a longer campaign. Every release gate remains false; these fields
do not establish calibration, repeat sufficiency, capacity or approved overhead.
No full campaign is executed by implementing or testing qualification branches.
Historical pilot and other retained artifacts keep their original bytes.

## Explicit fixed-offer functional probe

```sh
pnpm --filter @arkenivajs/benchmark-foundation mfa --offered-smoke --rate 5 --output /private/mfa-offered
```

This separate opt-in mode accepts an integer rate from 1 through 20 and
runs a complete four-second offered window per scenario/profile. At five
offers/second it declares twenty slots, with the existing two warmups and
preflight security/replay checks. It reuses the fixed-offer scheduler used
by the CSRF comparison. Input preparation and verification share one
admission slot; saturated or late slots are counted and discarded without
queueing, retries or catch-up work. The same rate applies to all modes. Each offered-mode coordinator
binds an OS-assigned loopback frontend port and passes that exact origin
through the browser and WebAuthn service settings. Independent offered
coordinators can therefore use separate listeners without weakening
origin verification. Run each concurrent coordinator with its own disposable
Chromium process and CDP endpoint to keep virtual authenticators physically
separate. Legacy serial modes retain port 19377. Concurrent
probes still require an operator-owned resource budget, isolated SQL
fixtures, separate evidence directories and explicit shared-resource
qualification; they do not establish dedicated-runner performance.

Verification-only latency excludes input preparation; the load profile
also retains end-to-end preparation/verification samples, offered/completed
counts, operation errors, scheduling and saturation drops. Qualification
requires complete slot accounting, zero drops/errors, no pending work and
at least four elapsed seconds. Each scenario saves a private numeric
`*-offered-observations.json` checkpoint with `validation: UNVERIFIED`
before these gates, so a rejected load does not erase its observations.
Existing privacy, runtime authority, OTP replay, atomic challenge, browser,
SQL-provider and actual SDK/export checks remain in force. No factor or
provider failure can qualify as a scheduling drop.

The reports remain `FUNCTIONAL_PROBE`, `measured: false` and
`releaseGate: false`. A successful short probe validates the declared load
only in its observed finite window; it does not select maximum capacity,
calibrate overhead, establish production account quotas, or run the
owner-deferred five repetitions and one-hour soak. The original `--smoke`
and `--full` commands retain their serial pacing and qualifications.

The native integration command is `test:integration:mfa-offered`, enabled
with `ARKENIVA_MFA_OFFERED_DISPOSABLE=1` in the same PostgreSQL/browser
environment. An optional fresh absolute external
`ARKENIVA_MFA_OFFERED_TEST_DIRECTORY` preserves private output after success
or failure; otherwise its temporary output is removed.

`ARKENIVA_MFA_OFFERED_TEST_RATE` explicitly selects the short integration
probe's integer rate from 1 through 20, using the same strict CLI parser.
Its default remains five. The manual GitHub workflow declares one offer per
second for its shared-runner functional probe, retaining all four profiles,
all three scenarios, two warmups and four steady slots per scenario/profile.
Every slot, error, drop, provider, replay, privacy and export check still
applies. This selection is fixed before execution; it never falls back from
a rejected load or changes a saved result. A passing one-offer probe does
not qualify a five-offer window or establish calibrated capacity. The
single-scenario duration integration keeps its separate rate of two.

## Single-scenario fixed-offer duration trial

```sh
pnpm --filter @arkenivajs/benchmark-foundation mfa --offered-measure --rate 2 --scenario totp.verify --output /private/mfa-totp-duration
```

Select exactly one of `totp.verify`, `webauthn.verify` or `challenge.store`.
Each of the four modes runs at least 60 seconds of fixed-offer warmup and
180 seconds of fixed-offer steady traffic, with the same declared rate
and concurrency one for preparation and verification. One complete
single-scenario trial takes approximately sixteen minutes plus fixture
setup and cleanup. Scenario selection never expands to all scenarios
implicitly. This command runs one trial; it never starts five repetitions
or a one-hour soak.

Warmup and steady windows use the same bounded scheduler and strict
zero-error/drop qualification. Numeric warmup and steady checkpoints are
retained before their respective load gates. The report declares
`CONTROLLED_MEASUREMENT`, `measured: true`, the selected scenario, and
60/180-second windows. `releaseGate` remains false: dedicated-runner
variance, repeated matched-load comparisons, calibrated regression
budgets and soak are separate acceptance requirements.

To exercise the same native integration fixture, set
`ARKENIVA_MFA_OFFERED_SUSTAINED=1` in addition to its existing disposable
guards. `ARKENIVA_MFA_OFFERED_TEST_SCENARIO` selects the single scenario
and defaults to `totp.verify`; this explicit long fixture uses rate two.
Ordinary CI continues to run the short functional probe. Operator-owned
parallel trials need separate Chromium processes and resource limits,
and must disclose their shared PostgreSQL/VM resources.
