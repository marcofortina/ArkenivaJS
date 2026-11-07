<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it> -->

# CSRF request comparison

The runner compares native verification and the actual framework over HTTPS,
using signed OIDC identities, durable Sessions, an external test HMAC provider
and real PostgreSQL state. It retains explicit security controls, raw latency,
provider observations, exported rejection metrics and resources. The existing
HTTP header comparison still disables CSRF and is a different workload.

Run from the benchmark workspace with an existing disposable PostgreSQL fixture,
`ARKENIVA_POSTGRES_DISPOSABLE=1`, its verified connection environment and the
compiled PostgreSQL test fixtures. Evidence must use a fresh absolute directory
outside the source checkout:

```sh
node csrf.mjs --verify --output /private/evidence/csrf-verify
node csrf.mjs --smoke --output /private/evidence/csrf-smoke --rates 1
node csrf.mjs --measure --output /private/evidence/csrf-measure --rates 1,2,5 --concurrency 1 --seed 137 --environment /private/csrf-environment.json
```

`--verify` runs the full security corpus without timed operations. `--smoke`
runs the same offered-load engine with one second of warmup and two measured
seconds. Neither mode establishes sustained performance acceptance.

`--measure` first runs every explicit calibration rate on all four modes, with
one second of warmup and five measured seconds per candidate. It selects the
highest rate at which **all four modes** completed every offer without errors,
scheduling drops or saturation. Calibration outcomes remain in the report.
Each full profile then keeps its server alive for 60 seconds of warmup and
180 measured seconds at that same rate and concurrency. A failed full profile
is rejected; its rate is never silently lowered or retried.

Measured runs require explicit concurrency, seed and an external `--environment`
JSON manifest. The bounded, non-symlink regular file is captured with descriptor
identity/stability checks and its SHA256 is included in every artifact. Its exact
fields are `runnerType`, `containerImage`, `containerCpuLimit`,
`containerMemoryBytes`, `containerPidsLimit`, `postgresImage`, `postgresVersion`,
`postgresTlsVerified` and `cpuGovernor`. Image identities must be exact SHA256
digests; TLS verification must be true; an unavailable governor is null. Unknown
fields are refused. These operator facts grant no application authority. The
actual PostgreSQL version and encrypted connection are checked independently;
verified CA/hostname configuration remains bound by the enclosing fixture runner.
Smoke/verification may omit the manifest, in which case unavailable environment
facts remain null.

The rate table accepts up to four ascending integer rates from 1 to 50 offers
per second; concurrency is from 1 to 16. These are benchmark artifact/resource
bounds, not application CSRF limits. Offers use fixed monotonic deadlines,
without a request queue or catch-up bursts. Late and saturated offers are
counted separately. Successful request latency covers the complete fresh
HTTPS exchange, including client TLS and provider bridge round trips; it is
not isolated cryptographic or middleware CPU time. The measured response byte
counter covers response bodies, not TLS, HTTP headers or network traffic.

## Policy and provider parity

Fastify uses the existing stock cookie, CSRF tokens, CSRF protection and Helmet
packages. Its verification path delegates to the same real session resolver,
authority, external HMAC and durable store as the framework. Both stock token
checks remain active. Both controls use one owned temporary P-256 certificate,
TLS1.3, explicit CA trust and hostname verification, identical request bodies,
secure host cookies, origins and header policy. Logging is silent in both;
this comparison does not quantify application audit logging or metering.

A public framework endpoint issues each actual session-bound CSRF token before
its profile; native verification does not implement a token issuer. Fresh
signed subjects preserve the existing four-session policy. Explicit fixture
sessions use a 600-second absolute and 300-second idle lifetime, the signed
fixture bearer lasts 600 seconds, the trusted primary event lasts 600 seconds
and the CSRF record lasts 900 seconds. Actual signed/session/event expiries
are checked before the profile. No verification clock or expiry check is
bypassed; the original functional fixture defaults remain unchanged.

The isolated child accesses parent-owned providers through a bounded,
authenticated loopback bridge. Real session validation and authorization still
run at each boundary; serialized identities are not authority. The native
reference omits the framework's complete issuer/lifecycle/cancellation and
error-normalization policies. This is a scoped verification comparison, not
complete security-policy equivalence for the whole framework.

Controls verify successful requests, missing tokens, absent nonce cookies,
hostile and suffix origins, invalid tokens, foreign tenants, recovery and
actual primary revocation. Denied requests cannot execute the protected
handler. Revocation follows timed work, so timed credentials remain valid.
Actual callback counts and protected effects reconcile controls, warmup and
measured requests. Independent PostgreSQL reads verify committed issuance and
exclude raw token, nonce, session credential and primary bearer persistence.
Session activity uses its existing conditional CAS policy; no fixed SQL query
count is inferred from the provider counters.

## Telemetry and resources

The modes are native `BASELINE`, telemetry-off `FRAMEWORK`, `STANDARD` with
0.1 trace sampling and `DETAILED` with full sampling. The actual exported
`security.http.csrf.rejections` counter must match the seven rejected controls.
Only operation/outcome attributes are permitted on that counter. Cumulative
snapshots are not summed repeatedly; delta exports are deduplicated by their
actual point identity. Export drops/failures and collector validation failures
reject the profile. OTLP bodies remain in memory for these checks.

Each measured window records worker CPU, sampled mean/peak RSS/heap, event-loop
utilization/delay and GC. CPU per 1000 completed operations is derived from
that window. The existing Linux supervisor separately observes and physically
retires the complete child process tree; summed sampled RSS is not PSS or an
exact simultaneous physical-memory total. Parent authority, HMAC, SQL-client
and collector resources cover each worker lifetime, including waits, and
exclude issuance, subsequent validation and checkpoint I/O. PostgreSQL server
resources are unknown unless separately observed. These scopes must not be
combined into invented per-request or per-tenant server costs.

The measured worker and parent explicitly await `stop.finishAsync()`. CPU,
memory, elapsed time and event-loop fields are frozen before this bounded GC
delivery drain. Two Immediate turns and pending-record reads admit late-delivered
events only when their complete timestamps fall inside the original window.
Before/after-window and boundary-crossing exclusions are reported separately;
they do not become measured GC duration. `gcDelivery` records the actual bounded
strategy and invalid-entry count, rather than claiming arbitrary future event
delivery. Both sync and async observers close exactly once. The shared Sessions
helper preserves its original synchronous return shape for existing callers.

Ordinary supervision keeps its existing 120-second ceiling and 30-second
default. An explicit `sustained` profile admits at most 300 seconds with a
finite sampling budget of at most 10000 rounds. Full CSRF profiles use 50ms
sampling. Existing process-group, subreaper, PID identity and retirement checks
are preserved.

An optional operator-supplied `trustAnchorFile` supports other supervised TLS
workloads without inheriting process environment. It captures a regular,
non-symlink CA PEM through identity/stability checked, bounded descriptor
reads. Python rechecks the captured file and seals an anonymous descriptor;
only that supervisor-owned descriptor reaches child `NODE_EXTRA_CA_CERTS`.
Certificates and private trust paths are not measurement output. Cleanup runs
after physical process retirement. CSRF itself passes its CA explicitly to
its HTTPS client and does not need this process trust option.

## Evidence and acceptance

Each profile writes an exclusive 0600 `*-observations.json` checkpoint marked
`UNVERIFIED`, including raw samples even if later validation rejects it.
Credentials, cookies, nonces, session IDs, HMAC values and comparison
fingerprints are refused before writing; raw collector bodies are not saved.
A rejected worker may have only partial observations, and a forcibly retired
worker may not have returned latency samples. Its available supervisor proof
remains separate. An accepted aggregate `report.json` exists only after all
strict checks pass; failures retain `failure.json` and prior checkpoints.

Source SHA/hashes, exact Node/OpenSSL, offered load, seed/order, sampling,
durations and available host/affinity information accompany the results.
The enclosing controlled campaign must also record actual fixture image
digests, PostgreSQL setup, container limits, virtualization and CPU/governor
conditions where observable; unsupported fields are unknown, never zero.

One qualifying 60/180 comparison is not five independent repetitions or
statistical release-budget calibration. Confidence intervals and approved
overhead budgets remain unset. The five full repetitions and one-hour soak
are explicitly deferred. A short calibration candidate qualifies offered
load only; it does not turn provisional overhead percentages into approved
release gates.
