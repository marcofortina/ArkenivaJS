<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it> -->

# REST reference for tenant routing

This driver implements the additional ordinary ArkenivaJS REST baseline required
by the R9 tenant-routing comparison. It registers one fixed public API route with
`apiPlugin` and `securityPlugin`, using the real AuthService, signed RS256 tokens,
verified local HTTPS, the existing JSON schemas, two authenticated tenants and
the existing north/south application handlers and owner-row corpus.

The REST child has no tenant-routing plugin, registry provider, resolver,
capability endpoint or dispatcher dependency. An ESM/CJS resolution guard is
installed before any application import. The workload must make zero attempted
dispatcher imports; after closing the application, two controls explicitly try
the package name and its first-party file path and must both be blocked. This
proves import absence, and makes no claim of zero CPU or RSS.

## Commands

Run from `tools/benchmark` with the installed workspace dependencies and compiled
public packages. Select a fresh absolute evidence directory outside the source
repository. The parent directory must already exist.

```sh
node routing-rest-baseline.mjs --verify --output /private/results/rest-verify
ARKENIVA_ROUTING_BENCHMARK_DISPOSABLE=1 node routing-rest-baseline.mjs \
  --smoke --output /private/results/rest-smoke --rate 2 --concurrency 1
ARKENIVA_ROUTING_BENCHMARK_DISPOSABLE=1 node routing-rest-baseline.mjs \
  --measure --output /private/results/rest-measure --rate 5 --concurrency 1
```

Only fixed local dispatch is supported: the driver supplies `local-dispatch`
internally and rejects a scenario override. Verify sends only the positive and
negative functional corpus, without a measured traffic window. Smoke uses one
second of warmup and two seconds of steady traffic. Measure uses 60 seconds of
warmup and 180 seconds of steady traffic in each of three separate processes:
`REST_OFF`, `REST_STANDARD` and `REST_DETAILED`. Their order is fixed as listed.
A single run is not a randomized or repeated statistical campaign.

Rate is bounded to 1–50 offers per second and concurrency to 1–4. Measured mode
requires both explicitly. Use the same operator-selected offered rate,
concurrency, corpus, telemetry policy and infrastructure when pairing this output
with separately retained native/dispatcher observations. No automatic calibration,
rate reduction or retry occurs. All completions, operation errors, busy-slot and
late-scheduler drops are retained; acceptance requires zero errors/drops and no
pending work. A slower profile cannot select a lighter load. Five full
repetitions and an hour soak remain separate owner-deferred activities.

## Authentication and effects

The API verifies actual signatures, issuer, audience, scope and tenant membership
before the route handler runs. The fixed application branch uses only that
verified context to select north or south; query, body and header tenant hints
cannot select a handler. Each handler also checks the authenticated tenant and
returns only its own row. An approved tenant with no local handler returns 404.
Invalid/missing credentials, insufficient scope, an unapproved tenant, malformed
JSON values, absent dispatcher endpoints and invalid TLS execute no application
handler. Public API membership refusal is 403 for a valid signed but unapproved
tenant, whereas the separate dispatcher fixture reports 401 for that case.
Positive traffic alternates the two valid tenants and performs exactly the same
amount calculation as the local-dispatch corpus. Independent handler counts must
match completed operations without a callback for a status or denied operation.

The shared corpus helper computes its fixed catalog/checksum at setup to obtain
exact schemas and application callbacks; that unused catalog is never installed
or resolved. This setup is outside traffic windows, but belongs to whole-process
resource observations.

## Evidence and resource scope

The directory is exclusive and private (0700); JSON/JSONL artifacts are exclusive
0600 files with bounded writers. Raw rows stay on disk rather than crossing the
bounded IPC result envelope. Each phase records source hashes, actual Git and
Node identities, versions, hardware, mode, timestamp, offered load, samples and
iteration count. Reports retain successful or failed `UNVERIFIED` observations;
`report.json` exists only after every profile and cleanup/source check passes.
A result is accepted only when the CLI exits zero and its controlling source and
resource checks also pass. An old report from a failed command is not evidence of
acceptance. No signing key, token, owner row, issuer address or trust-file path is
allowed in retained logs, raw exports or aggregate observations.

The actual SDK is off in `REST_OFF`. STANDARD uses sampling ratio 0.1 and DETAILED
uses 1, with actual private OTLP bodies, exporter counters and tenant-label
privacy checks. These ratios match the current sustained dispatcher SDK profiles.
Earlier diagnostic dispatcher observations with STANDARD at 1 retain their
original source identity and cannot be relabeled as the matched 0.1 policy.
Matching the ratio does not imply identical span counts or export work: the
dispatcher also has real routing instrumentation. No synthetic trace or padded
logging event is added.

The public HTTP meter emits parent events named by the fixed method/path, with
observed response-byte counters. The parser checks unique operation IDs, actual
HTTP request counts, no routing child events, no duplicated child byte accounting,
zero queue/export losses and zero active sessions after drain. Request-byte
metering is unsupported here and reported null, rather than inferred from the
client payload or copied from the dispatcher's child accounting. Private usage
rows retain their real technical tenant IDs; those IDs cannot become metric
labels.

Traffic-window CPU, heap/RSS peaks, ELU, loop delay and GC belong to the co-located
HTTPS client/server, scheduler and raw recording/drain in one child. CPU and the
window end are frozen before asynchronous delivery of in-window GC observations.
The supervisor separately samples the physical child process tree and requires
all owned processes retired. Parent signing-authority, collector, bridge and
verification resources are campaign-wide, not attributable or additive to a
single profile. Sampled memory can miss short peaks. Means, independent lookup
or authorization spans, external pool pressure, affinity/governor, virtualization
and host-noise guarantees are unavailable unless external runner evidence supplies
them; absent values are not zero.

## Remaining comparison limits

This additional REST reference does not replace the existing four-profile native
and dispatcher driver. It retains the shared success-path schema/TLS/auth/row
work, but has no registry activation validation, operation-specific dispatcher
admission/deadline/body/response quotas, discovery or child usage. Ordinary API
defaults apply. The resulting measurements cannot be described as isolated,
policy-equivalent dispatcher overhead.

No full 60/180 campaign, capacity, production storage, calibrated budget,
regression or release acceptance follows from the focused functional tests.
Binding-size scaling, capability sizes, approved upstream/proxy parity,
independent cold starts, rolling revisions, high-concurrency matrices,
statistical variance and the lookup-only target still require their separate
scenarios and evidence. This driver's `releaseGate` remains false.
