<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it> -->

# Fixed-duration HTTPS tenant-routing comparison

Build the workspace first. Use a fresh absolute directory outside the repository:

```sh
node tools/benchmark/routing-sustained.mjs --verify --output /private/routing-verify --scenario local-dispatch
ARKENIVA_ROUTING_BENCHMARK_DISPOSABLE=1 node tools/benchmark/routing-sustained.mjs --smoke --output /private/routing-smoke --scenario local-dispatch --rate 2 --concurrency 1
ARKENIVA_ROUTING_BENCHMARK_DISPOSABLE=1 node tools/benchmark/routing-sustained.mjs --measure --output /private/routing-measured --scenario local-dispatch --rate 5 --concurrency 1
```

Scenarios are `local-dispatch`, `capability-discovery` and `authorized-status`.
Each command runs BASELINE, FRAMEWORK, STANDARD and DETAILED in fresh supervised
processes. `--verify` runs the real admission corpus without traffic samples;
`--smoke` adds one warmup second and two steady seconds. `--measure` requires an
explicit rate and concurrency, then uses 60 warmup seconds and 180 steady seconds
per profile. Rate is an integer from 1 to 50 offers/second; concurrency is an integer from 1 to 4, matching
the existing fixed operation's capacity. The same offered load and alternating
two-tenant corpus apply to every profile. A slower profile never silently receives
a lower rate, a completion-paced replacement or an unbounded queue. Late offers,
busy slots, errors and pending operations remain distinct and make acceptance fail.
Choose and disclose a common rate with independent controlled calibration before
drawing conclusions; this driver does not certify the operator's selected load.

The trusted issuer signs actual RS256 tokens. Local HTTPS verifies its explicit
certificate and hostname; wrong-hostname and untrusted-certificate controls must
execute no business handler. The existing nineteen-request routing corpus checks
invalid credentials, scopes, explicit denial, invalid JSON, foreign-row absence,
unbound tenants, client tenant/implementation hints, private/no-store discovery,
overflow503 without truncation and immutable revision/generation. Both active
tenants use the same fixed local implementations and schemas. The new factory
uses public application/API/security/tenant-routing plugins and reuses the existing
native routing reference and corpus. It imports no GraphQL or PostgreSQL fixture.
Existing routing drivers and their 100/20 iteration defaults remain unchanged.

Every completed traffic callback includes a new verified HTTPS connection,
signature/schema checks and exact response assertions. The observed latency ends
at HTTP response completion, following the existing request helper; it is not an
isolated lookup/parser timer or a claim that a connection closes at that instant.
Final application/native shutdown and process-tree retirement own all listeners
and children. Native reference code preserves signature, scopes, bindings and row
authorization, but omits full hostile-registry validation, trusted-context brands,
framework admission/deadline/cancellation and lifecycle policy. Successful-corpus
parity does not establish policy-equivalent overhead.

Private mode-0600 JSONL artifacts retain metadata, every completed/error/drop observation
and phase summaries outside IPC. Each profile has a separate UNVERIFIED observation
before strict parent acceptance. Failure preserves these artifacts and omits the
complete report. Accepted evidence requires exit0, unchanged source hashes and
all functional/load/export/resource checks; `report.json` is written only after
owned issuer/TLS/collector cleanup. Raw sample indexes identify alternating tenant
positions, never credentials, rows, request bodies or trusted filesystem paths.
Private SDK JSONL contains actual sanitized exports; actual metric labels must not
contain tenant identities. Public metering events remain in separate private JSONL:
each routing operation child must match its real HTTP parent, tenant/request IDs,
unique event ID and operation counter, with no duplicated child byte counters.
No routing fields are added to the metering wire schema. Export drops/failures and
incomplete process discovery/RSS observations fail the comparison.

Child traffic-window CPU/RSS/heap/ELU/GC include co-located client/server, scheduler
and raw recording/drain. CPU/memory/window end are frozen before bounded GC delivery
draining. Separate whole-supervised-lifecycle resources include startup, verification,
traffic, exports and shutdown; Python supervisor and parent processes are excluded.
Parent aggregate resources are reported separately after issuer/TLS creation and
must not be attributed to a child profile or added to its latency. Native workers
do not load framework plugins. Sampled memory can miss brief peaks; this is no
exact peak-memory or independent server-resource claim. Raw sample files are bounded
to 16 MiB, SDK exports to 64 MiB per profile, and usage parsing to 64 MiB / 50,000 rows. A
full-length child has a 300-second finite supervisor budget; shorter commands use
60 seconds. Each HTTP operation retains its existing three-second deadline.

Reports record exact runtime/library versions, source hashes, registry JSON bytes,
three operations, six bindings, two active tenants and revision/generation.
Virtualization, host noise, affinity/governor and container limits require external
runner evidence and remain unavailable rather than fabricated. STANDARD uses sampling ratio 0.1 and DETAILED uses 1, matching the additional
REST reference SDK profiles. Metric and usage quality checks remain independent
of trace sampling. Earlier diagnostic observations with STANDARD at 1 retain their
original source identities and are not relabeled as this matched policy.
Independent resolution/authorization span summaries, pool pressure and per 1,000-binding
memory are unsupported here; raw SDK observations remain available for later analysis.

This is one run with `releaseGate:false` and `sufficientlyRepeated:false`. It does
not close R9 release/performance gates. REST without routing, 1/100/10,000-binding
scaling, larger capability catalogs, approved upstream baselines, independent cold
startup/invalid-registry timing, rollout revisions and higher-concurrency fairness
remain required separate work. Five full repeated campaigns and the one-hour soak
remain separately deferred by the owner. Preliminary 0.5 ms/relative overhead targets
are uncalibrated; no variance, confidence interval, budget or production guarantee
is inferred from this foundation or a short smoke result.

## Report qualification

New sustained-routing, REST-reference and routing-scale artifacts keep run
qualification separate from numeric collection. `--verify` and `--smoke` emit
`classification: "FUNCTIONAL_PROBE"`, `measured: false` and `releaseGate: false`.
Only explicitly declared `--measure` uses `CONTROLLED_MEASUREMENT` and
`measured: true`; calibration, repeats, capacity and release acceptance remain
unestablished. No workload or quality gate changes with this qualification.

`timed` records actual scoped observations. Verify child traffic phases retain
zero samples and null resources, so those profiles are untimed. Their aggregate
can still be timed because the existing parent observer captures real campaign
CPU, memory and elapsed time; this whole-parent scope is not a child traffic
measurement. Smoke phases retain their original numeric rows/resources and
report `timed: true`. Raw metadata headers describe the declaration before a
phase runs and start untimed; phase summaries carry the completed observations.
The presence of resource fields never qualifies a measurement or a release.
Existing historical artifacts remain byte-for-byte unchanged.
