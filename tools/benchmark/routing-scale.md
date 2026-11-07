<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it> -->

# Exact binding-size local routing comparison

This driver supplies the R9 local-handler fixtures with exactly **1, 100 or
10,000 bindings**. It uses the actual public tenant-routing plugin, API and
AuthService for FRAMEWORK/STANDARD/DETAILED, with a separate native Fastify
reference using an explicit stock `Map` of the owned fixture bindings. The native
reference does not copy the framework's registry validator or resolver.

Each registry contains one calculate operation, one handler implementation and
exactly the selected number of unique tenant-operation keys. The first binding
belongs to the existing signed north actor. For sizes above one, the last binding
belongs to the existing signed south actor; intermediate entries have genuine,
distinct approved tenant identities and owned application rows. The one-binding
case has only north: the south signed identity is authorized but unbound and must
be rejected. Its two alternating scheduler slots both use the sole bound actor,
without creating an extra binding or pretending two bound identities exist.

The first/last business operations directly reuse the original shared north/south
callbacks, JSON params/body/response schemas, row ownership, amount calculation,
verified HTTPS and signed JWT corpus. The generic application handler also owns
real intermediate rows; these are not placeholder duplicate binding keys. This
first/last traffic corpus does not claim to exercise every intermediate identity.
No registry query, discovery algorithm or database request is implemented in the
application callback. Framework registry validation/activation remain the public
plugin's responsibility.

## Commands and load

Run from `tools/benchmark` with the installed and compiled workspace. Use a fresh
absolute output directory outside the source tree, beneath an existing parent.

```sh
node routing-scale.mjs --verify --bindings 1 --output /private/results/scale1
ARKENIVA_ROUTING_BENCHMARK_DISPOSABLE=1 node routing-scale.mjs \
  --smoke --bindings 100 --output /private/results/scale100 --rate 2 --concurrency 1
ARKENIVA_ROUTING_BENCHMARK_DISPOSABLE=1 node routing-scale.mjs \
  --measure --bindings 10000 --output /private/results/scale10000 \
  --rate 5 --concurrency 1
```

Only the exact three sizes are accepted, before catalog allocation. No arbitrary
registry input is accepted. Scenario is fixed to `local-dispatch`. Verify runs
the signed positive/negative corpus without a measured traffic window. Smoke has
one second of warmup and two seconds steady. Measure supports 60 seconds warmup
and 180 seconds steady and requires an explicit common rate and concurrency.
Rate is bounded to 1–50 offers/s, concurrency to 1–4, with the existing operation's
capacity four. Every run uses the existing seed-137 four-profile order and a
separate supervised process for each profile. No automatic calibration, rate
reduction or retry occurs. Offers, completions, errors, late-scheduler drops,
busy-slot drops and pending work remain separate; acceptance requires zero loss.

Run each size with the same selected load, corpus and runner configuration before
comparing separately retained outputs. The driver does not concatenate unequal
loads into a capacity result or compute a regression from one short run. All
three sizes remain separate campaigns; the commands above demonstrate syntax,
not an assertion that their results are comparable or have been measured.

## Gates and observed metadata

The controller records actual JSON registry bytes, operation, implementation,
distinct tenant and binding counts, revision, activation generation and provider.
The native reference records one construction of its binding-index Map and zero
registry provider loads; the shared application owner table is a separate Map. Each framework profile must record exactly one startup provider
load and no additional load during verification or offered traffic. There is no
per-request SQL lookup. Provider counts are live callbacks, not inferred from a
configuration label.

Before timing, real HTTPS requests exercise valid signed first/last identities,
invalid/missing credentials, foreign and unbound tenant denials, insufficient
scope, invalid JSON values, cross-row isolation and ignored client tenant hints.
Wrong-name and untrusted TLS fail before application effects. The one-binding
case verifies the second signed actor is unbound. First/last discovery responses
contain exactly the one authorized capability, never a truncated global list;
unbound or unscoped identities receive none. A pagination query is rejected.
The ten-thousand-binding fixture therefore tests ten thousand distinct tenant
keys with one visible operation per bound tenant, not ten thousand visible
capabilities for one user. The larger visible-capability scenario remains separate.
Independent handler counters must exactly match completed first/last operations;
an intermediate or forbidden callback cannot be hidden in the aggregate.

STANDARD samples traces at 0.1 and DETAILED at 1, matching the current sustained
routing and additional REST reference profiles. Actual SDK metric/export quality
and usage checks remain active regardless of sampling. Private collector JSONL
retains actual exports and rejects tokens, key/certificate paths, owner rows and
inappropriate tenant metric labels. Intermediate tenant IDs and implementation
identifiers cannot become metric labels either. The selected implementation ID is
required by the routing contract in access-controlled technical traces; that
catalog identifier is not a credential and is allowed in private trace bodies. Usage retains actual HTTP-parent
and routing-child correlation, unique IDs, observed operation counts, no
repeated child byte accounting and zero queue/export losses. Raw usage is private;
technical tenant IDs in those events are not exported as metric labels.

Evidence directories are exclusive 0700 and files exclusive 0600. Raw phase rows
stay outside IPC and record source/Git/Node identities, versions, hardware,
scenario, size, mode, start time, offered load, samples and iteration count.
Per-phase hashes/bytes are verified by the parent. Failed observations remain
`UNVERIFIED`; only a zero-exit command with complete source/cleanup/controller
gates can provide accepted functional evidence. The final report is written only
after all four profiles, cleanup and source rechecks. Signing/trust fixtures and
owned physical child processes must retire on every path.

## Resource and acceptance limits

Traffic-window CPU, sampled peak RSS/heap, ELU, delay and GC include the
co-located HTTPS client/server, scheduling and raw recording/drain. The existing
GC helper freezes the resource window before draining in-window event delivery.
The supervisor separately records physical process-tree observations and
retirement. Parent authority, collector and bridge resources are campaign-wide,
not attributable or additive to one child profile. Setup includes the owned
registry, checksum, application owner table and native Map or public validation;
this is not an independent cold-start measurement.

Peak process memory is **not memory overhead per 1,000 bindings**. That value,
independent startup timing/variance, valid/rejected route compilation counts,
lookup/authorization/proxy span breakdown and external pool pressure remain
unsupported/null. Memory samples can miss short peaks; dedicated hardware,
affinity/governor, virtualization and host-noise evidence must come from the
external runner. No complete-resource or isolated framework-overhead claim is made.

The native control retains JWT signatures/scopes/membership, exact bindings,
JSON contracts, verified TLS, application row checks and bounded request bodies.
It omits framework provenance branding, hostile-registry validation,
operation-specific admission/deadline/lifecycle enforcement and framework SDK
usage. Those differences remain relevant even with identical valid work and load.
The additional REST reference is still a separate baseline; this driver does not
replace it or the original fixed catalog/capability/upstream drivers.

Focused tests establish functionality only. No full 60/180 measurement,
statistical variance, calibrated lookup target, capacity, performance regression
or release acceptance is claimed. Five full repetitions and a one-hour soak
remain owner-deferred; upstream, larger visible capabilities, independent cold
starts, rolling revisions and high-concurrency matrices remain separate required
work. `releaseGate` remains false.
