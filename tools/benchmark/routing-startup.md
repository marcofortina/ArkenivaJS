<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it> -->

# Independent tenant-routing application startup

This functional startup probe creates a **new physical Node process per case**.
It covers valid 1, 100 and 10,000-binding registries in native Fastify and ordinary
ArkenivaJS public API/AuthService/tenant-routing configurations, plus three
framework-only invalid 100-binding snapshots. All cases use the existing scale
corpus and real local TLS, signed issuer, schemas, tenant membership and owner
row calculation. Each valid child must serve one actually authorized HTTPS POST,
with an independently observed application callback and expected result.

```sh
ARKENIVA_ROUTING_BENCHMARK_DISPOSABLE=1 node routing-startup.mjs \
  --verify --output /private/results/routing-startup
```

Run from `tools/benchmark` with installed dependencies and compiled public
packages. The output must be a fresh absolute directory outside the repository,
beneath an existing parent. No arbitrary registry input or size is accepted.
One run has nine startup observations, six authorized-response observations and
one functional repetition per case. Each supervised child has a 60-second bound;
the complete nine-case dispatch has a shared 120-second cancellation deadline.
There is no automatic retry, variance calculation or calibrated timing threshold.
SDK instrumentation is off in these startup configurations. Existing four-profile
sustained/REST/scale drivers and their defaults remain unchanged.

## Timing boundaries

Every child imports its application dependencies from a fresh Node module cache.
The raw observation separates:

- Application/helper dependency import completion.
- Exact registry and application-owner dataset construction, including checksum.
- Application configuration/preparation before calling its start method.
- Public `application.start()` invocation through its READY resolution, or native
  Fastify `listen()` invocation through its returned bound address.
- First authorized HTTPS request through the complete response body and JSON
  decoding, and the interval from start invocation through that response.
- Expected invalid startup invocation through rejection, with no ready or first
  response latency reported for a rejected snapshot.

The worker also records elapsed time at module entry and its own complete run
through cleanup. Module entry occurs after interpreter/bootstrap and builtin
imports; it is not an independent process-creation timestamp. The parent's
supervisor-call interval additionally includes Python/bridge setup, interpreter
launch, IPC and physical process retirement. Those intervals overlap and must
not be added together. Parent authority/TLS creation and token issuance happen
before child startup and are not included in its phases.

A new process is not a cold kernel/page-cache, container image pull, DNS,
Kubernetes scheduling or production-pod startup. OS caches are neither cleared
nor claimed cold. Framework and native readiness boundaries are named separately;
these numbers cannot be presented as an isolated, policy-equivalent dispatcher
startup surcharge. A one-off functional latency is not a p95 or a variance result.

## Fail-closed observations

The invalid cases are an incorrect checksum, a duplicate binding and an unknown
implementation reference. The latter two receive a correctly recomputed checksum,
so their rejection cannot pass simply because a checksum was left stale. The
public plugin performs validation. The fixture builder does not reproduce a
private framework registry validator. Native cases use trusted valid fixtures
only and do not emulate an invalid-registry policy.

A failed framework startup must expose an actual routing-registry error cause,
load its provider exactly once, roll back to CLOSED, execute no handler and make
zero listener attempts. The child observes Node's standard `net.Server.listen`
invocations and listening/close events, preserving the original method's
arguments, `this`, return and failure behavior. Every valid case must observe
exactly one real listening event and physical close; these are active controls
for the zero-listener invalid assertions. Remaining observed listening servers
must be zero after cleanup. Listener observations and route-compilation
observations have separate scopes.

The duplicate case has 101 raw binding rows but 100 distinct binding keys; that
actual metadata is retained rather than labeling the corrupt snapshot as 100
valid rows. Valid cases have exactly the requested unique keys and tenants.
Registry JSON bytes, operation/implementation counts, distinct tenants, binding
keys, revision and activation generation are measured from the actual dataset.
One catalog operation is **not one observed compiled route**. The worker now
counts actual synchronous per-method compiler entries in the pinned
`find-my-way` 9.10.0 dependency used by Fastify. It records attempted, successfully
compiled and rejected calls across every router in the otherwise server-free
child, including generated framework routes. These are endpoint installation
calls, not internal tree-node counts or registry validator phases. The three
rejected snapshots are startup cases; they do not imply three rejected compiler
calls when validation stopped earlier.

The observer delegates the existing upstream `_on` method without inspecting or
retaining its arguments. It preserves the receiver, return and thrown value,
requires the reviewed dependency version and method descriptor, and restores
the complete original descriptor after application cleanup. Missing or changed
observation ownership fails the probe rather than reporting an assumed zero.
Valid startup cases are positive controls for the counter and must compile at
least one route. The first request must not change its startup counts. Within
each native/framework mode, valid 1/100/10,000-binding cases must retain the
same actual compiler count for their one-operation catalog. Historical receipts
without the observer retain their original null values and are not backfilled.

The framework provider count is its actual `loadSnapshot` callback. The native
reference builds one binding-index Map from owned valid data; its application
owner table is separate. Native first-response work verifies real JOSE signatures,
issuer/audience/expiry, scope, membership, binding and owner row. Framework
provenance, hostile snapshot validation, lifecycle/admission policy and additional
public plugin routes have no policy-equivalent native implementation here.

## Resource, privacy and evidence scope

The child uses the existing resource/GC observer from dataset construction through
application cleanup, excluding dependency import and interpreter launch. CPU and
window end are frozen before pending in-window GC delivery is drained. Its
sampled heap/RSS peaks belong to that entire window, not an individual startup
phase. The supervisor separately records the whole physical process tree and
requires every owned process waited and retired. The parent's authority,
supervision, writes and cleanup are campaign-wide, nonadditive observations;
its own module imports and fixture issuance precede that window.

Source hashes, actual Git/dirty status, Node/dependency versions, hardware,
scenario, timestamp, mode, sample counts and named load profile are retained in
every case. Runner quotas, affinity/governor, virtualization and noise guarantees
require external evidence and remain unavailable rather than assumed. Peak memory
is not memory overhead per 1,000 bindings. Independent production cold starts,
percentile/variance budgets, complete resource parity and performance regression
or release acceptance remain unsupported.

The worker also retains actual `process.memoryUsage()` byte counters immediately
before dataset construction, after construction, after application configuration,
at READY, after the first authorized response and after physical application
cleanup. Rejected snapshots have no READY or first-response memory endpoint.
These are individual process observations without forced garbage collection;
they do not identify retained objects, a leak, or a phase-specific peak. The
post-cleanup endpoint still has the owned corpus and worker references in scope.
Endpoint observation occurs outside each named phase's timing endpoints, while
the complete child and supervisor windows include observation overhead.

`observedActivationMemory` compares only complete, accepted observations with
identical Node, Git/dirty status and source hashes. For each native/framework
mode separately, it subtracts after-dataset memory from READY memory, subtracts
the corresponding one-binding process's difference, and normalizes by the
additional binding count: `1000 * (larger activation - reference activation) /
(larger bindings - 1)`. It retains RSS, heap-used, heap-total, external and array
buffer differences separately. These overlapping counters must never be added.
This names an observed size-normalized application-activation footprint, including
configuration, indexes, validation, listeners and allocator/GC noise. Dataset and
application owner-table construction precede activation; both remain in scope.
Negative differences remain negative rather than being hidden or clamped.

The four comparisons contain one observation per size/mode, with no uncertainty
estimate, framework-minus-native overhead verdict or retained-heap attribution.
They neither establish linear memory scaling nor replace repeated/calibrated
memory budgets. Historical startup receipts without these endpoints retain
their original meaning and must not be retroactively populated from peak RSS.

The directory is exclusive 0700 and each bounded JSON artifact exclusive 0600.
Raw case observations include actual supervisor quality/retirement data, safe
error codes and handler/listener counts. Tokens, keys, trust-file paths, owner
rows and unsanitized error messages/stacks cannot enter the retained evidence or
log sink. Issuer/JWKS and application listeners and ephemeral trust material are
retired even when an assertion fails. Failures retain prior observations and a
PARTIAL_UNVERIFIED summary; no final report is written on failure. Only zero exit
plus source/cleanup/controller acceptance validates the functional probe.

One observation per case establishes executable behavior, not a repeated
performance result. Five full repetitions and an hour soak remain owner-deferred;
startup statistical variance, deployment rollouts and other performance gates
still need their own evidence. `releaseGate` remains false.

## CI verification

The mandatory checks workflow is configured to invoke
`pnpm --filter @arkenivajs/benchmark-foundation test:integration:routing-startup`
on each supported Node line after workspace verification. The test owns creation
of its fresh external evidence directory. Bounded JSON observations from both
successful and failed invocations are retained for 14 days under a Node-specific
artifact name. Each case retains the functional observation scope described above.
