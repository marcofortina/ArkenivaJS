<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it> -->

# Authenticated metadata lookup comparison

The lookup fixture compares the public tenant routing `api.resolve` method with
a stock Map over the same valid 1, 100 or 10,000-binding registry. Both functions
share one actual application and authentication authority. Real signed bearer
tokens are verified before obtaining the authority's tenant contexts; every
lookup revalidates their provenance and current membership. Constructed objects,
clones, executable properties and proxies cannot supply a trusted context.

Both return fresh immutable resolution metadata for a bound operation and null
for a missing operation or unbound authenticated tenant. Neither lookup executes
a handler, transformer or upstream, performs provider I/O, or authorizes a
business action. The application must still authorize an action before dispatch;
metadata resolution does not grant its required scopes or MFA assurance.

Run the finite conformance tests from the workspace root with built dependencies:

```sh
pnpm --filter @arkenivajs/benchmark-foundation test:integration:routing-lookup
```

These tests cover first/last bindings, missing operations, invalid signed tokens,
forged contexts, live membership revocation and closed application refusal. Each
fixture starts an owned HTTPS application and local issuer and retires their
listeners and temporary TLS material. Handler effects must remain zero and the
startup provider must load exactly once.

## Bounded lookup sampling

From `tools/benchmark`, with compiled dependencies and a fresh absolute output
directory beneath an existing private parent, run:

```sh
ARKENIVA_ROUTING_BENCHMARK_DISPOSABLE=1 node routing-lookup.mjs \
  --sample --output /private/results/routing-lookup
```

The driver starts one supervised physical Node process per registry size. Within
each process, native and public lookups share the same application, authority and
heap. Mode order follows the retained fixed seed. For each mode, successful and
missing lookups run separately with 100 warmup batches and 1,000 sampled batches;
each batch alternates first/last authenticated actors for 256 synchronous
lookups. Four untimed control lookups per registry first compare complete native
and public resolution metadata. One full run retains 12,000 actual Tinybench batch latency samples for
3,072,000 sampled lookups, plus 307,200 warmup lookups. Every returned value feeds
an exact result-match count, including every resolution field and immutability.
Missing samples, unexpected callback probes and
incorrect results fail the run. The provider must still load once, with no
business callback effects.

Samples and p50/p95/p99/max are **milliseconds per 256-lookup batch**, including
the common loop and result checks. They are not individual lookup percentiles;
dividing a batch percentile does not produce an individual percentile. Tinybench
task throughput is batches/second, not HTTP RPS or whole-application capacity.
No provisional 0.5 ms lookup budget or calibrated overhead verdict is inferred.

For direct individual observations, select the separate explicit mode:

```sh
ARKENIVA_ROUTING_BENCHMARK_DISPOSABLE=1 node routing-lookup.mjs \
  --sample-individual --output /private/results/routing-individual-lookups
```

This mode performs exactly one lookup per Tinybench callback, alternating the
two authenticated actors across callbacks. It retains 1,000 measured and 100
warmup observations for each hit/miss and native/public pair at each registry
size: 12,000 measured lookups and 1,200 warmup lookups, plus the same 12 untimed
controls. The exact callback, lookup and complete-result counts must agree.
`rawLatencyMsPerLookup` contains the individual numeric observations;
`rawLatencyMsPerBatch` is null. Their quantiles have unit
`milliseconds-per-lookup` and are computed directly from those observations.
The default `--sample` retains its 256-lookup batches and never exposes inferred
individual percentiles. Neither mode rescales a batch percentile.

An individual observation still includes common actor selection, loop and
complete-result checks. Tinybench timer and harness overhead, shared application
state and runner noise remain uncalibrated. These are observed callback costs,
not an isolated dispatcher surcharge or an accepted 0.5 ms budget. Individual
and batch modes retain separate raw fields and explicit observation units.

Each child resource window includes warmup, sampling and Tinybench overhead,
excluding application setup, token verification and cleanup. Sampled RSS/heap,
CPU, event-loop and delivered GC observations retain their actual window. The
supervisor separately covers the complete physical process lifetime and verifies
retirement; overlapping scopes are not additive. Parent issuer, TLS creation,
controller supervision and artifact writes are outside the child lookup window.

Startup validation, JWT verification, HTTP/TLS, action authorization and ordinary
SDK costs are not sampled. Both lookup profiles have SDK instrumentation off.
Sharing the application and both indexes makes their RSS unsuitable as an
incremental dispatcher or per-1,000-binding memory result. Mode order, shared
caches, GC and uncalibrated runner noise remain relevant. The retained hardware
and source/dependency metadata require external quota/affinity evidence before
any controlled-runner performance claim.

Output is exclusive 0700 with bounded exclusive 0600 JSON artifacts. Per-registry
raw observations are saved as unverified before acceptance checks. Failures
retain completed/partial observations and a `PARTIAL_UNVERIFIED` summary, with no
successful final report or automatic retry. Owned application/issuer listeners
and temporary trust material are retired on success and failure. No token, key,
owner row, tenant context or registry implementation identifier enters output.

This is one finite microbenchmark, with no sustained window, repeated variance,
production SDK comparison, five full repetitions or one-hour soak. The
owner-deferred campaigns remain separate and `releaseGate` stays false.
