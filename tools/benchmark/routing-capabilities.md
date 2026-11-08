<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it> -->

# Capability discovery comparison foundation

This finite functional corpus prepares the capability-count scenario required
by `07-quality-ci/15-r9-tenant-routing-performance.md`. These tests exercise
BASELINE and FRAMEWORK. The separate [fixed-offer driver](routing-capabilities-sustained.md)
provides the CLI, STANDARD/DETAILED profiles and declared long-duration selector.

Run the targeted integration file with a supported Node version and the
installed, compiled workspace:

```sh
node --test --test-concurrency=1 \
  tools/benchmark/test/routing-capabilities.integration.test.mjs
```

The test creates a real local issuer, signed RS256 credentials and an explicitly
trusted HTTPS listener for each native or public framework profile. The selected
tenant sees exactly 0, 10, 100 or 1000 distinct approved operations. A second
authenticated tenant sees one operation from the same registry. An authenticated
unbound identity and an identity without the required scopes see empty lists.
Missing, corrupted and foreign-tenant credentials are rejected. Client tenant
headers cannot select another tenant, and query-based pagination or tenant
selection is rejected. Successful responses require private, non-cacheable
headers and the exact public projection, revision and activation generation.

The additional 1001-entry control exceeds the unchanged default response limit.
Both profiles return an explicit 503 containing `EK_TCAP_LIMIT_EXCEEDED` and no
partial capabilities list. A 1000-entry response succeeds even though the
registry has 1001 total bindings, because the limit applies to each authorized
response. The original smaller-response request helper remains unchanged; this
scenario uses its own finite 256 KiB response bound for the larger lists.

Registry data contains one handler implementation, one bound operation for the
second tenant and the selected number of bindings for the first. The empty case
still has one catalog operation bound only to the second tenant. All operations
are fixed application order calculations. The framework really validates the
registry and registers their routes, but discovery executes no business handler.
The provider must load exactly once during framework startup and never during
the requests. The native reference has no provider.

The native path uses stock Fastify and JOSE to authenticate and filter trusted
owned fixture data. It implements only the discovery endpoint. It does not copy
the framework registry validator, register its operation routes, reproduce
provenance brands or emulate its admission, authorization-hook, cancellation,
audit or lifecycle policies. Consequently, resource or startup costs cannot be
described as equivalent, and a future descriptive latency comparison must retain
these differences. Shared fixture imports also prevent a claim that the native
process has an isolated upstream-only module footprint.

Each diagnostic is a single functional observation. It includes response bytes
and elapsed client-side time around the response and assertions; it is not a
retained latency corpus, percentile, throughput, capacity or overhead result.
No export, telemetry, resource, private-artifact, variance, calibrated budget or
release acceptance follows from these tests. The separate driver retains
source-bound traffic observations and ordinary SDK exports; its functional
verify/smoke probes do not establish sustained performance acceptance. Declared
long-duration measurements, calibrated budgets and release acceptance require
their own evidence. Five complete repetitions and the one-hour soak remain
owner-deferred.
