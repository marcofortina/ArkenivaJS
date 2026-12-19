<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it> -->

# HTTP security header comparison

After building the workspace, select a fresh absolute directory outside it:

```sh
pnpm --filter @arkenivajs/benchmark-foundation http-security --verify /private/header-verification
```

Four fresh sequential processes compare native Fastify/Helmet, the public API and
security-http plugins without telemetry, and actual standard/detailed SDK profiles.
Each binds an owned loopback listener atomically on port zero. Actual HTTP 200,
404 and 500 replies must retain the same explicit CSP, HSTS, nosniff and referrer
policy. The success response must preserve its bounded private body. SDK exports
and reports must exclude that body value. Responses are fully consumed.

The native baseline uses Helmet in the same response middleware phase. Additional
framework work includes routing/response validation, request context, lifecycle
and logging. The comparison includes those costs and does not attribute the whole
difference to Helmet or security middleware alone.

`--verify` records functional evidence without latency or resource samples.
`--smoke` exercises 20 warmup iterations and at least 100 completed sequential
success requests per profile. Measurements include the local client and server
in the same child process. Sampled RSS/heap can miss short peaks. Both modes retain
`releaseGate: false`; neither establishes a dedicated-runner performance budget,
five repeated trials or a one-hour soak.

Timed smoke and checked windows also retain a separate `coordinatorResource`
for every profile. This aggregate process window includes the loopback telemetry
collector and worker lifecycle coordination, ending after physical retirement.
It excludes workers, Python and external processes. The header client and server
remain inside the worker resource scope. Coordinator CPU, 50 ms sampled RSS/heap,
event-loop utilization/delay and GC must not be assigned to individual requests
or tenants, combined with worker RSS, or equated with the operation interval.
Short memory peaks may be missed. `--verify` retains its original report shape
without coordinator observations.

`ARKENIVA_HTTP_SECURITY_SMOKE_TEST_DIRECTORY` may select a fresh private absolute
external directory to retain the actual smoke and verification reports. Failed
assertions still fail the test and cannot create verified results.

CSRF is explicitly disabled for this public response workload. Test-only storage
and authorization dependencies throw on every operation; an ephemeral random HMAC
key serves only the adapter initialization and is erased after framework shutdown.
These dependencies cannot prove durable CSRF behavior or production compatibility.
CSRF rejection/verification latency with real sessions and shared storage, TLS,
concurrency and distributed policy are separate scenarios.

## Checked header offer windows

The disposable runner accepts `--sustained-smoke` and `--sustained-measure`,
with `--operation headers`, a canonical integer `--rate`, `--batch 1` and a fresh
absolute external `--output` directory. Set
`ARKENIVA_HTTP_SECURITY_BENCHMARK_DISPOSABLE=1` before starting. The functional
probe uses one warmup second and two steady seconds; a controlled window uses
60 warmup seconds and 180 steady seconds per profile.

Every offer consumes a real loopback HTTP response, verifies the complete CSP,
HSTS, nosniff and referrer policy, rejects unexpected report-only CSP, validates
the exact JSON body and awaits physical client socket closure. Actual success
and failure route handlers maintain independent finite counters; completion
reconciles these with every callback, outer validation and the existing
success/404/500 preflight. The unmatched 404 has no registered route handler and
is verified by its actual response. It is not fabricated as a handler count.

Checked callbacks are capped at 4800 per profile and keep no response-body or
receipt list. Excess actual route requests remain explicit failures. Existing
legacy smoke behavior remains separate. The short five-offer-per-second probe
checks 60 measured/warmup responses plus twelve preflight responses across four
profiles, including intentional 404 and 500 controls. Each profile retires its
local client/server process tree; source counters are released on success and
failure. STANDARD and DETAILED use trace sampling ratios 0.1 and 1.

This remains a header-only HTTP comparison. CSRF stays disabled and its test
providers reject storage and authorization operations. HSTS header presence is
verified without claiming a TLS handshake. Native Helmet omits complete runtime
routing, lifecycle and context policy. Supervised lifecycle resources include
the local HTTP client and server, while parent collector resources remain
excluded. No CSRF, production TLS, distributed-policy, calibrated overhead,
repeated-trial or soak acceptance is inferred.
