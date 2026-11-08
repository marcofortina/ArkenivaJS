<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it> -->

# Capability-count fixed-offer comparison

This driver reuses the original signed HTTPS capability corpus and its 256 KiB response client. The selected primary tenant sees exactly 0, 10, 100 or 1000 operations; another tenant sees one operation. A separate 1001-entry fixture must return explicit `503/EK_TCAP_LIMIT_EXCEEDED` with no truncated result. The unchanged default limit applies to each authorized response, not global tenant/binding counts. No business handler is invoked by discovery.

Run in an owned disposable environment with the already built installed workspace:

```sh
node tools/benchmark/routing-capabilities-sustained.mjs \
  --verify --visible 1000 --output /absolute/new/external-directory

ARKENIVA_ROUTING_BENCHMARK_DISPOSABLE=1 \
node tools/benchmark/routing-capabilities-sustained.mjs \
  --smoke --visible 10 --rate 2 --concurrency 1 \
  --output /absolute/new/external-smoke-directory
```

`--visible` is required and accepts only 0/10/100/1000. Verify has no timed traffic window and reports null traffic resources. Smoke explicitly offers one second warmup plus two seconds steady; both are `FUNCTIONAL_PROBE`, `measured:false`, `releaseGate:false`. A separately reviewed `--measure` selection requires explicit common `--rate` and `--concurrency` and supports the normative 60-second warmup/180-second steady windows. Rates are bounded at 50/s and concurrency at four. The configuration is never reduced or adapted to a slower profile; scheduling/saturation loss, errors, incomplete work or exhausted raw capacity fails. Implementing this selector does not claim a full measurement was executed.

Four profiles preserve the same signed identities, scopes, TLS, complete response checks and data: stock Fastify/JOSE discovery (`BASELINE`), public protected tenant router (`FRAMEWORK`), ordinary telemetry/metering (`STANDARD`, sampling ratio 0.1) and detailed configuration (`DETAILED`, ratio 1). The original BASELINE/FRAMEWORK factory calls remain valid; SDK modes require an explicit owned collector and workspace. No SDK queue/retention quota is silently increased. Trace sampling never removes required HTTP usage records. Traces are reported as actually exported; no fake discovery/lookup spans are added.

Before traffic, every profile exercises both tenants, empty/unscoped identities, invalid/missing/foreign authorization, forbidden query pagination/tenant selection, untrusted CA, wrong hostname and the explicit overflow endpoint. During traffic every offer targets the selected primary tenant and validates the entire ordered capabilities response, version and cache headers. Raw scheduling rows identify this actual primary tenant index, not the alternating test-only scheduler slot. Registry provider loads remain exactly one per protected application and zero for the native reference; no per-request registry SQL/file access or business-handler effects are invented.

The metered contract requires exactly one authenticated HTTP parent per request, including empty/filtered lists, authenticated invalid query and overflow. The main verification has six authenticated parents among nine HTTP requests, and the overflow fixture has one. Warmup/steady successes each add one main parent with exact observed response-body bytes. There are zero logical routing children because discovery selects no implementation. Missing parents, duplicated IDs, byte mismatch, extra child operations or exporter loss fail. The inherited zero-parent behavior was a real missing runtime observation, not an acceptable exporter mode; this driver requires the separately verified fixed runtime and must not report the old graph green.

Native server request/finish/status/socket counters are independent of client results. A missing native `Content-Length` remains an unavailable server entity-byte count; it is never guessed from framed TLS bytes. Actual client body bytes and metered body-byte ownership are reconciled separately. The SDK's HTTP duration histogram is reconciled against native HTTP finish counts across both applications, accounting for cumulative versus delta export temporality without counting a repeated cumulative flush twice. Stock JSONL usage rotations retain the default limits and are read contiguously oldest-to-active with bounded stable descriptors and original bytes. HTTP/usage schemas and response headers are unchanged.

Each phase writes bounded private raw observations and a canonical checkpoint before later loss/export/cleanup assertions. Previous profiles and completed phases remain unverified evidence on failure; primary and independent cleanup causes are retained. Source hashes include the actual compiled routing plugin/usage artifact as well as the driver and reused helpers, so a source-only fix is not mislabeled as the executed runtime. Raw and stock SDK/usage artifacts have source-bound canonical metadata sidecars. Credentials, raw tokens, TLS paths and fixture canaries cannot enter reports. The issuer, TLS material, collector, applications, sessions and physical sockets are retired through owned cleanup; new temporary test paths derive from `os.tmpdir()`.

Traffic resource windows include co-located client/server HTTPS, validation of full lists, scheduling, raw recording and physical request drain. Their CPU/memory endpoints precede the bounded GC delivery drain. SDK flush/setup/verification and the complete supervisor lifetime are separate; issuer/collector parent work is excluded. Independent lookup/auth CPU or spans, per-tenant resource attribution, memory per 1000 bindings and upstream pool pressure are explicitly unsupported/null. Native registers only discovery, whereas the protected application validates the registry and registers operation routes. Shared imports/preloads and these policy differences prevent a claim of bare-upstream module footprint or complete policy-equivalent overhead.

No calibrated budget, native-vs-wrapper variance, sustained capacity, five-repeat campaign or one-hour soak is established by the functional verify/smoke cases. The declared full selector and all release acceptance remain subject to actual controlled execution.
