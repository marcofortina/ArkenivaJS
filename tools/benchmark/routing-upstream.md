<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it> -->

# Fixed approved HTTPS tenant-routing comparison

This private development harness implements scenario 4 of
`07-quality-ci/15-r9-tenant-routing-performance.md`. It compares an existing
public proxy route with the public tenant dispatcher against one real,
explicitly allowlisted HTTPS target. It does not change framework contracts.

Run from the repository root, using an absolute, fresh report directory outside
the repository:

```sh
node tools/benchmark/routing-upstream.mjs --verify --output /private/new-report
ARKENIVA_ROUTING_BENCHMARK_DISPOSABLE=1 node tools/benchmark/routing-upstream.mjs --smoke --output /private/new-smoke
```

`--verify` performs functional controls without traffic-window samples or
traffic-window resources. `--smoke` adds a one-second warmup and two-second
steady window at two offered operations per second, concurrency one. Each of
the five profiles receives two warmup and four steady offers. A successful
smoke therefore retains 20 steady samples and 10 warmup samples. Raw records
contain numeric tenant indices, not row identifiers or credentials.
Both commands are classified `FUNCTIONAL_PROBE` with `measured:false` and
`releaseGate:false`; only the smoke has `timed:true`. Actual observed numeric
latencies/resources are retained without qualifying them as release evidence.

The separately declared `--measure --rate N --concurrency N` plan supports
60-second warmup and 180-second steady windows, common rate 1–50 and
concurrency 1–4. The chosen rate never decreases to accommodate a slower
profile. Any scheduling loss, saturation, operation error, SDK/exporter loss
or incomplete physical retirement fails acceptance. Supporting these windows
does not mean they have been executed. Five full repetitions, the one-hour
soak, controlled-runner calibration and a statistically supported overhead
report remain separate gates.

## Profiles and trusted work

All profiles use the same HTTPS ingress, query contract, independently signed
RS256 identities, two allowed tenants and two owned rows. Common application
admission calls the actual public AuthService for signature, scope and tenant
verification and checks the row owner before transport work. Every normal
GET uses the same fixed `/api/calculate` operation, amount `7` and a tenant's
own row; the partner receives the same `/partner` path and two query fields.
No request body is sent. Responses are the same 25-byte JSON entities.

- `BASELINE`: stock `@fastify/http-proxy`, with public API/security application
  scaffolding and the common ownership hook. This is not standalone Fastify.
- `PROXY`: the existing public `proxyPlugin`, with a fixed private-allowlisted
  destination and explicit upstream CA.
- `FRAMEWORK`: public `tenantRoutingPlugin`, with no telemetry or usage exporter.
- `STANDARD`: dispatcher plus actual OTLP SDK, sampling ratio `0.1`, and public
  JSONL technical usage.
- `DETAILED`: the same instrumentation with sampling ratio `1`.

The registry is an immutable, checksummed, in-memory startup snapshot: one
operation, one HTTP implementation, two bindings and two tenants. Its exact
JSON size/revision/generation are retained. This is not a SQL provider,
large-registry lookup, startup, discovery or rolling-deployment benchmark.

The upstream independently validates a separately signed, fixed service JWT,
its issuer, audience and `partner:read` scope. It rejects client Authorization,
cookie, proxy authorization and tenant/implementation spoofing headers. The
routing provider additionally checks the public credential request and
returns matching audience/scopes/expiry. No inbound request can choose the
origin, service credential, transformer, redirect or fallback.

The proxy's public secret resolver has no tenant parameter and does not itself
validate JWT audience/expiry. Its fixed service credential comes from this
trusted fixture. Both public forwarding paths repeat their own authentication
after common application admission. Native and public proxy paths do not
implement registry semantics or dispatcher response-schema validation.
These differences prevent a complete policy-equivalence or framework-overhead
claim. Native proxy timeout currently maps to its managed generic 500; public
proxy uses 504. Public proxy response overflow uses 413; dispatcher uses 502;
only the owned native client enforces the reference response bound. Redirects
are returned by references but rejected by the dispatcher, and are never
followed. The harness preserves these observed differences.

## Functional controls and exact counts

Before load, each profile executes two successful owner requests; invalid
signature, insufficient scope, unapproved tenant, foreign owned row,
oversized URI and request-selected origin are denied without upstream handler
entry. Untrusted-CA and wrong-hostname clients are independently rejected.
Redirect, oversized response, actual upstream deadline, explicit client
cancellation and healthy recovery are then checked.

Each profile therefore makes seven actual upstream calls, five completed
responses and two aborted upstream exchanges. The target observes the exact
fixed path, zero request-entity bytes, successful per-row counters, bounded
active handlers and no foreign identity headers. A smoke adds six successful
upstream calls per profile, reaching 13 calls and per-row counters `[9,4]`.
Every client result resolves only after its actual socket close event. Gateway
and target socket sets must both physically retire on application cleanup.

The source fixture uses local test-only issuer HTTP/JWKS and runtime-generated
private TLS files. It does not authenticate against a live identity provider
or partner. Trust is explicit for both actual HTTPS hops; no global CA or
resolver settings are changed. Disposable listeners bind only loopback.

## Evidence, resources and limitations

Reports are exclusive private files under an owned 0700 directory. Each
profile has input, verification, warmup, steady, export and final worker
checkpoints. Warmup/steady numeric JSONL records are outside IPC and close
before strict gates. Already completed records and frozen phase resources
survive later SDK rejection. The parent stores each profile as UNVERIFIED
before aggregate checks; previous profiles remain available if a later one
fails. The final aggregate is written only after fixture cleanup and source
continuity checks.

Metadata binds actual Git identity/dirty state, benchmark/helper source hashes,
compiled JavaScript/JSON inputs of the relevant nine framework packages,
actual stock dependency versions, Node/OpenSSL, hardware, start time,
load profile, mode, iteration count and sample count. Stock OTLP bodies and
public technical usage retain their schemas; profile checkpoints supply their
source-bound metadata sidecars. Input tokens, keys, row identifiers, service
origins and certificate paths are absent from public report content. Verified
tenant references may occur only in schema-permitted traces/technical usage,
never metric label keys or values.

The usage reader streams all contiguous owned default rotations `.1` through
`.5`, oldest first, plus the active file. It validates private regular-file
ownership, no-follow opens, bigint identities/nanosecond stability, strict UTF-8,
64-KiB lines, 40,000 events and 64-MiB total. Every logical child has one actual
HTTP parent with the same request and tenant. Downstream entity bytes belong
to `http.request`; physical upstream response bytes belong to `orders.partner`.
The harness never adds these two hop measurements as unique application bytes.
Queue depth, dropped events and failed exports must be zero. A focused test
forces actual public JSONL rotation at 64 KiB while retaining all 120 events.

Traffic resources describe one co-located child process: gateway, HTTPS
partner, signed-token verification, owned clients, scheduler and raw recording.
CPU/RSS/heap/ELU/window end freeze before asynchronous GC-delivery drain.
Shared module preload contributes to RSS. A separate Python-supervised process
lifecycle resource record includes startup/verification/cleanup and cannot be
added to the overlapping traffic resources. Parent issuer/collector resources
and independent external-server resources are excluded. These scopes cannot
attribute CPU to a tenant or isolate the partner's CPU overhead.

Real target active-handler/socket counts are retained. Internal connection-pool
queue pressure, independent lookup/auth/span breakdown, memory per 1,000
bindings, statistical variability and calibrated overhead remain null.
Nested spans are not summed as end-to-end latency. Entity-byte counters exclude
HTTP headers, TLS framing and wire retransmission. No monetary cost, pool
saturation, production upstream deployment or release-gate claim is made.

Focused tests:

```sh
node --test --test-concurrency=1 tools/benchmark/test/routing-upstream*.mjs
```
