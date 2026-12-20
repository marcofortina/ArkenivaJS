# GraphQL secure HTTP/2 and HTTP/1.1 fallback

`graphql-h2.mjs` compares a protected scalar GraphQL operation over stock Node
HTTP/2 framing or explicitly forced HTTP/1.1 fallback. Every profile starts a
TLS 1.3 listener with HTTP/2 and `allowHTTP1` enabled. Verification exercises both
protocols against that exact listener and certificate before selected traffic.
Existing GraphQL drivers and evidence remain separate.

```sh
node tools/benchmark/graphql-h2.mjs --verify --transport http2 \
  --output /private/graphql-h2-verified

ARKENIVA_GRAPHQL_H2_DISPOSABLE=1 node tools/benchmark/graphql-h2.mjs \
  --smoke --transport http1-fallback --rate 2 --concurrency 1 \
  --output /private/graphql-fallback-smoke
```

The new absolute output directory must be outside the repository. Directory mode
is 0700; artifacts are 0600. No database or broker is used. Signing/TLS keys and
tokens stay in owned fixtures and private worker initialization; no global trust
store or TLS bypass is used.

## Application and profiles

Two tenants use real signed tokens. Native execution uses Fastify/Mercurius/jose;
framework execution uses public API, AuthService and GraphQL plugins. Issuer,
audience, algorithm, signature, scope and authenticated-tenant checks remain
enabled, as do body, schema, depth and result bounds. Framework complexity and
field authorization remain enabled. Invalid/foreign/unscoped tokens, forbidden
fields and deep/oversized documents must fail before application callbacks. An
empty native parser-error context grants no resolver authority.

| Profile   | Actual execution                                                      |
| --------- | --------------------------------------------------------------------- |
| BASELINE  | Direct protected upstream scalar application                          |
| FRAMEWORK | Public capabilities; telemetry/metering disabled                      |
| STANDARD  | Public capabilities, telemetry sampling 0.1, complete technical usage |
| DETAILED  | Public capabilities, telemetry sampling 1, complete technical usage   |

All children import the shared workload and framework modules. BASELINE performs
native operations; its module-memory footprint is not bare upstream-only. Native
policy does not reproduce every framework provenance, weighted-complexity,
lifecycle or audit policy. No framework-overhead verdict follows from it.

## Protocol and physical ownership

H2 uses stock TLS and `http2.connect`; fallback uses stock `https.request` with
ALPN restricted to `http/1.1`. Actual TLS authorization, TLS 1.3, cipher, ALPN and
nonresumption are checked. H2 responses use native ClientHttp2Stream framing and
negotiated H2 sessions; fallback exposes native response `httpVersion`. Independent
server observations confirm the corresponding parsed HTTP version.

Every operation opens a fresh connection. H2 waits for stream, session and TLS
socket closure; fallback waits for request and socket closure. Wrong-hostname and
untrusted-CA controls must reject before callbacks, followed by healthy recovery
on that listener. A real-stream cancellation test checks physical retirement.
These operations include handshake cost, not persistent multiplexing capacity.

Stock Fastify may emit Node's static UnsupportedWarning when its oversized-body
error attempts a forbidden H2 `Connection` header. Node drops the header; actual
413/no-effects/recovery assertions remain strict. Direct fixture-test logs retain
the warning; no suppression flag is applied. The existing supervisor intentionally
does not relay arbitrary worker stderr into reports.

## Load, raw data and quality

`--verify` runs real controls with traffic resources `null`. `--smoke` uses one
warmup second and two steady seconds per profile. `--measure` selects 60/180
seconds and requires explicit common rate/concurrency. Open-loop limits are 1–50
offers/second and 1–16 concurrent operations. Late offers, saturation, unexpected
errors, active owners, exporter failures and drops fail the profile. Rates and
concurrency never adapt to results; there is no queued retry.

`latency.jsonl` streams logical operation samples. Joined `wire.jsonl` records
retain connect-plus-TLS, post-handshake and total wire times, actual cipher,
protocol and closure flags. Connect-plus-TLS includes TCP establishment;
post-handshake includes HTTP framing, auth, GraphQL, client parsing and retirement.
Neither component is framework-only processing or CPU time. The controller checks
exact bytes, hashes, counts, safe schemas and sample-index/tenant-slot joins.

Defaults are 200,000 operations/window and 16 MiB per raw file. Explicit bounded
`--max-observations` and `--max-raw-bytes` use the shared policy; both files have
independent byte caps. Exhaustion fails without truncation or raw IPC transfer.
Private UNVERIFIED checkpoints and partial files remain on failure. A final
report exists only when all four profiles pass.

Real OTLP JSON receives sensitive-value and metric-label checks. GraphQL usage
children must correlate with HTTP parents without duplicate byte counters.
Usage capture reads every contiguous owned stock rotation, oldest first and then
the active file, with strict descriptor identity/stability, private permissions,
complete UTF-8 lines, independently unique event/operation IDs and parentage.
Missing, linked, truncated or oversized members fail. A bounded
64 MiB/100,000-row capture must equal every
acknowledged exported row, so retention loss cannot silently pass. Normal exporter
defaults remain 10 MiB and five retained rotations; a focused test uses its public
64 KiB minimum and sufficient retention to exercise actual rotation.

Every raw latency, wire, OTLP and stock usage member receives a source-bound
`artifact-*.metadata.json` sidecar without modifying its original schema. Sidecars
include the canonical scenario/Git/Node/hardware/load/mode/time, samples,
iterations, percentiles, throughput/error rate, CPU/RSS, queue drops, coverage and
environment versions. Traffic statistics refer to the profile's steady window;
SDK/usage artifacts also cover controls, warmup and flush, never per-usage-row
latency/CPU. Unsupported or unmeasured values are `null`, including verify resource
statistics. Profile checkpoints retain the same explicit fields on failure. The
multi-profile index leaves incomparable aggregate statistics unsupported.

Detailed traces must be real exports; no extra spans are invented. Worker CPU/RSS
include client/server, physical retirement and raw recording before the window
freezes. Bounded GC delivery, final raw queue flush/hash and SDK export are outside
that window. Parent issuer/collector and supervisor are excluded; resources are
not per-tenant CPU/RAM. The reused parent collector helper loads ordinary unused
PostgreSQL helper modules but opens no database connection.

Separately selected protocol runs need matched load/infrastructure for descriptive
comparison. Implementing 60/180-second code proves no sustained acceptance,
calibrated transport/framework overhead, repetitions, confidence interval or
one-hour soak. WSS/shared-NATS, persistent multiplexing and high-concurrency
capacity remain separate. Every artifact retains `releaseGate:false`.
