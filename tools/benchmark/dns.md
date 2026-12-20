# Controlled DNS comparison

Build the workspace before using the DNS tool. It reuses the example's actual
nonforwarding loopback authority and `dns-packet` codec. No daemon installation,
operating-system DNS change or external DNS query is required.

```sh
pnpm --filter @arkenivajs/benchmark-foundation dns --verify /private/new-dns-verification
```

The output directory must be new, absolute and outside the checkout, with an
existing parent. Four isolated profiles compare native `node:dns/promises` with
the public service, standard telemetry and detailed telemetry. Verification
checks A, AAAA, CNAME, MX, NS, PTR, SOA, SRV, TXT, CAA and NAPTR results, native OS
lookup of a loopback name, the literal address fast path, reverse lookup and
configured safe resolver names. The host must resolve `localhost` locally to
`127.0.0.1` for IPv4. TTLs and TXT segment boundaries are retained.
DNS answers remain untrusted data and
they provide no authorization or SSRF guarantee.

`--verify` reports `measured:false`. `--smoke` instead performs 20 warmup calls and
at least 100 samples per operation, awaiting every response with concurrency one.
Network queries use a fresh deterministic name sequence in every profile to
reduce cache effects. Reverse samples use reserved documentation addresses only
as DNS data. The OS lookup measures local name service only. Startup and
shutdown are outside timing.

Reports contain process-aggregate CPU/memory/event-loop/GC observations and
latency quantiles. The instrumented workers allow only the fixed resolver labels
`lab` and `os`. Each must register the count, duration and record series for all
11 query types, reverse lookup and OS lookup, plus the shared in-flight gauge.
Missing series or an extra drop counter reject the comparison even if the SDK
reports no exporter failures. Earlier reports with only five series lack
coverage of the configured resolver and cannot establish telemetry overhead.
Exports are also checked for query and server input leakage.
`protocol-observation.json` separately counts actual
received packets and confirms that no query was forwarded. Each child also
checks its global Node resolver settings before completion and exit.

These short runs always set `releaseGate:false`. They are controlled protocol
and measurement-tool checks, not Internet DNS performance, confidence intervals,
production overhead budgets, DNSSEC, repeated campaigns or soak acceptance.

## Explicit checked DNS windows

```sh
node tools/benchmark/dns.mjs --sustained-smoke --operation resolveA --rate 5 --batch 1 --output /private/dns-window-smoke
node tools/benchmark/dns.mjs --sustained-measure --operation resolveA --rate 5 --batch 1 --output /private/dns-window-duration
```

Choose one of the fifteen operations. Rates range from 1 to 20
offers/second and the batch must contain exactly one call. The short mode
uses one-second warmup and two-second steady phases; the duration mode
requires 60 and 180 seconds respectively for each of four profiles.
Every actual returned record must match the fixed authority corpus,
including TTLs, TXT segmentation and shaped record fields. Result checks
remain outside the single-call batch timer and inside end-to-end admission
and process resource observations. No response values enter observations.

The coordinator captures the actual authority packet count before the final
comparison report is accepted. The separate protocol checkpoint remains
`UNVERIFIED`, including when its counter check fails. A selected `resolve*`
operation uses a fresh name per call, so its exact expected authority count
is 48 preflight packets plus the completed warmup and steady calls across
all four profiles. Unexpected packets, missed offers, invalid records,
export failures and resolver-global changes reject the run.

Separate `coordinatorResource` observations include the coordinator-hosted DNS
authority and collector as one process aggregate. They do not isolate authority
CPU from other coordinator work, measure kernel/network byte overhead or add
external server resources. The benchmark README defines the bounded memory,
CPU, event-loop and GC lifecycle window; worker measurements keep their scope.

`lookupHost` exercises `getaddrinfo` with the fixed loopback name.
`lookupOs` retains the literal address fast path for comparison.
Both operations and `resolverNames` must leave the fixture at exactly 48
preflight packets. Reverse names cycle through reserved addresses and can
exercise native caching, so reverse packet counts remain observed rather than
equated to the number of method calls. The authority's CPU, memory and
kernel/network byte overhead are excluded from worker resource observations.
Reports distinguish batch latency from calibrated individual-call tails.
Duration reports declare `CONTROLLED_MEASUREMENT`; neither mode establishes
capacity, calibrated overhead or release acceptance. Five repetitions and
the hour soak never start implicitly.
