# Data validation comparison

This workload compares public validation methods with the pinned `validator`,
`ipaddr.js`, `uuid` and Ajv libraries plus Node URL parsing. The same fixed inert
corpus covers normalized email, an HTTPS URL with one approved hostname, IPv4,
IPv6, UUID version policy, JSON Schema success and expected rejections.

Build the workspace, then verify the workload without reporting timings:

```sh
pnpm --filter @arkenivajs/benchmark-foundation validation --verify /private/new-validation-verification
```

The absolute output directory must be new and outside the checkout, with an
existing parent. Four sequential isolated processes exercise the bare baseline,
framework, standard telemetry and detailed telemetry profiles. Verification
reports `measured:false`; fixture values never enter reports or labels.

Each profile also retains separate coordinator-process CPU, bounded memory,
event-loop and GC observations, including the owned collector. These lifecycle
observations follow the benchmark README's coordinator coverage; they do not
replace worker measurement windows or add per-call resource attribution.

The baseline applies the same fixed email/IP/host/version/schema decisions on
this corpus. It does not reproduce the framework's complete hostile-object,
descriptor, size, lifecycle or safe-error boundary. Those additional checks are
part of the framework work being compared. A native baseline is not a substitute
for the framework's security tests or a general-purpose validation service.

`--smoke` instead collects a short exploratory microcomparison: 1,000 warmup
iterations, at least 10,000 samples per operation, nanosecond latency quantiles,
operations per second and process-aggregate CPU/memory/event-loop/GC observations.
Expected invalid inputs are verified outcomes, not hidden workload failures.
The actual telemetry SDK is installed in diagnostic profiles without inventing
per-call spans for these pure helpers. Sampling and timer overhead apply.

Both modes set `releaseGate:false`. Neither establishes production overhead,
request CPU/RSS attribution, a confidence interval, repeated release campaigns or
soak acceptance. Retain complete comparative measurements separately when those
campaigns are authorized.

## Explicit checked batch windows

```sh
node tools/benchmark/validation.mjs --sustained-smoke --operation schema --rate 5 --batch 8 --output /private/validation-batches
```

Select any of the nine declared operations. The explicit driver follows
[the identifier batch rules](identifiers.md#explicit-sustained-operation-batches):
1 through 20 offered batches/second, 1 through 256 calls/batch and
concurrency one. Short windows use 1-second warmup and 2-second steady
phases; `--sustained-measure` uses 60 and 180 seconds respectively for
each of the four isolated profiles. Discarded offers and unexpected errors
fail qualification after private numeric checkpoints are retained.

Every measured predicate must return its exact expected boolean. Successful
schema validation must return `undefined`; expected schema rejection must
produce the existing recognized rejection outcome. These checks run outside
the inner batch timer and remain inside process resource observations.
Input values and error objects never enter observations. Batch percentiles
do not establish individual-call tail latency. STANDARD defaults to sampling
0.1 and DETAILED to 1 without artificial per-call spans. Native policy
differences and all original release limitations continue to apply.
