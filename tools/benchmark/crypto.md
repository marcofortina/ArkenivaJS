# Native cryptography: four-profile compatibility smoke

This bounded exploratory runner compares direct native operations, the public
adapter, standard diagnostics and detailed diagnostics. It is not a calibrated
release gate, a production capacity measurement, five independent campaigns or a
one-hour soak. The command rejects `--full`; deferred campaigns never start
implicitly.

```sh
pnpm build
pnpm --filter @arkenivajs/benchmark-foundation crypto --smoke /private/existing-parent/new-crypto-report
```

Use a fresh normalized absolute output directory outside the repository, with an
existing parent. Symlinked parents resolve before the boundary check. Existing
output is never overwritten. The directory is 0700 and `report.json` is 0600.
No private key, raw corpus, secret fingerprint set or OTLP payload is persisted.

Each completed worker also leaves a private `*-observations.json` snapshot after
its metrics pass the material-leak check and before workload validation. These
snapshots remain explicitly `UNVERIFIED` and never establish acceptance. A failed
run can therefore retain its scheduling, saturation and completion counters;
only a completed validated `report.json` represents a passing smoke. Offered-load
failures are checked before provider-read equality, so skipped work cannot be
misreported as a provider retry. No load or privacy check is relaxed.

The parent clones one ephemeral corpus over closed IPC into four sequential
workers. The corpus has a 1 KiB payload, 32-byte AAD, AES/HMAC material,
Ed25519/P-256 PKCS#8 keys, SPKI public keys and runtime-allocated opaque versions.
Seed 137 controls profile order. Keys never enter environment variables or
command lines.

| Profile   | Operation path                                                                                                                     |
| --------- | ---------------------------------------------------------------------------------------------------------------------------------- |
| BASELINE  | Direct `node:crypto`, the same borrowed provider reads, key imports, binary copying/clearing and documented envelope metadata/AAD. |
| FRAMEWORK | Public `CryptoService`, diagnostics disabled.                                                                                      |
| STANDARD  | Public service, actual SDK metrics and 10% root trace sampling.                                                                    |
| DETAILED  | Public service, metrics, full trace sampling and a span around each actual secret-provider read.                                   |

Eight scenarios cover encryption, authenticated decryption, HMAC generation and
comparison, Ed25519 signing/verification and P-256 signing/verification. Each has
five warmup calls, then 50 fixed offers at 50 operations/second with at most one
outstanding call. Missed schedules and saturated offers are counted without
queuing or catch-up bursts. The smoke requires all offers to complete without
errors or drops. Standard/detailed profiles must deliver actual traces and
metrics to the bounded loopback OTLP JSON receiver.

Enabled profiles complete one actual telemetry flush after the first scenario's
five warmup calls and before its first timed offer. This prepares the same
exporter transport used by periodic exports, without extra operation calls,
synthetic spans or relaxed load gates. The first record retains
`exporterWarmupMs`; other records and disabled profiles use `null`. Full-process
resource observations include this cold exporter initialization. Operation
latencies and offered windows describe the warmed workload, so compare these
reports only with reports using the same explicit warmup policy. Export failures
abort preparation rather than entering the offered workload.

The native baseline intentionally does not emulate framework configuration,
lifecycle or admission checks. It measures added contract cost on valid fixture
operations, not an equivalent independent security implementation. Every profile
uses in-memory provider I/O. Verified HTTPS retrieval is covered by the separate
[runnable secret-provider example](../../examples/cryptography/README.md); it is
not represented as measured network key-management latency here.

## Diagnose one SDK profile

To investigate a scheduling failure, an explicitly disposable runner can execute
only the existing `STANDARD` workload with Node's native CPU profiler and V8/HTTP
trace events:

```sh
ARKENIVA_CRYPTO_DIAGNOSTIC_DISPOSABLE=1 node tools/benchmark/crypto.mjs \
  --profile-standard /private/existing-parent/new-crypto-diagnostic
```

This mode keeps the existing five warmup calls, 50 fixed offers per scenario,
concurrency one, operation validation and every strict loss/privacy gate. It
adds 1,000-microsecond CPU sampling and `v8,node.http` tracing. Profiling perturbs
timing; the resulting observations are diagnostic evidence and cannot establish
capacity, a performance regression verdict or four-profile acceptance. The normal
`--smoke` command retains its original four profiles without profiling flags.

The child writes `crypto-standard.cpuprofile` and `crypto-standard-trace.json`
inside the new private output directory. After physical worker exit, the parent
captures each regular owner-only 0600 file with a 16 MiB limit, checks its JSON
for private material and comparison fingerprints, and records its exact size and
SHA-256 in the `STANDARD` observation. Neither secret material nor a fingerprint
set is a report field. A failed privacy check prevents diagnostic artifact
qualification. Export only artifacts bound to a successful privacy check.

An offered-load failure still exits unsuccessfully after saving the unverified
profile and the privacy-checked diagnostic artifact references. Preserve that
failure. CPU sample intervals include idle time and scheduling effects; a large
gap or a sampled stack alone does not prove which component caused a pause.

Records include individual elapsed samples, p50/p95/p99/max, offered/completed
counts, scheduling lag, errors/drops, achieved operations/second and input
bytes/second. Result checks occur after the operation timer but remain in the
resource window. Per-profile CPU, sampled RSS/heap, observed GC, event-loop delay
and utilization, and provider reads are process aggregates including setup,
warmup, paced waits, SDK background export and flush. Memory uses 10 ms samples
and explicit boundaries; this cannot establish an exact transient peak. Reports
include hardware, Node/OpenSSL/FIPS state, source commit and dirty state.

New worker reports retain only GC entries whose entire native timestamp interval
is contained in the original setup-through-flush resource window. After CPU,
memory, elapsed time and event-loop fields are frozen, two bounded Immediate
turns drain delayed GC delivery. `gcDelivery` reports the exact window, delayed
in-window deliveries and excluded outside/crossing entries. Drain CPU, resident
allocations and event-loop work do not extend the frozen resource observations.
These fields do not establish exact allocation peaks or revise historical reports.
The actual collector regression fixtures force native GC and post-window work,
and verify observer cleanup after setup and flush-boundary failures.

Actual OTLP bodies are checked in memory against ephemeral fingerprints of keys,
input, AAD and observed cryptographic results. Leakage, exporter errors or
diagnostic drops fail the run. Observed JSON body bytes and repeated identical
bodies are reported; repeats are not asserted to be retries. Exact export retry
counts are unavailable and remain null. Parent receiver CPU, TCP wire overhead
and durable collector storage are not measured. Receiver acknowledgment does not
prove durable backend acceptance.

Workers have a 60-second watchdog and bounded SDK queues. The receiver accepts
eight concurrent requests, one MiB per body and 32 MiB overall. Unexpected worker
output fails the run; only fixed profile names and aggregate completion messages
reach stdout. Owned binary secrets, workers, providers and listeners are cleaned
up after execution. One repeat has no independent-repeat confidence interval:
those fields remain null and `releaseGate` remains false. A passing smoke does
not replace calibrated release evidence or remote CI.

## Local probe report qualification

New crypto, certificate and API-key smoke reports, and foundation, SQL compiler,
PostgreSQL and metering local explorers, declare `FUNCTIONAL_PROBE`,
`measured: false` and `releaseGate: false`. These legacy modes have no declared
controlled long-window mode. The explicit crypto selection below is separate.
`timed` becomes true only for the numeric latency
samples or elapsed resource windows actually retained in their reports.
Per-profile/checkpoint copies preserve the original worker result and every
provider, load, privacy, exporter and cleanup check. Resource presence does not
establish calibrated measurement eligibility. Historical report bytes remain
unchanged. An actual database run is still required for API-key and PostgreSQL
producer validation; standalone helpers do not substitute for that evidence.

## Explicit checked cryptographic windows

```sh
node tools/benchmark/crypto.mjs --sustained-smoke --operation hmac --rate 5 --batch 1 --output /private/crypto-checked-smoke
node tools/benchmark/crypto.mjs --sustained-measure --operation hmac --rate 5 --batch 1 --output /private/crypto-checked-duration
```

Select one of the eight existing operation names. Rates are canonical integers
from 1 through 20 offers/second and `--batch` must equal `1`. Every profile
uses the same selected operation, input and rate. The short selection uses
one-second warmup and two-second steady windows and remains a functional probe.
The duration selection uses 60 and 180 seconds respectively per profile and
declares `CONTROLLED_MEASUREMENT`, with a 300-second watchdog per worker.
Neither selection executes five repetitions or an hour soak; both retain
`releaseGate: false`.

The existing five conformance calls and first SDK export remain separate
preflight work. Every subsequent returned value passes the same conformance
checks and binary clearing as the legacy workload. A bounded single-result
timer includes dispatch, awaiting and result capture, while validation remains
outside that timer and inside admission and process CPU/memory windows. The
reported sample unit is a single-call batch; it does not establish calibrated
individual-call tails. Steady resource observations are distinct from the
existing whole-worker setup-through-flush resource observations.

Private per-profile warmup and steady checkpoints contain only numeric
observations and remain `UNVERIFIED` before their load gates. The parent checks
both phase files for corpus material and comparison fingerprints before accepting
a completed profile. Source hashes bind the selected driver and shared resource
helpers before and after execution. Missed offers, saturation, unexpected errors,
incomplete validation, provider-count mismatches or export failures reject the run.

Provider reads include four startup reads in framework profiles, then one read
per private-key operation including the five preflight calls and both windows.
Public-key verification performs no secret-provider reads. STANDARD retains 0.1
sampling: a short window may legitimately contain no sampled traces, while actual
metrics export remains required. DETAILED requires both traces and metrics.
In-memory provider limits and all existing policy, privacy, calibration and
external-resource qualifications continue to apply.
