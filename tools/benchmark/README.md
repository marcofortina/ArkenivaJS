# Local foundation measurements

Timed runs through `runPureComparison` record the UTC start before the first
profile, the shuffle seed and the four modes in execution order. The
`hardware` object records OS-visible memory in bytes and, on Linux, the
coordinator's CPU affinity, CPU 0 governor and the visible cgroup v2 root
`cpu.max` and `memory.max` values. Missing or inaccessible settings are
`null`. These observations do not establish worker pinning, effective nested
quotas or exclusive use of a machine. Untimed verification keeps its original
report shape. No process environment or complete process status is exported.

For `runPureComparison` sustained windows, keep `batches.csv` with its
`report.json`. The CSV contains one row per steady batch in profile execution
order. Batch numbering starts at one for each mode. Both times are in
milliseconds. The inner timer covers the calls and result retention. The
end-to-end timer also includes validation and scheduling after admission.
A batch time is not an individual call percentile. Warmup and helper results
are excluded. The CSV keeps the run's `measured` flag and sets `releaseGate`
to false. Use only a completed JSON report with its matching CSV. A partial
directory or an isolated CSV cannot establish a successful run. Untimed
verification and ordinary Tinybench smoke runs do not write this file.

Each steady record reports p50, p95, p99 and the maximum for both
`batchLatencyMs` (inner) and `endToEndBatchLatencyMs`. The latter includes
result checks. `batchErrorRate` divides failed batches by offers. Only
windows with no errors or dropped offers qualify for the final report.
`cpuSecondsPer1000HelperCalls` normalizes steady worker user and system CPU
by completed helper calls. This includes scheduling, result checks and any
concurrent SDK work in that process. It excludes warmup and external servers.

Supported `runPureWorker` smoke adapters explicitly retain Tinybench's measured
`rawLatency.values` in milliseconds, with one value per `sampleCount` and warmup
excluded. The finite sample ceiling rejects excess rather than truncating results.
Whole-worker CPU/memory observations include sample retention and copying overhead;
retained samples introduce no second timer or release-budget claim. Verification-only
adapters remain unsampled, and standalone legacy microcontrollers have separate reports.

The standalone `foundation.mjs`, `metering.mjs`, `sql.mjs` and `postgres.mjs`
controllers also export actual Tinybench measured `rawLatency` arrays with the
same millisecond/count convention and warmup excluded. Their component scope,
iteration counts and timing boundaries remain unchanged; each local report keeps
`releaseGate:false`.

The [HTTPS tenant-routing verification](routing.md) checks authenticated local
dispatch, private capability discovery and actual parented technical usage.

The [authenticated routing lookup comparison](routing-lookup.md) checks native
Map and public metadata resolution against the same live tenant authority.
Its bounded sampler retains direct individual or 256-lookup batch distributions
with explicit units and complete result checks; release budgets require calibration.

The [HTTPS GraphQL verification](graphql.md) checks native and public authenticated
queries, guarded properties, tenant-bound idempotency and actual technical usage.

The [Kafka verification](kafka.md) checks actual TLS/SASL producer acknowledgments
against independent native consumption of binary, empty and tombstone records.

The [SAML verification](saml.md) checks actual signed requests/responses, verified
metadata, correlated identities and replay/tampering/audience rejection.
Its bounded Redirect-creation smoke independently verifies every signature and
correlation, with real SDK privacy controls and explicit test-only state limits.

The [mTLS verification](mtls.md) checks actual mutual TLS key possession and
asynchronous chain/CRL authorization before HTTP/2 application traffic.
Its bounded smoke checks fresh non-resumed sessions, exact authorized responses
and physical closure against independent server and peer-policy counts.

The [authenticated realtime verification](realtime.md) checks actual signed-JWT
WebSocket/SSE admission, exact wire data and scoped cursor replay.
Its bounded SSE smoke checks finite streams through an independently authenticated
HTTP observer, exact tenant-scoped events and physical subscription retirement.

The [fixed HTTPS proxy verification](proxy.md) checks actual streamed binary
forwarding, unchanged query semantics and upstream credential isolation.
Its bounded GET smoke checks every response digest against independently counted
upstream calls and completed payload bytes, with no retained response corpus.

The [etcd verification](etcd.md) checks actual binary state, exact revisions,
concurrent CAS, ordered watch events and independently observed lease renewal. Its
bounded CAS-create smoke reconciles every retained key with an independent native
readback and removes only its owned namespaces.

Performance comparisons run through the explicit
[manual performance workflow](../../.github/workflows/performance.yml) after
functional implementation and verification. Automatic CI keeps functional,
integration, security, privacy-regression and benchmark-analysis tests active.
Manual measurement results remain required evidence for their release gates;
deferring execution does not count a measurement as passed.

The [identifier comparison](identifiers.md) verifies native/public UUID parity in
four isolated profiles before any optional exploratory timing is requested.

The [validation comparison](validation.md) checks a fixed email/URL/IP/UUID/schema
corpus against the pinned native libraries through the same isolated profiles.

The [password verification](password.md) checks native/public Argon2id results
and actual PostgreSQL KDF admission counters in four isolated profiles.
Its positive-verification smoke checks native KDF results and independent durable
admission counts without changing or resetting the technical quota.

The [SMTP verification](mail.md) checks actual STARTTLS authentication and received
MIME attachments through an owned temporary server in four isolated profiles.

The [CSV verification](csv.md) exchanges native/public CSV and TSV streams,
including one-shot fragmented UTF-8 sources and exact text fields. Its bounded
streaming smoke observes first bytes/rows, actual byte/row throughput and separate
lazy-source backpressure probes with explicit queue-observation coverage.

The [logging comparison](logging.md) validates actual acknowledged JSON rows,
redaction, child bindings and level filtering before optional local sampling.

The [configuration comparison](config.md) checks source precedence, immutable
snapshots and atomic validated reload using a fixed nonsecret corpus.

The [compression verification](compression.md) consumes actual GZIP/ZIP streams
and exchanges native/public archives. Its bounded GZIP/GUNZIP smoke observes
actual byte boundaries, throughput and separate lazy-source backpressure probes;
ZIP timing remains separate.

The [barcode verification](codes.md) checks actual native/public image
interoperability in four profiles. Its bounded smoke retains raw samples, verifies
every rendered image independently and supervises native codec descendants.

The [time comparison](time.md) checks native Temporal/Intl parity, nanoseconds
and elapsed DST transitions without changing the process timezone.

The [diagnostics comparison](diagnostics.md) checks actual process CPU bounds,
memory, timestamps and interval event-loop semantics in four isolated profiles.

The [DNS comparison](dns.md) exercises an actual owned loopback authority, every
supported record family and completed asynchronous calls in four profiles.

The [health comparison](health.md) verifies actual successful and failed HTTP
dependency probes, independent liveness and private SDK observations in four profiles.

The [HTTP security header comparison](http-security.md) checks native Helmet and
public framework hardening on actual success and error responses in four profiles.

The [multipart verification](upload.md) checks actual chunked streaming, ordered
parts, consumed-file digests and SDK privacy in four isolated profiles.
Its bounded stream smoke reconciles every file/field digest and body byte with
actual HTTP, source and sink retirement, plus observed write/drain boundaries.

The [Redis cache comparison](cache.md) verifies actual stored JSON, TTL, expiry,
corrupt-state rejection and acknowledged roundtrips against the real TLS backend.

The [webhook verification](webhooks.md) checks native signature interoperability,
unchanged body bytes and one-use nonce claims against actual PostgreSQL state.

The [LDAP verification](ldap.md) compares actual verified service/user binds and
directory lookups. Its opt-in bounded smoke adds exact native readbacks and
separately reports supervised native-descendant lifecycle resources.

The [OAuth machine-grant verification](oauth.md) checks actual HTTPS token requests,
persisted SQL grant budgets and private SDK exports in four isolated profiles. Its
bounded smoke reconciles real grant counts with independent issuer and SQL state.

The [XLSX verification](xlsx.md) exchanges native/public typed and styled workbooks,
one-shot sources and awaited targets. Its fixed-input read smoke checks exact
ordered cells, first-row timing and complete reader closure with native child
resource supervision and explicit unknown internal buffer sizes.

The [PDF verification](pdf.md) exchanges actual searchable documents, metadata,
rotated text and ordered merged pages through the same four isolated profiles.
Its bounded fixed-input inspection smoke checks every report and supervises
actual native reader children through physical retirement.

The [SFTP/SSH verification](sftp.md) checks pinned-host file exchange, actual hashes,
remote cleanup and literal allowed commands against the owned OpenSSH server.
Its bounded download smoke checks exact bytes, independent remote readback and
client SDK queue pressure, using identical explicit TCP tuning in each profile.

The [Redis comparison](redis.md) checks portable operation results, actual server
state and ephemeral subscriber observations before optional bounded roundtrips.

The [SQL query comparison](sql-query.md) checks actual PostgreSQL bound rows,
bigint precision, pool release and four isolated instrumentation profiles.

The [socket verification](socket.md) checks five actual TCP/TLS/UDP/Unix scenarios
with independent native client processes and four isolated server profiles.
Its bounded TCP64 smoke reconciles exact listener bytes and accepted connections
with independent client processes, inner first-byte timing and physical retirement.

The [Core NATS verification](nats.md) checks actual mutual-TLS wire interoperability
with a separate native observer and no invented broker acknowledgment.

The [AMQPS verification](amqp.md) checks actual publisher confirms, mandatory
returns, binary/header interoperability and dedicated topology retirement.

The [MySQL query comparison](mysql-query.md) verifies actual prepared results,
native bigint text precision, released ownership and bounded four-profile samples.

The [MariaDB query comparison](mariadb-query.md) independently preserves native
bigint results and verifies actual pool counters across the four profiles.

The [XML interoperability verification](xml.md) checks ordered mixed content,
namespace prefixes, native writer roundtrips and actual SDK privacy. Its bounded
XSD smoke uses the reviewed offline native backend inside an isolated namespace.

The [JSON workflow verification](json.md) checks native schemas, actual declarative
mapping semantics, deterministic serialization and missing/null distinctions. Its
bounded smoke reconciles every result with retained raw latency and separately
reports supervised whole-lifecycle resources.

The [SOAP HTTPS verification](soap.md) checks actual native WSDL interoperability,
server-observed calls, explicit TLS trust and real SDK privacy. Its bounded smoke
reconciles actual decoded XML receipts and supervised client lifecycle resources.

The [gRPC mTLS verification](grpc.md) checks native unary/streaming protobuf fidelity,
independent server counts and actual framework chain/revocation checks. Its bounded
unary smoke reconciles exact protobuf receipts and supervised client resources.

The [magic-link comparison](magiclink.md) verifies actual one-use SQL consumption,
concurrent winner counts, external HMAC/authority and exact persisted quotas.
Its bounded smoke includes common public issuance and checks each selected
consumer result, independent durable counts and subsequent replay rejection.

The [JWT verification comparison](auth.md) checks actual JOSE/native public bearer
verification, provenance policy and completed crypto counters across four profiles.

The [session comparison](sessions.md) checks real PostgreSQL activity refresh,
external HMAC/authority, owner revocation and preservation of original MFA time.

The [SCIM verification](scim.md) checks native schema/PATCH interoperability,
actual tenant-owned PostgreSQL resources, idempotent create retries and atomic ETags.
Its bounded User-read smoke checks every body and ETag against a separate live seed,
with independent provider counts and unchanged SQL ownership/version readback.

The [MongoDB verification](mongodb.md) checks native BSON fidelity, actual CRUD,
bounded unchanged aggregation, real transactions and independent collection cleanup.
Its bounded find smoke checks exact BSON against independent seed readback and
actual driver command events, then removes only its owned collections.

The [core lookup comparison](core.md) verifies actual public capability identity
and lifecycle boundaries in four profiles without adding per-lookup instruments.

The [API key verification smoke](apikey.md) compares the public credential
adapter with the same native HMAC, durable quota and trusted-authority work in
four isolated profiles, checking actual PostgreSQL increments and export privacy.

The [certificate utility smoke](x509.md) compares native parsing, expiry,
fingerprints and actual TLS/CRL verification in four isolated profiles.

The [native cryptography smoke](crypto.md) compares eight operations in four
isolated profiles with actual OTLP exports, fixed offers and privacy checks.

The [durable MFA harness](mfa.md) adds bounded four-mode TOTP/WebAuthn/challenge
smoke measurements with actual SQL, a controlled authenticator and export privacy checks.

This Tinybench workload measures errors, strict configuration reads/loads, an isolated application's start/stop, Pino logging and native process snapshots. It exercises the same public package entries used by applications. It requires a built workspace and Node.js 24; no server or database is needed.

Run from the workspace root:

```sh
pnpm install --frozen-lockfile
pnpm build
pnpm --silent --filter @arkenivajs/benchmark-foundation start
```

Standard output is a JSON report with observed component timings. Redirect it to a protected location outside the checkout when retaining results. The script fails on task errors, missing samples, transport failure or dropped framework log lines. Raw measurements, profiles and reports do not belong in Git.

Each scenario warms up for 100 iterations, then measures 1,000 operations (100 for configuration loading and application lifecycle). Runs are sequential, with one independent repetition. Latencies use milliseconds and include the timer's overhead; p95 is interpolated from the retained sorted samples. CPU deltas include warmup and measurement, and RSS records only the interval's endpoints. Unsupported values use `null` or appear in the measurement coverage list. No environment-variable dump is collected.

The report records the commit, exact runtime, tool versions, CPU model, affinity, governor and container limits where available. Its `BASELINE` rows call underlying Node/Pino APIs directly; `FRAMEWORK` rows include the additional framework work. Error serialization and strict configuration validation perform extra work, and process snapshots also add timestamps and event-loop counters. These component measurements do not establish equivalent end-to-end overhead. Logging uses a synchronous in-memory sink with matching service context and credential redaction, excluding disk/network durability and realistic contention.

These short component reports use `FUNCTIONAL_PROBE`, `timed:true`, `measured:false` and `releaseGate:false`. The timing data do not declare a completed controlled measurement campaign. Shared-host timing, brief warmup and one repetition cannot prove a regression budget. A release comparison requires equivalent HTTP, authentication and database workloads in baseline, framework, standard telemetry and detailed modes, a dedicated runner, at least 60 seconds of warmup, 180 seconds of steady load and five independent repetitions, with confidence analysis and retained raw evidence. Those workloads require their respective implemented modules. Do not infer request or tenant CPU/RAM from whole-process counters.

`pnpm --silent --filter @arkenivajs/benchmark-foundation metering` exercises
trusted meter scopes with export disabled and with private JSONL export.
Each mode uses 100 warmup iterations and 1,000 samples. Scope latency includes
setup, one counted callback and completion. The report retains whole-process
CPU and RSS, queue depth, drops, failures and file readback counts. File
dispatch can overlap the asynchronous work. The final flush and readback
verify delivery separately. Each callback represents one benchmark operation.
Temporary files are removed. Keep the report outside the checkout.
This local observation has `releaseGate:false`.

The separate `endProbe` uses a fresh JSONL exporter and a queue of 1,000
events. It times only synchronous `session.end('ok')` calls in one burst of
2,000 operations without warmup. The first 1,000 fill the queue before
dispatch. The next 1,000 must return a capacity refusal. Each group retains
raw milliseconds and p50, p95 and p99. The groups run in a fixed order and
cannot establish relative performance under steady load. The probe checks
queue depth and drops before flushing, then matches every accepted receipt
to one exported record. Event IDs stay out of the report.

`pnpm --silent --filter @arkenivajs/benchmark-foundation sql` measures the named
binding compiler in four dialects with representative quoted tokens, comments and
repeated bigint parameters. Each dialect warms up for 1,000 operations and measures
10,000 operations. Assertions verify the exact number of compiler calls and consume
their output. Latency includes value capture and the statement fingerprint; no
database connection or query is involved. Whole-process CPU and event-loop deltas
include warmup and benchmark overhead. RSS is sampled at interval endpoints, while
event-loop delay and GC pauses remain null. Retain the JSON outside the checkout;
this short component workload has `releaseGate:false`.

`pnpm --silent --filter @arkenivajs/benchmark-foundation postgres` compares a real
PostgreSQL `SELECT` through direct `pg`/`pg-cursor` and through the SQL facade.
It requires the [disposable TLS fixture](../../packages/database-postgres/test/fixtures/README.md),
`ARKENIVA_POSTGRES_URL` and `ARKENIVA_POSTGRES_DISPOSABLE=1`. Use the fixture's
private environment runner rather than printing or pasting its credentials.
`ARKENIVA_POSTGRES_IMAGE` and `ARKENIVA_POSTGRES_CONTAINER_LIMITS` can supply
non-secret fixture metadata; omitted metadata remains null rather than guessed.

Both paths verify TLS identity, use a pool maximum of two, discard session state,
restore UTF-8/standard strings and fetch at most two rows. Both assert the same
integer result. The framework path additionally validates/captures named bindings,
computes a fingerprint and owns cancellation and observation boundaries.
Each path warms up for 100 operations and measures 1,000 sequential operations.
The report records the actual server version, p50/p95/p99/max client latency,
whole-client-process CPU/memory/loop observations and waiting counts sampled after
completion. Those samples do not establish the maximum queue length under load.
Server CPU, network bytes, GC pauses and exporter drops remain unobserved.
Tracing, metrics and metering are disabled. This short, single-repetition component
comparison has `releaseGate:false`; it does not replace the dedicated four-mode
HTTP/authentication/database measurements and soak runs required before release.

## Matched HTTP, authentication and PostgreSQL workloads

See the [server equivalence contract](http-worker.md),
[statistical method](analysis.md) and [private tool installation](runtime.md)
for independently testable components.

The `http` command compares the same three GET routes in four isolated server
processes. `/json` is public, `/authenticated` verifies an actual RS256 JWT and
scope, and `/database` additionally executes a parameterized PostgreSQL query.
Every successful response is exactly 128 bytes. The native baseline uses Fastify,
Ajv, JOSE, Pino and `pg`/`pg-cursor` directly, including certificate verification,
pool maximum two, session reset and bounded result fetching. The framework modes
use public package entries for the same work. Standard tracing samples at 0.1;
detailed tracing samples at 1 and records a V8 CPU profile at 10 ms intervals.
Both instrumented modes export verified tenant usage to private JSONL files and
send telemetry to the real disposable collector. Framework mode omits those two
plugins; baseline mode uses the underlying libraries directly.

First validate identity failures, actual database work, safe output and cleanup:

```sh
pnpm --filter @arkenivajs/benchmark-foundation test
python3 packages/database-postgres/test/fixtures/run.py /private/postgres/environment.json pnpm --filter @arkenivajs/benchmark-foundation test:integration
```

The integration command also requires `ARKENIVAJS_OTLP_ENDPOINT` pointing at the
[disposable OTel collector](../../packages/telemetry/test/fixtures/compose.yaml).
It fails when infrastructure is absent; it never substitutes mocked queries.

### Install load tools inside a disposable Linux x64 VM

Use Python 3.12 or later. The installer creates a new private directory outside
Git, verifies pinned SHA-256 archives for Node 24.22.1 and k6 2.3.0, and installs
Corepack 0.36.0 within that directory. It changes no system packages. Archive
extraction has path, file-count and size bounds; existing targets are rejected.
Keep the source checkout inside the same VM for execution and build it with its
frozen lockfile before running the benchmark.

```sh
python3 tools/benchmark/prepare-runtime.py /private/benchmark-tools
export PATH="/private/benchmark-tools/node-v24.22.1-linux-x64/bin:/private/benchmark-tools/corepack/node_modules/.bin:$PATH"
export ARKENIVA_BENCHMARK_K6=/private/benchmark-tools/k6-v2.3.0-linux-amd64/k6
export ARKENIVAJS_OTLP_ENDPOINT=http://127.0.0.1:4318
pnpm install --frozen-lockfile
pnpm build
python3 packages/database-postgres/test/fixtures/run.py /private/postgres/environment.json node tools/benchmark/http.mjs /private/http-smoke --smoke
```

k6 is an external AGPL-3.0 development executable, never a runtime dependency or
part of a package archive. Node retains its MIT and bundled dependency notices;
Corepack is MIT. Official artifacts and license texts remain in the private tool
directory. Load-tool usage reporting is disabled explicitly. Review current
upstream security information before updating tool pins.

### Long comparisons and soak

Use an explicit single sustained pilot when repeated campaigns remain deferred:

```sh
python3 packages/database-postgres/test/fixtures/run.py /private/postgres/environment.json node tools/benchmark/http.mjs /private/http-pilot --pilot
```

The pilot uses one seeded four-mode trial with 60 seconds warmup and 180 seconds
measurement per mode, approximately 16 minutes total. It requires the same clean,
controlled disposable runner and fixture metadata as a campaign. Its descriptive
changes have no confidence interval, variance calibration or release acceptance.
See the [single-pilot interpretation](analysis.md#single-sustained-http-pilot).

The default campaign uses five independent repetitions of all four modes in a
seeded randomized order: 60 seconds of warmup and 180 seconds of measured load
per run. Each route receives 50 requests/second with 25 preallocated and maximum
virtual users. Offered load stays fixed when responses slow down; errors,
dropped iterations, incorrect response bytes and observed exporter failures
fail the run. These checks do not establish maximum sustainable capacity.

Long runs require a clean committed checkout, `ARKENIVA_BENCHMARK_RUNNER=disposable-vm`,
at least 5 GiB of free artifact space, and `ARKENIVA_BENCHMARK_FIXTURE_METADATA`
pointing to a protected JSON description of actual fixture image digests and
resource limits. Supply measured infrastructure metadata without credentials.
`ARKENIVA_BENCHMARK_SERVER_CPU` and `ARKENIVA_BENCHMARK_LOAD_CPU` optionally pin
the owned processes through Linux `taskset`; the report records those choices.
Give each command a new output directory outside Git:

```sh
export ARKENIVA_BENCHMARK_RUNNER=disposable-vm
export ARKENIVA_BENCHMARK_FIXTURE_METADATA=/private/fixture-metadata.json
python3 packages/database-postgres/test/fixtures/run.py /private/postgres/environment.json node tools/benchmark/http.mjs /private/http-campaign
python3 packages/database-postgres/test/fixtures/run.py /private/postgres/environment.json node tools/benchmark/http.mjs /private/http-soak --soak
```

The separate soak warms up for 60 seconds, then measures STANDARD mode for one
hour. Campaign minimum load time is 80 minutes; soak minimum load time is 61
minutes, plus process preparation and final flush. `--smoke` runs only one
repetition with one second of warmup and three measured seconds and must not
be presented as long-run evidence.

### Evidence and interpretation

Each protected run retains compressed raw k6 JSON, summaries, application logs,
meter events, a server resource time series and, in detailed mode, a CPU profile.
`environment.json` records the exact commit, versions, OS, affinity, limits,
workload and explicit coverage gaps. Short-lived token configuration files are
removed after each load phase. `report.json` and `summary.csv` retain measured
results; partial failures leave an explicit failure record. No artifacts belong
in the product checkout or Git history.

Latency percentiles describe client HTTP send/wait/receive time; raw k6 output
also retains connection/blocking observations. RSS and heap are sampled once
per second; short peaks can be missed. Pool waiting and logger/meter queue maxima
are sampled, not exhaustive histories. CPU, GC, memory and event-loop values
belong to the server process across all three route classes; they cannot be
assigned exactly to a request or tenant. The CPU interval includes measured
load-process preparation and graceful completion. Export flush and CPU-profile
shutdown are outside that CPU interval. Client bytes are observed application
traffic rather than billed egress or complete packet measurements.

GC pause summaries retain at most 50,000 original-window observations and keep
the existing interpolated percentiles and explicit overflow count. At window
closure, CPU, memory, event-loop and service counters are frozen before two
bounded event-loop turns drain pending GC entries. `gc.delivery` identifies
delayed inclusion, excluded before/after/crossing events and retained-pause
coverage. The drain is outside measured server resources. Earlier reports are
not relabeled as having used this collection method.

Comparisons resample whole paired repetitions 10,000 times with a fixed seed,
report 95% percentile confidence intervals, and expose baseline variation.
They do not treat thousands of requests as independent infrastructure trials.
Physical host contention and virtualization remain reported limitations. All
reports use `releaseGate:false`: preliminary relative budgets and near-zero
latency absolute budgets require calibration and explicit approval before they
can become release gates. A successful command proves its recorded checks and
measurements, without asserting production capacity or a regression budget.

## Independent asynchronous result checks

Checked window adapters use synchronous result checks by default. For an
independent checker that genuinely needs asynchronous library work, declare
`asynchronousValidation: true` in the trusted worker adapter. This is an
internal benchmark option, not an application request setting or production
framework contract. It does not change operation selection or offered rates.

The operation's inner timer stops before checking starts. The same admission
slot and bounded result vector remain owned until the check settles; later
offers are dropped on saturation instead of creating queued validation work.
A rejected check or a result other than `undefined`/`true` rejects that offer.
Without the explicit boolean declaration, a returned Promise is drained and
rejected as before. Invalid option types fail before work begins.

Phase observations expose `asynchronousValidation` and retain the existing
raw inner and complete offered-call timings, checked counts and private
`UNVERIFIED` checkpoints. CPU/memory windows include independent checker work;
they must not be described as operation-only resources. Checkers must use the
controlled input bounds and the worker's finite lifetime; no release gate or
calibrated throughput claim is inferred from enabling this option.

A failure after the owned collector starts retains
`collector-rejection-observations.json`, with numeric accepted-body, byte and
rejection counts captured at the failure boundary and fixed rejection stages.
The stages distinguish path, method, body reading, per-request capacity,
aggregate capacity, JSON parsing, privacy and response delivery. The existing
1 MiB request and 4 MiB aggregate limits remain mandatory. Payloads, private
matching values, request targets and exception text are excluded. Checkpoints
remain `UNVERIFIED` with `releaseGate: false`; a missing successful report or
nonzero exporter quality counter still fails the comparison. Checkpoint writes
are exclusive, and a persistence error preserves the primary failure.

The disposable collector retains idle HTTP keep-alive connections until explicit
owner shutdown to avoid idle-close races at the SDK trace batch cadence. Owned
profile deadlines and explicit socket cleanup bound its lifetime. Exporter
deadlines, concurrency and the request and aggregate byte limits remain unchanged.

## Coordinator process resources

A trusted comparison definition may opt in with the own boolean property
`observeCoordinatorResources: true`. Identifier, common validation, time, DNS,
readiness, process diagnostics and barcode comparisons enable this option.
Compression enables it for GZIP/GUNZIP sampling and fixed-offer windows, and
for ZIP sampling. Its nonmeasured verification modes retain their existing shape.
Each profile then adds a separate `coordinatorResource` observation; the existing
worker and supervised process-tree resource fields keep their meanings. Definitions
without the option retain their report shape, and accessors or invalid values are
rejected before output directories, collectors or workers are allocated.

The coordinator window starts before launching a worker and ends after its physical
retirement and any supervised lifecycle checkpoint writes. It includes the loopback
collector, coordinator-hosted fixture work and observation overhead. Completion
checks across profiles and final report writing are outside that window. CPU seconds,
RSS/heap bytes, event-loop utilization/delay and GC belong to this coordinator process;
they do not include workers, native descendants, the Python supervisor or external
servers. Do not assign them to individual operations or tenants, combine RSS scopes,
or equate lifecycle observations with the worker's measured workload interval.

Memory sampling uses a 50 ms interval and retains only start, end and sampled peak
values, the sample count and maximum sampling gap. Short peaks may be missed. Delay
percentiles are `null` if no histogram observations exist. Resource boundaries freeze
before the existing two-turn GC delivery drain; crossing and out-of-window entries
remain explicitly excluded. Source hashes bind the coordinator and GC observers.

On failure, the exclusive private collector checkpoint also preserves all coordinator
profiles observed so far, with `null` for an unavailable resource result. A failed
profile may stop at its failure boundary; these checkpoints stay `UNVERIFIED` and
never replace a missing passing report. No payload, exception or private matching
value is added. Historical observations, release gates, offered loads, operation
deadlines and worker resource limits remain unchanged.

## Admission limits for authenticated comparisons

The native and framework profiles of the following comparisons use the same
`@fastify/rate-limit` counter in an early Fastify request hook. Each listener
has one local bucket across all routes, clients and forwarded headers.
WebSocket upgrades count as requests. Existing subscription operation and
queue limits continue to apply after the upgrade.

| Comparison                                       | Requests per one-second window per listener |
| ------------------------------------------------ | ------------------------------------------: |
| Routing scale and sustained capability discovery |                                         128 |
| GraphQL HTTP/2 and HTTP/1.1 fallback             |                                         128 |
| Local and shared GraphQL subscriptions           |                                         256 |
| Sustained GraphQL including concurrency scale    |                                      12,000 |

The ceilings leave room for setup, 100 simultaneous handshakes and the
declared fixed offers of up to 10,000 requests per second in the scale
profile. An excess request receives HTTP 429 before bearer verification.
A throttled operation fails its expected response check. Do not combine
earlier runs without this policy with current runs for overhead estimates.
