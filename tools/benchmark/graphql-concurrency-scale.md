# GraphQL finite concurrency verification

The integration cases in
`test/graphql-concurrency-scale.integration.test.mjs` exercise explicit 500- and
1,000-client HTTPS selections. Each case creates a real disposable PostgreSQL
schema, signing authority and TLS identity, then runs BASELINE, FRAMEWORK,
STANDARD and DETAILED sequentially. The existing 100-client case is unchanged.

```sh
# Supply the private loopback PostgreSQL URL with sslmode=verify-full and an
# absolute sslrootcert path through the owned fixture environment.
ARKENIVA_POSTGRES_DISPOSABLE=1 node --test --test-concurrency=1 \
  tools/benchmark/test/graphql-concurrency-scale.integration.test.mjs
```

The selected count creates that many actual authenticated scalar operations at
once, alternating the two genuinely verified tenant identities. Agent socket
limits match the requested count. Independent native ClientRequest counters
must observe the full peak, zero Agent queue and exact successful response and
physical-retirement counts. Promise settlement drains every admitted operation
even if another fails. Response content, resolver calls, server reception and
completion counters must agree; business SQL, private getters and durable
receipt counts must remain unchanged during the scalar batch.

All existing verification controls run first: tenant-separated SQL loaders,
durable idempotent mutations, forged-token and read-only denial, depth rejection,
private-field denial, and real untrusted-CA and wrong-hostname rejection. No
security or admission limit is raised for these tests. Actual metric/span and
technical-metering exports must retain their privacy, ancestry and zero-drop
checks. Every owned pooled client socket is observed before shutdown and must
physically close; the public application, collector, database and authority are
also closed. Temporary schemas and TLS files are removed.

Safe numeric per-profile diagnostics are emitted before assertions and survive
test failure in the retained test log. They contain actual client, response,
callback and side-effect counts; they contain no identities, credentials,
response payloads or error messages. A capacity, timeout, exporter drop or
incomplete physical drain fails the case. The runner does not retry, substitute
fewer clients, relax guards or treat a partial batch as success.

These are finite functional batches, not fixed-rate open-loop or continuously
replenished closed-loop measurements. A ClientRequest in-flight peak describes
actual request objects through response retirement; it does not establish that
all server resolvers execute simultaneously. The 60-second warmup/180-second
steady-state matrices, capacity calibration, relative budgets, five independent
repetitions and one-hour soak remain separate acceptance work. Implementing a
case does not claim that any supported runtime has passed it before actual
controlled execution.

Every profile imports the same shared workload module and its framework modules.
BASELINE executes native Fastify/Mercurius/jose/pg operations; it is not a bare
upstream-only module-memory footprint. Native policy equivalence remains limited
as documented by `graphql-sustained.md`. Client and server share a worker process
in the comparison driver, so its CPU/RSS include both. The parent signing
authority, collector and PostgreSQL are outside that worker resource window.
These functional tests make no per-request CPU, memory, throughput or latency
claim and produce no release verdict.
