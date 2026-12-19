<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it> -->

# Durable OAuth machine-grant comparison

Timed smoke and checked windows also retain a separate `coordinatorResource`
for every profile. This aggregate includes the HTTPS issuer, authenticated
provider bridge, SQL client, collector, orchestration and observer overhead
from before worker launch through physical worker retirement and any supervised
lifecycle checkpointing. It excludes child processes, the Python supervisor,
PostgreSQL, initial certificate/schema setup, final cross-profile durable audit,
authority shutdown and final report writing. Worker and process-tree resource
fields retain their scopes; verification reports retain their original shape
without coordinator fields.

Coordinator observations report CPU seconds, interval-sampled RSS/heap bytes,
event-loop utilization/delay and in-window GC. Resource boundaries freeze
before bounded GC delivery draining; absent delay samples remain null. Sampled
memory can miss brief peaks. Do not combine RSS scopes or treat whole-profile
observations as per-operation, per-tenant or measured worker-window costs.
Standalone issuer/provider resource costs and external PostgreSQL remain
unknown; existing null fields keep that meaning.

Build the complete workspace and use the private environment runner for the
[owned PostgreSQL fixture](../../packages/database-postgres/test/fixtures/README.md).
Both `DATABASE_URL` and the explicit disposable flag are required. OpenSSL must
already be available; the harness installs no host package or trust anchor.

```sh
pnpm --filter @arkenivajs/benchmark-foundation oauth --verify /private/oauth-verification
pnpm --filter @arkenivajs/benchmark-foundation oauth --smoke /private/oauth-smoke
```

The parent creates an owned HTTPS authorization server with a fresh temporary
certificate and a fresh SQL schema. Only the four isolated child processes trust
that certificate through their explicit `NODE_EXTRA_CA_CERTS`. The parent's
environment and the system trust store remain unchanged. An authenticated
loopback provider bridge supplies a synthetic authorized machine principal,
external test key material and the actual SQL technical-budget port. SQL
credentials never enter the child. Unrelated state-store operations fail closed.

Direct `openid-client`, the public OAuth/crypto plugins, and standard/detailed
SDK profiles each obtain two distinct authenticated client-credentials grants.
Each grant must retain the approved scope and audience, finite expiry and Bearer
type, without an unexpected refresh reference. Unapproved scopes are rejected.
Independent readback requires eight token requests received by the HTTPS issuer
and eight grants acknowledged in the SQL budget. No token, client credential,
principal, tenant, provider endpoint or key enters reports or SDK exports.

The native baseline shares the actual SQL budget and authority work; it does not
duplicate the framework's full input, discovery endpoint, admission, cancellation
or lifecycle policy. Crypto plugin startup checks real ephemeral encryption/MAC
test keys even though this machine-grant corpus creates no refresh state.
The loopback bridge is test infrastructure, not a production provider deployment.

`--verify` preserves the original eight grants without latency/resource samples.
`--smoke` adds 20 warmup grants and exactly 100 retained Tinybench samples per
profile. Each sequential callback awaits the actual HTTPS token response and
PostgreSQL technical-budget operation. The bounded private corpus holds at most
120 additional results per profile and is cleared after completion. Every result
is checked outside timing for a distinct opaque token, approved scope/audience,
Bearer type, finite expiry and absence of a refresh reference. No callback is
retried by the harness. PKCE, interactive authorization state and nonce do not
apply to this client-credentials grant and are not measured.

The parent independently requires 488 authenticated token requests, authority
decisions and committed SQL budget increments in smoke mode. It re-reads every
touched budget row and the SQL aggregate; discovery occurs once for each of the
four profiles, and authorization/refresh/revocation endpoints remain unused.
The real 1000-per-minute budget is unchanged. Returned opaque-token contents are
validated privately by the worker; the issuer exposes request counters, without
token introspection or a token issuance ledger. These checks establish protocol
and durable-count reconciliation, not independent proof of an opaque token's
downstream acceptance. Tokens and their fingerprints never enter reports or
telemetry.

Worker resource readings include its crypto threadpool during warmup and
sampling. The parent HTTPS issuer, provider bridge, SQL client and PostgreSQL
server resources are excluded and separately unknown (`null`); no process-tree
supervision or system CA override is added. These readings do not establish
complete resource parity or end-to-end OAuth equivalence.

Reports retain `releaseGate: false`. Interactive OIDC/PKCE, refresh rotation,
revocation, provider failure performance, dedicated-runner budgets, five paired
repetitions and a one-hour soak remain separate scenarios. The integration suite
also proves untrusted TLS rejection, unauthorized provider rejection, namespace
confinement and deletion of the temporary certificate directory. Unsupported
modes reject before fixture allocation.

## Checked machine-grant offer windows

The disposable runner accepts `--sustained-smoke` and `--sustained-measure`,
with `--operation clientCredentials`, a canonical integer `--rate`, `--batch 1`
and a fresh absolute external `--output` directory. Require
`ARKENIVA_OAUTH_BENCHMARK_DISPOSABLE=1` and the existing owned PostgreSQL fixture.
Functional windows use one warmup second and two steady seconds; controlled
windows use 60 warmup seconds and 180 steady seconds per profile.

Each offer awaits the real verified-HTTPS authenticated grant and its durable
technical-budget update. Token type, opaque-token format, audience, scope,
finite expiry and absent refresh reference are checked immediately. At most
4800 callbacks and 4802 private SHA256 uniqueness digests are retained per
profile; raw grant bodies are not retained. Digests are not authentication,
introspection or delivery receipts and never enter reports or telemetry.
Completion and failure cleanup clear them; late provider completions cannot
reopen a closed observation lifecycle. Legacy 100/20 smoke limits remain intact.

Before the final report, actual issuer, authorization and committed SQL counts
must agree. The short five-offer-per-second probe checks 60 callbacks plus eight
verification grants, 68 actual token requests and 68 persisted budget mutations
across four profiles. The quota remains 1000 grants per minute, with the same
per-minute keys and two-minute expiry. No quotas are reset, no expiry is extended
and no extra subjects are introduced. Longer campaigns may audit up to 24 budget
rows. The independent read-only SQL audit includes persisted expired rows while
normal application store reads continue to reject expired entries. A real
PostgreSQL test verifies both observations without changing the record expiry.

Owned issuer/provider work, schema and private TLS/key material retire before
final report creation. Privacy values remain available through final report and
durable-observation inspection. Checked profiles require supervised lifecycle
resources and STANDARD/DETAILED sampling ratios 0.1/1. The parent HTTPS issuer,
provider/SQL client and PostgreSQL server remain outside worker accounting.
PKCE, interactive state/nonce, refresh and revocation are not measured by
client-credentials traffic. Opaque-token introspection, complete policy/resource
parity, calibrated overhead, repeated trials and soak acceptance remain separate.
