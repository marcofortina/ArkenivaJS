<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it> -->

# Verified PostgreSQL GraphQL loader comparison

`graphql-loader.mjs` compares direct Fastify/Mercurius loaders with the
public GraphQL and PostgreSQL plugins. Each verified HTTPS request reads
100 customers and their orders through exactly two actual `pg.Client`
business dispatches. These are driver calls, not wire-message counts.

Prepare the existing disposable PostgreSQL fixture outside the checkout.
Its URL must use loopback, `sslmode=verify-full` and an absolute CA path.
Set `ARKENIVA_POSTGRES_DISPOSABLE=1`, `ARKENIVA_POSTGRES_URL` and
`ARKENIVA_GRAPHQL_BENCHMARK_DISPOSABLE=1` in the private runner environment.

```bash
pnpm --filter @arkenivajs/benchmark-foundation graphql-loader \
  --sustained-smoke --operation nested-loader100 --rate 1 --batch 1 \
  --output /absolute/fresh/external-observations
```

The functional probe uses one second of warmup and two steady seconds.
`--sustained-measure` selects one controlled 60/180-second trial; it does
not run repeated campaigns or an hour soak. Both modes currently require
one complete request per second and batch size one. This bounded offer
rate also permits checking the real detailed exporter without weakening
its sampling or loss gates. STANDARD/DETAILED sampling is 0.1/1.

Before traffic, each profile verifies signed identities, two tenants,
a known foreign-only row, a denied private getter, a page-limit refusal
before SQL and a malformed document. Instrumented profiles flush the
actual exporters during preparation; no records are discarded. Native
and framework SQL use verified TLS, a two-connection pool, session reset
and bounded cursors. Every offered response is fully checked; actual
driver dispatches, loader batch/parent counts and drained pools must
account for every callback. An independent native connection reads the
entire immutable dataset before and after the four profiles. The owned
schema is created without reuse and removed on every completed exit.

The shared private-field getter canary is non-enumerable. Stock Mercurius
serializes enumerable parent properties even with cache disabled. This
corpus checks field denial, not equivalent handling of hostile enumerable
parents; the framework's inert loader tokens have separate security tests.

Raw phase samples, CPU, RSS/heap, event-loop and GC observations remain
separate from coordinator and whole supervised lifecycle resources.
Private rows, SQL text, schema names, credentials and query strings are
not report fields. The PostgreSQL server resource scope is not measured.
The native reference does not establish full framework policy,
cancellation or lifecycle equivalence. Shared worker imports are not a
bare-native footprint. This probe establishes no calibrated overhead,
capacity, production fairness, repeated-run variance or release budget.

The existing PostgreSQL CI job runs the same integration command on each
supported Node line and PostgreSQL 17/18 after verified TLS fixture
startup. Both disposable opt-ins are step-local. The test owns its fresh
external 0700 directory; CI must not pre-create that exact directory.
Completed or failed numeric JSON observations are retained for 14 days
with pinned upload action, unique Node/database names and a missing-file
error. This shared-runner gate selects functional windows only.
