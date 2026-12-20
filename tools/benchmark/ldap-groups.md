<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it> -->

# Native LDAPS nested group resolution comparison

Use the existing disposable OpenLDAP fixture and build the workspace first:

```sh
ARKENIVA_LDAP_FIXTURE=/private/fixture/runtime.json pnpm --filter @arkenivajs/benchmark-foundation ldap-groups --verify /private/group-verify
ARKENIVA_LDAP_BENCHMARK_DISPOSABLE=1 ARKENIVA_LDAP_FIXTURE=/private/fixture/runtime.json pnpm --filter @arkenivajs/benchmark-foundation ldap-groups --smoke /private/group-smoke
```

The fixed directory has two nested groups and a cycle. The native reference uses
pinned `ldapts@9.2.0`, fresh authenticated verified TLS clients, equality filters,
bounded pages and explicit two-level/two-group limits. The public adapter uses
the existing LDAP plugin with the same depth/count limits and trust bundle.
Neither reference can silently truncate the selected topology.

Each profile finds the real user, independently reads the native group set,
verifies both nested results and cycle deduplication, and checks a foreign DN
containing filter syntax as data. Each timed callback then awaits an actual
service bind and complete group traversal, checking the bounded projection.
Record exactly 100 latency samples and exclude 20 warmups. Finalization performs
a fresh native readback and clears private DNs and projected results. Count and
provider errors, partial results and late callbacks refuse completion.

Four isolated profiles retain ordinary STANDARD/DETAILED SDK exports with
diagnostic sampling1. No names, DNs, credentials or certificate material become
telemetry labels or report values. Separate coordinator observations and whole
supervised worker/descendant resources retain their existing non-overlapping
scope descriptions. The server and Python observer remain outside worker totals;
do not sum overlapping memory observations or infer per-request CPU allocation.

The finite whole-profile budget is 120 seconds; public deadlines and native
worker isolation remain unchanged. `fixtureGroupDepth: 2` describes the verified
fixture topology, not a sampled native search counter. Reports explicitly retain
`nativeSearchCountMeasured: false`, `measured: false` and `releaseGate: false`.
The direct SDK reference omits full public hostile-input capture, native child
isolation, IPC and lifecycle policy. No equivalent-policy overhead, AD staging,
STARTTLS timing, matched open-loop load, repeated campaign or one-hour acceptance
is established by this finite comparison.

`ARKENIVA_LDAP_GROUPS_TEST_DIRECTORY` retains bounded private test reports outside
the checkout. Default temporary evidence is removed. Owned directory services,
private PKI and child processes still require physical retirement by the runner.

CI runs the comparison against the same disposable OpenLDAP fixture on every
supported Node line. Its private mode-0700 evidence directory remains outside
the checkout. Pinned artifact upload retains numeric JSON observations for
fourteen days on success or failure; missing evidence fails the gate. Retained
failed observations remain `UNVERIFIED` and establish no passing performance.
