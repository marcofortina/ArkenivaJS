<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it> -->

# Checked HTTPS GraphQL depth refusals

Run `node tools/benchmark/graphql-depth.mjs --verify /absolute/new/output`
for untimed controls. Set `ARKENIVA_GRAPHQL_BENCHMARK_DISPOSABLE=1` and select
`--smoke` for one finite 100-sample, 20-warmup comparison per SDK profile.
The output must remain outside source Git under an existing private parent.
This separate entry point preserves the original three-scenario GraphQL smoke.

Both implementations use the existing signed issuer, verified HTTPS, owner-row
corpus and upstream GraphQL engine. The reviewed recursive relationship fixture
selects stock Mercurius `queryDepth: 4` for native execution and public framework
`maxDepth: 4` for protected execution. No validator or parser is reimplemented.
Two shallow authorized controls must execute actual relationship resolvers,
one for each tenant. Invalid signatures, missing credentials and a foreign
tenant are refused. A separate malformed document remains a negative control.

Each timed callback consumes the complete HTTPS response, checks the specific
depth refusal and requires unchanged customer/relationship/business counters.
Generic provider failures, another validation error or a successful data result
cannot qualify as a depth denial. Native error matching is limited to the exact
pinned Mercurius depth message and the reviewed depth range; the framework must
return `EK_GQL_COMPLEXITY`. Actual server receipts account for all seven controls
and all 120 warmup/measured callbacks. Warmups are excluded from raw latency.
Only two authorized customer and two relationship calls may execute per profile;
mutation, receipt and private-getter effects remain zero.

STANDARD uses ordinary SDK trace sampling 0.1 and DETAILED uses 1. Actual HTTP
parents and GraphQL children, their tenant/request parentage, private input
absence, exporter quality and physical cleanup remain checked. Timed runs record
separate coordinator, child resource/GC and supervised process-tree scopes.
Source hashes include the scenario, shared factories and the compiled TLS fixture.
`ARKENIVA_GRAPHQL_DEPTH_TEST_DIRECTORY` can retain the private integration receipts.

The direct-main CI checks run the same package integration script on all three
supported Node lines after the existing query/mutation comparison. The opt-in
is step-local. The test owns its fresh external 0700 directory; do not pre-create
that exact directory. Completed or failed JSON observations, including numeric
raw samples and scenario hashes, are retained for 14 days. Missing artifacts are
an error, and failed execution is never promoted by the upload step.

This measures the depth component of complexity denial. Weighted aliases/lists,
isolated parser CPU, complete native/framework policy equivalence, sustained
capacity, statistical overhead, five full campaigns, an hour soak and release
acceptance remain separate. CPU and latency include co-located HTTPS clients,
servers, authentication, parsing, response checking and observation overhead.
Shared imports are not a bare-native module footprint. Results stay marked
`measured:false` and `releaseGate:false`; unknown costs are not filled with zero.
