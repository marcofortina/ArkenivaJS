<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it> -->

# Shared pure comparison qualification

The shared `pure-comparison.mjs` and `pure-worker.mjs` accept only `--verify`
and `--smoke`. Both produce `classification: "FUNCTIONAL_PROBE"`,
`measured: false` and `releaseGate: false`.

`timed` is separate: it is true only when smoke returned nonzero sample
records, and false for verification. The worker's internal `measure` input
continues to select exactly the same Tinybench work, warmup, raw retention,
resource collection and `adapter.complete` checks. A false report qualification
never disables those branches or their quality, capacity, privacy and lifecycle
gates. Parent qualification does not trust a legacy worker's `measured` label;
it uses the completed sample records while preserving their values.

This change applies to newly generated shared-helper reports. Existing private
artifacts retain their original bytes, hashes, source identity and historical
flag conventions. Their actual timings remain observations; this update does
not grant or remove a historical release decision. Dedicated HTTP/MFA,
sustained GraphQL/routing/security, local exploration and independent protocol
observer qualification require separately reviewed follow-up batches.

The new test CLI uses real public application/telemetry APIs in four isolated
profiles. Each smoke profile executes 20 warmup plus 100 sampled callbacks and
retains exactly 100 raw latency samples. Successful verification executes no
sampled callbacks. Actual SDK exports, private report ownership and independent
plugin/native close receipts are checked. Deliberately failed callbacks,
excessive iteration budgets and an actual HTTP500 privacy refusal must fail;
none can be accepted because the report says `measured:false`.

Run focused checks using a supported Node runtime:

```sh
node --test --test-concurrency=1 tools/benchmark/test/pure-classification.integration.test.mjs tools/benchmark/test/pure-worker-counting.unit.test.mjs tools/benchmark/test/pure-worker-gc.unit.test.mjs
```

No normal workload, library version, sampling ratio, deadline, resource window,
calibration budget, repetition count or deferred soak policy changes here.
