// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { runPureComparison } from './pure-comparison.mjs';
import { compressionFixture } from './compression-workload.mjs';
import { compressionWindowOperations } from './compression-window-workload.mjs';
import { pureSustainedPlan } from './pure-sustained-policy.mjs';
const args = process.argv.slice(2);
const checkedWindow = ['--sustained-smoke', '--sustained-measure'].includes(args[0]);
const plan = checkedWindow ? pureSustainedPlan(args, compressionWindowOperations) : undefined;
if (plan) assert.equal(plan.batchSize, 1, 'Compression offers require one completed stream');
assert.ok(
  checkedWindow || (args.length === 2 && ['--verify', '--smoke'].includes(args[0])),
  'Use a declared compression comparison mode with a fresh absolute external report directory',
);
const measured = args[0] === '--smoke';
if (measured || checkedWindow)
  assert.equal(
    process.env.ARKENIVA_COMPRESSION_BENCHMARK_DISPOSABLE,
    '1',
    'Compression measurements require an explicitly disposable runner',
  );
await runPureComparison({
  scenarioId: 'compression-native-functional-comparison',
  observeCoordinatorResources: measured || checkedWindow,
  sustainedOperations: compressionWindowOperations,
  superviseProcessTree: true,
  ...(checkedWindow
    ? { resourceProfile: 'sustained', profileTimeoutMs: plan.measured ? 300000 : 30000 }
    : {}),
  fixture: checkedWindow ? { ...compressionFixture, checkedWindow: true } : compressionFixture,
  privacyValues: Object.values(compressionFixture),
  privacyField: 'inputOccurrences',
  worker: new URL('./compression-worker.mjs', import.meta.url),
  inputs: {
    operations: ['gzip', 'gunzip', 'createZip', 'iterateZip'],
    nativeBackend: 'Node zlib,fflate0.8.3,yauzl3.4.0',
    fixedFiniteCorpus: true,
    samplingSupported: true,
    measuredScenarios: ['gzip-validated-byte-stream', 'gunzip-validated-byte-stream'],
    measuredSamplesPerScenario: measured ? 100 : null,
    warmupCallbacksPerScenario: measured ? 20 : null,
    zipTimingSupported: false,
    pressureProbeUncompressedBytesPerDirection: measured ? 8388608 : null,
    pressureConsumerHoldMs: measured ? 50 : null,
    traceSamplingRatio: {
      BASELINE: 0,
      FRAMEWORK: 0,
      STANDARD: checkedWindow ? 0.1 : 1,
      DETAILED: 1,
    },
    completedStreamsRequired: true,
    concurrency: 1,
  },
  observationCoverage: checkedWindow
    ? 'Actual completed GZIP/GUNZIP byte streams in four fixed-offer profiles. Every returned observation reconciles input/output bytes, digest validation, ratio and source retirement. Bounded numeric first-byte, stream-completion and validation timings exclude payloads. STANDARD/DETAILED sampling is .1/1; legacy pressure probes remain separate.'
    : 'Actual completed GZIP/ZIP streams and native interoperability in four isolated profiles. Actual SDK operation metrics checked without contents or archive entry names. Explicit smoke retains actual Tinybench GZIP/GUNZIP stream samples, first byte and exact compressed/uncompressed byte/ratio/digest counters. Separate8MiB lazy pressure probes require actual stalled producers before EOF, resumed full semantic integrity and physical own-stream retirement. Own-readable queues remain distinct from unknown internal codec buffers. All profiles use supervised lifecycle resources; STANDARD and DETAILED both use diagnostic sampling1.',
  limitations: checkedWindow
    ? 'Fixed valid corpus; the native baseline omits framework limits, policy and cancellation checks. Stream samples include existing input/output hashing and semantic validation; these checks are not raw codec-only timings. Worker windows and supervised lifecycle resources differ. No ZIP timing, opaque-buffer, exact peak-memory, calibrated overhead/capacity, repeated campaign, soak or release claim.'
    : 'Bounded valid-corpus component evidence only. Bare ZIP creation buffers the finite fixture and omits framework archive safety policy. Small stream observations and raw timing include explicitly disclosed fixture/validation overhead; probe upstream gzip or native post-pause decoder work is separate and included in lifecycle resources. Opaque internal buffer bytes remain null; sampled process RSS is not exact peak RAM. STANDARD uses diagnostic sampling1 rather than normal production sampling. ZIP timing remains explicitly unsupported. No corrupt/untrusted archive equivalence, full policy-equivalent overhead, calibrated throughput/memory budget, five repeats or soak acceptance.',
});
