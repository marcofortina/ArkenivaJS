// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { runPureComparison } from './pure-comparison.mjs';
import { jsonWindowOperations } from './json-window-workload.mjs';
import { pureSustainedPlan } from './pure-sustained-policy.mjs';

const args = process.argv.slice(2);
const checkedWindow = ['--sustained-smoke', '--sustained-measure'].includes(args[0]);
const plan = checkedWindow ? pureSustainedPlan(args, jsonWindowOperations) : undefined;
if (plan) {
  assert.equal(plan.batchSize, 1, 'JSON offers require one checked operation result');
  assert.equal(
    process.env.ARKENIVA_JSON_WINDOW_DISPOSABLE,
    '1',
    'JSON windows require a disposable measurement environment',
  );
}
assert.ok(
  checkedWindow || (args.length === 2 && ['--verify', '--smoke'].includes(args[0])),
  'Use a declared JSON comparison mode with a fresh absolute external report directory',
);
const fixture = { marker: 'owned-json-private-value-π' };
await runPureComparison(
  {
    observeCoordinatorResources: checkedWindow || args[0] === '--smoke',
    scenarioId: 'json-native-schema-and-declarative-projection-verification',
    sustainedOperations: jsonWindowOperations,
    fixture: checkedWindow ? { ...fixture, checkedWindow: true } : fixture,
    privacyValues: Object.values(fixture),
    privacyField: 'inputOccurrences',
    worker: new URL('./json-worker.mjs', import.meta.url),
    superviseProcessTree: true,
    ...(checkedWindow
      ? { resourceProfile: 'sustained', profileTimeoutMs: plan.measured ? 300000 : 30000 }
      : {}),
    inputs: {
      nativeBackend: 'Node JSON and ajv@8.20.0 Draft 2020-12 with the same reviewed equality patch',
      operations: ['parse', 'stringify', 'validate', 'transform'],
      mappingGrammarVersion: '1.0.0',
      concurrency: 1,
      samplesPerOperation: 100,
      warmupIterations: 20,
    },
    observationCoverage:
      'Actual native/public JSON parse, serialization, schema validation and one approved declarative projection in four isolated profiles. Every measured and warmup result is independently checked after timing, with exact completion counts and unchanged input. Whole Node lifecycle CPU includes worker threads, verification, completion checks and cleanup; real SDK exports exclude source payloads.',
    limitations:
      'Bounded valid corpus and one fixed projection using native JSON/Ajv plus ordinary explicit application projection. The native baseline does not reimplement the versioned mapping grammar and omits framework hostile-object capture, interpreter limits, worker isolation, deadlines and lifecycle policy. Measured-window process resources and supervised whole-lifecycle observations have distinct scopes; sampled summed RSS is not unique physical RAM or an exact peak. No arbitrary-mapping equivalence, calibrated dedicated-runner budget, five repetitions or one-hour soak acceptance.',
  },
  args,
);
