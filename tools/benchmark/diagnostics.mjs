// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import { runPureComparison } from './pure-comparison.mjs';
import assert from 'node:assert/strict';
import { pureSustainedPlan } from './pure-sustained-policy.mjs';
const args = process.argv.slice(2);
if (['--sustained-smoke', '--sustained-measure'].includes(args[0]))
  assert.equal(
    pureSustainedPlan(args, ['snapshot']).batchSize,
    1,
    'Diagnostic offers require exactly one snapshot',
  );
await runPureComparison(
  {
    scenarioId: 'diagnostics-process-comparison',
    observeCoordinatorResources: true,
    sustainedOperations: ['snapshot'],
    fixture: {},
    privacyValues: [],
    privacyField: 'inputOccurrences',
    worker: new URL('./diagnostics-worker.mjs', import.meta.url),
    inputs: {
      operations: ['snapshot'],
      nativeBackend: 'Node process.cpuUsage/process.memoryUsage/node:perf_hooks',
      eventLoopUtilization: true,
      eventLoopDelayHistogram: false,
      concurrency: 1,
    },
    observationCoverage:
      'Actual process snapshots in four isolated diagnostic profiles; no artificial per-call observations and no request/tenant resource attribution. No application input corpus is present.',
    limitations:
      'Process CPU is cumulative and RSS/heap are instantaneous. Interval event-loop utilization is not compared between different processes. Histogram collection, startup/shutdown, repeated campaigns, one-hour soak and release performance budgets are outside this functional comparison.',
  },
  args,
);
