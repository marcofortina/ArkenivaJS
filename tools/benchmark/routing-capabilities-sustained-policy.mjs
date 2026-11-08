// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { routingSustainedPlan } from './routing-sustained-policy.mjs';

export const capabilityModes = Object.freeze(['BASELINE', 'FRAMEWORK', 'STANDARD', 'DETAILED']);
export function capabilityPlan(args) {
  let visible;
  const forwarded = [args[0]];
  for (let index = 1; index < args.length; index += 2) {
    if (args[index] === '--visible') {
      assert.equal(visible, undefined);
      assert.match(args[index + 1], /^(0|10|100|1000)$/);
      visible = Number(args[index + 1]);
    } else {
      assert.ok(['--output', '--rate', '--concurrency'].includes(args[index]));
      forwarded.push(args[index], args[index + 1]);
    }
  }
  assert.notEqual(visible, undefined);
  const plan = routingSustainedPlan([...forwarded, '--scenario', 'capability-discovery']);
  return Object.freeze({ ...plan, visible });
}

export function capabilityMetadata(metadata, observations = {}) {
  const result = observations.result ?? observations.steady?.result,
    resource = observations.resource ?? observations.steady?.resource;
  return {
    ...metadata,
    scenarioId: 'tenant-capabilities-visible-count-fixed-offer',
    status: 'UNVERIFIED',
    sampleCount: 0,
    runIterationCount: 1,
    percentiles: result?.latencyMs ?? null,
    throughput: result?.throughputOpsPerSecond ?? null,
    errorRate: result?.errorRate ?? null,
    cpuDelta: resource?.cpuDeltaMicros ?? null,
    rssStatistics: resource?.memoryBytes ?? null,
    queueDropCount: result
      ? { scheduler: result.schedulingDrops, saturation: result.saturationDrops }
      : null,
    measurementCoverage: {
      window:
        'Co-located actual HTTPS client/server, full-list validation, fixed-offer scheduler and raw recording/drain; resource endpoints precede bounded GC drain',
      supervisor:
        'Complete owned worker process lifecycle including shared module preload, setup, verification, exports and physical retirement; excludes issuer/collector parent',
      unsupported: [
        'independent lookup/auth CPU or spans',
        'per-tenant resources',
        'memory per1000 bindings',
        'upstream pool pressure',
        'native complete policy equivalence',
        'bare-upstream-only preload footprint',
        'broker/SQL I/O',
      ],
    },
    ...observations,
    classification:
      metadata.planKind === 'measure' ? 'DECLARED_CONTROLLED_CAMPAIGN' : 'FUNCTIONAL_PROBE',
    measured: metadata.planKind === 'measure',
    timed: observations.timed ?? false,
    releaseGate: false,
  };
}
