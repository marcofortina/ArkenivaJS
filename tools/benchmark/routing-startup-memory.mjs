// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { assertStartupCase, startupCases } from './routing-startup-policy.mjs';

export const startupMemoryFields = Object.freeze([
  'rss',
  'heapTotal',
  'heapUsed',
  'external',
  'arrayBuffers',
]);

function assertMemory(value) {
  assert.ok(value && typeof value === 'object');
  assert.deepEqual(Object.keys(value).sort(), [...startupMemoryFields].sort());
  for (const field of startupMemoryFields)
    assert.ok(Number.isSafeInteger(value[field]) && value[field] >= 0);
}

/** Observe actual process endpoints without forcing GC or retaining application objects. */
export function captureStartupMemory() {
  const value = process.memoryUsage();
  assertMemory(value);
  return value;
}

/** Compare only complete matched startup cases; signed differences retain allocator/GC noise. */
export function summarizeStartupMemory(rows) {
  assert.ok(Array.isArray(rows) && rows.length === startupCases.length);
  const context = rows[0],
    valid = new Map(),
    seen = new Set();
  assert.match(context.nodeVersion, /^v\d+\.\d+\.\d+$/);
  assert.match(context.gitSha, /^[a-f0-9]{40}$/);
  assert.equal(typeof context.workingTreeDirty, 'boolean');
  assert.ok(context.sourceFilesSha256 && Object.keys(context.sourceFilesSha256).length > 0);
  for (const hash of Object.values(context.sourceFilesSha256)) assert.match(hash, /^[a-f0-9]{64}$/);
  for (const row of rows) {
    assert.equal(row.accepted, true, 'An unaccepted startup cannot qualify memory evidence');
    assert.equal(row.cleanupComplete, true);
    assert.equal(row.nodeVersion, context.nodeVersion);
    assert.equal(row.gitSha, context.gitSha);
    assert.equal(row.workingTreeDirty, context.workingTreeDirty);
    assert.deepEqual(row.sourceFilesSha256, context.sourceFilesSha256);
    assertStartupCase(row.scenario);
    const key = [row.scenario.mode, row.scenario.bindings, row.scenario.snapshot].join(':');
    assert.equal(seen.has(key), false, 'Startup memory cases must be distinct');
    seen.add(key);
    for (const phase of ['beforeDataset', 'afterDataset', 'afterConfiguration', 'afterCleanup'])
      assertMemory(row.memoryEndpoints?.[phase]);
    if (row.scenario.snapshot !== 'valid') {
      assert.equal(row.memoryEndpoints.afterReady, null);
      assert.equal(row.memoryEndpoints.afterFirstResponse, null);
      continue;
    }
    assertMemory(row.memoryEndpoints.afterReady);
    assertMemory(row.memoryEndpoints.afterFirstResponse);
    valid.set(row.scenario.mode + ':' + row.scenario.bindings, row);
  }
  const comparisons = [];
  for (const mode of ['BASELINE', 'FRAMEWORK']) {
    const reference = valid.get(mode + ':1');
    assert.ok(reference, 'A matched one-binding process is required');
    for (const bindings of [100, 10000]) {
      const current = valid.get(mode + ':' + bindings);
      assert.ok(current, 'Both reviewed larger registries are required');
      const byteDifferences = {};
      for (const field of startupMemoryFields) {
        const referenceActivation =
            reference.memoryEndpoints.afterReady[field] -
            reference.memoryEndpoints.afterDataset[field],
          currentActivation =
            current.memoryEndpoints.afterReady[field] - current.memoryEndpoints.afterDataset[field],
          additionalActivation = currentActivation - referenceActivation;
        assert.ok(Number.isSafeInteger(additionalActivation));
        byteDifferences[field] = {
          referenceActivation,
          currentActivation,
          additionalActivation,
          per1000AdditionalBindings: (additionalActivation * 1000) / (bindings - 1),
        };
      }
      comparisons.push({
        mode,
        referenceBindings: 1,
        bindings,
        additionalBindings: bindings - 1,
        byteDifferences,
      });
    }
  }
  return {
    status: 'DESCRIPTIVE_SINGLE_OBSERVATION',
    unit: 'bytes',
    comparisons,
    forcedGc: false,
    sampleCountPerSizeAndMode: 1,
    confidenceInterval: null,
    retainedObjectAttribution: null,
    frameworkMinusNativeOverhead: null,
    releaseGate: false,
    scope:
      'Signed difference of READY-minus-after-dataset process memory endpoints against the same-mode one-binding process, normalized per1000 additional bindings; includes application configuration, validation, indexes, listeners and allocator/GC noise. Shared corpus/owner data remain live but their construction precedes both activation endpoints. RSS/heap/external/arrayBuffers overlap and must not be summed.',
  };
}
