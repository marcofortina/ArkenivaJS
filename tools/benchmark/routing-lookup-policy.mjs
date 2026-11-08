// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { quantile, runOrder } from './http-analysis.mjs';

export const lookupBatchSize = 256;
export const lookupSamples = 1000;
export const lookupWarmupSamples = 100;
export const lookupModes = Object.freeze(
  runOrder(1, 137)
    .map(({ mode }) => mode)
    .filter((mode) => ['BASELINE', 'FRAMEWORK'].includes(mode)),
);

/** Every observed result contributes to a reconciled checksum; no callback result is discarded. */
export function lookupBatch(resolve, operationId, tenants, expected, batchSize = lookupBatchSize) {
  assert.ok([1, lookupBatchSize].includes(batchSize), 'Select individual lookups or fixed batches');
  assert.equal(typeof resolve, 'function');
  assert.equal(tenants.length, 2);
  if (expected !== null) assert.equal(expected.length, 2);
  const counts = { callbacks: 0, lookups: 0, matched: 0 };
  return {
    counts,
    work() {
      assert.ok(counts.callbacks < lookupSamples + lookupWarmupSamples);
      let matched = 0;
      for (let index = 0; index < batchSize; index++) {
        const tenantIndex = (counts.lookups + index) % 2;
        const value = resolve(operationId, tenants[tenantIndex]);
        const reference = expected?.[tenantIndex];
        if (
          expected === null
            ? value === null
            : value?.operationId === reference.operationId &&
              value.implementationId === reference.implementationId &&
              value.revision === reference.revision &&
              value.activationGeneration === reference.activationGeneration &&
              value.kind === reference.kind &&
              Object.isFrozen(value)
        )
          matched++;
      }
      counts.callbacks++;
      counts.lookups += batchSize;
      counts.matched += matched;
      return matched;
    },
  };
}

/** Individual quantiles require individual observations; never divide batch quantiles. */
export function lookupDistribution(values, counts, batchSize = lookupBatchSize) {
  assert.ok([1, lookupBatchSize].includes(batchSize));
  assert.ok(Array.isArray(values) && values.length === lookupSamples);
  assert.ok(values.every((value) => Number.isFinite(value) && value >= 0));
  const callbacks = lookupSamples + lookupWarmupSamples;
  assert.deepEqual(counts, {
    callbacks,
    lookups: callbacks * batchSize,
    matched: callbacks * batchSize,
  });
  const quantiles = {
    p50: quantile(values, 0.5),
    p95: quantile(values, 0.95),
    p99: quantile(values, 0.99),
    max: Math.max(...values),
  };
  return {
    unit: batchSize === 1 ? 'milliseconds-per-lookup' : 'milliseconds-per-256-lookup-batch',
    ...quantiles,
    individualLookupPercentiles: batchSize === 1 ? { ...quantiles } : null,
  };
}
