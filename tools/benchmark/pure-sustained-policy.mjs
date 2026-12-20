// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { resolve, isAbsolute } from 'node:path';
import { performance } from 'node:perf_hooks';
import { csrfOffers, qualifyingCsrfLoad } from './csrf-policy.mjs';

const operationPattern = /^[A-Za-z][A-Za-z0-9._-]{0,63}$/;

/** Select one declared operation; the caller must bind it to its trusted adapter. */
export function pureSustainedPlan(args, operations) {
  assert.ok(Array.isArray(operations) && operations.length > 0 && operations.length <= 64);
  assert.ok(new Set(operations).size === operations.length);
  assert.ok(operations.every((name) => typeof name === 'string' && operationPattern.test(name)));
  assert.ok(Array.isArray(args) && args.length === 9);
  assert.ok(['--sustained-smoke', '--sustained-measure'].includes(args[0]));
  const settings = new Map();
  for (let index = 1; index < args.length; index += 2) {
    assert.ok(['--operation', '--rate', '--batch', '--output'].includes(args[index]));
    assert.ok(!settings.has(args[index]) && typeof args[index + 1] === 'string');
    settings.set(args[index], args[index + 1]);
  }
  const operation = settings.get('--operation'),
    output = settings.get('--output');
  const rate = Number(settings.get('--rate')),
    batchSize = Number(settings.get('--batch'));
  assert.ok(operations.includes(operation));
  assert.ok(
    Number.isSafeInteger(rate) &&
      rate >= 1 &&
      rate <= 20 &&
      String(rate) === settings.get('--rate'),
  );
  assert.ok(
    Number.isSafeInteger(batchSize) &&
      batchSize >= 1 &&
      batchSize <= 256 &&
      String(batchSize) === settings.get('--batch'),
  );
  assert.ok(typeof output === 'string' && isAbsolute(output) && resolve(output) === output);
  const measured = args[0] === '--sustained-measure';
  return Object.freeze({
    operation,
    output,
    rate,
    batchSize,
    measured,
    warmupSeconds: measured ? 60 : 1,
    steadySeconds: measured ? 180 : 2,
  });
}

/** Retain batch timings, never helper results; validation remains outside the inner timer. */
export async function pureBatchOffers(
  work,
  validate,
  { rate, batchSize, seconds, asynchronous = false, asynchronousValidation = false },
  dependencies = {},
) {
  assert.equal(typeof work, 'function');
  assert.equal(typeof validate, 'function');
  assert.ok(Number.isSafeInteger(rate) && rate >= 1 && rate <= 20);
  assert.ok(Number.isSafeInteger(batchSize) && batchSize >= 1 && batchSize <= 256);
  assert.ok([1, 2, 60, 180].includes(seconds));
  assert.equal(typeof asynchronous, 'boolean');
  assert.equal(typeof asynchronousValidation, 'boolean');
  const now = dependencies.now ?? (() => performance.now()),
    results = new Array(batchSize),
    observations = [];
  let callsStarted = 0,
    callsCompleted = 0,
    resultsValidated = 0;
  const record = await csrfOffers(
    async () => {
      const began = now();
      let completed = 0,
        validated = 0,
        innerElapsedMs,
        failed = true;
      try {
        for (let index = 0; index < batchSize; index++) {
          callsStarted++;
          const value = asynchronous ? await work() : work();
          if (value && typeof value.then === 'function') {
            // Keep ownership until an incorrectly declared asynchronous call retires.
            await Promise.resolve(value).catch(() => undefined);
            throw new Error('A synchronous helper cannot leave an unresolved result');
          }
          results[index] = value;
          completed++;
          callsCompleted++;
        }
        innerElapsedMs = now() - began;
        // The fixed result vector bounds retention and consumes every actual return value.
        for (let index = 0; index < batchSize; index++) {
          let checked = validate(results[index], index);
          if (checked && typeof checked.then === 'function') {
            if (!asynchronousValidation) {
              await Promise.resolve(checked).catch(() => undefined);
              throw new Error('Result validation must be synchronous unless explicitly declared');
            }
            checked = await checked;
          }
          assert.ok(
            checked === undefined || checked === true,
            'A result check must reject invalid output',
          );
          validated++;
          resultsValidated++;
        }
        failed = false;
      } finally {
        observations.push({
          innerElapsedMs: innerElapsedMs ?? now() - began,
          completedCalls: completed,
          validatedResults: validated,
          error: failed,
        });
        results.fill(undefined);
      }
    },
    rate,
    seconds,
    1,
    dependencies,
  );
  assert.equal(observations.length, record.completed + record.errors);
  return {
    ...record,
    batchSize,
    callsStarted,
    callsCompleted,
    resultsValidated,
    innerBatchObservations: observations,
    rawLatencyUnit: 'end-to-end-batch-milliseconds',
    innerLatencyUnit: 'operation-batch-milliseconds',
    validationOutsideInnerTiming: true,
    asynchronousValidation,
    maximumRetainedResultCount: batchSize,
    individualOperationTailLatencyObserved: false,
  };
}

/** Batch averages cannot establish individual-operation percentiles or a release budget. */
export function qualifyPureBatchOffers(record, { rate, batchSize, seconds }) {
  assert.ok(Number.isSafeInteger(rate) && rate >= 1 && rate <= 20);
  assert.ok(Number.isSafeInteger(batchSize) && batchSize >= 1 && batchSize <= 256);
  assert.ok([1, 2, 60, 180].includes(seconds));
  assert.equal(record.offeredRatePerSecond, rate);
  assert.equal(record.batchSize, batchSize);
  assert.equal(record.concurrency, 1);
  assert.equal(record.offered, rate * seconds);
  assert.ok(Number.isFinite(record.elapsedMs) && record.elapsedMs >= seconds * 1000);
  assert.equal(
    qualifyingCsrfLoad(record),
    true,
    'Pure helper offers have errors or discarded slots',
  );
  assert.equal(record.rawLatencyMs.length, record.completed);
  assert.equal(record.innerBatchObservations.length, record.completed);
  assert.equal(record.callsStarted, record.offered * batchSize);
  assert.equal(record.callsCompleted, record.callsStarted);
  assert.equal(record.resultsValidated, record.callsCompleted);
  for (const value of record.rawLatencyMs) assert.ok(Number.isFinite(value) && value >= 0);
  for (const observation of record.innerBatchObservations) {
    assert.equal(observation.error, false);
    assert.equal(observation.completedCalls, batchSize);
    assert.equal(observation.validatedResults, batchSize);
    assert.ok(Number.isFinite(observation.innerElapsedMs) && observation.innerElapsedMs >= 0);
  }
  assert.equal(record.maximumRetainedResultCount, batchSize);
  assert.equal(record.validationOutsideInnerTiming, true);
  assert.equal(record.individualOperationTailLatencyObserved, false);
}

/** Export only qualified steady batches. One admission slot preserves observation order. */
export function pureBatchCsv(plan, profiles) {
  const { operation, rate, batchSize, steadySeconds, measured } = plan;
  assert.equal(typeof operation, 'string');
  assert.match(operation, operationPattern);
  assert.equal(typeof measured, 'boolean');
  assert.equal(steadySeconds, measured ? 180 : 2);
  const modes = new Set(['BASELINE', 'FRAMEWORK', 'STANDARD', 'DETAILED']);
  assert.equal(profiles.length, modes.size);
  const rows = [
    'mode,operation,measured,releaseGate,batch,operationsPerBatch,innerBatchMs,endToEndBatchMs',
  ];
  for (const profile of profiles) {
    assert.ok(modes.delete(profile.mode), 'Expected one profile per comparison mode');
    assert.equal(profile.measured, measured);
    assert.equal(profile.records.length, 1);
    const [record] = profile.records;
    const { loadProfile: load, rawLatency } = record;
    qualifyPureBatchOffers(load, { rate, batchSize, seconds: steadySeconds });
    assert.equal(record.operation, operation);
    assert.equal(record.measured, measured);
    assert.equal(record.releaseGate, false);
    assert.equal(record.operationsPerBatch, batchSize);
    assert.equal(record.helperCalls, load.callsCompleted);
    assert.equal(record.sampleCount, load.completed);
    assert.equal(rawLatency.unit, 'batch-milliseconds');
    assert.equal(rawLatency.values.length, load.completed);
    for (let i = 0; i < load.completed; i++) {
      const inner = load.innerBatchObservations[i].innerElapsedMs;
      assert.equal(rawLatency.values[i], inner);
      rows.push(
        [
          profile.mode,
          operation,
          measured,
          false,
          i + 1,
          batchSize,
          inner,
          load.rawLatencyMs[i],
        ].join(','),
      );
    }
  }
  return rows.join('\n') + '\n';
}
