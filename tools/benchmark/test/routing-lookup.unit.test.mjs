// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  lookupBatch,
  lookupBatchSize,
  lookupSamples,
  lookupWarmupSamples,
  lookupDistribution,
  lookupModes,
} from '../routing-lookup-policy.mjs';

test('Lookup batches consume alternating actors and validate every hit or absence without hidden callbacks', () => {
  const actors = [{ id: 0 }, { id: 1 }],
    expected = actors.map((actor) =>
      Object.freeze({
        operationId: 'owned.read',
        implementationId: 'installed-' + actor.id,
        revision: 'owned',
        activationGeneration: 7,
        kind: 'handler',
      }),
    );
  for (const present of [true, false]) {
    const selected = [],
      batch = lookupBatch(
        (operationId, tenant) => {
          assert.equal(operationId, 'owned.read');
          selected.push(tenant.id);
          return present ? Object.freeze({ ...expected[tenant.id] }) : null;
        },
        'owned.read',
        actors,
        present ? expected : null,
      );
    assert.equal(batch.work(), lookupBatchSize);
    assert.deepEqual(
      selected,
      Array.from({ length: lookupBatchSize }, (_, index) => index % 2),
    );
    assert.deepEqual(batch.counts, {
      callbacks: 1,
      lookups: lookupBatchSize,
      matched: lookupBatchSize,
    });
  }
  assert.deepEqual([...lookupModes].sort(), ['BASELINE', 'FRAMEWORK']);
  assert.ok(Object.isFrozen(lookupModes));
});

test('Distribution refuses dropped, malformed or mismatched observations and never fabricates lookup quantiles', () => {
  const samples = Array.from({ length: lookupSamples }, (_, index) => index),
    callbacks = lookupSamples + lookupWarmupSamples,
    counts = {
      callbacks,
      lookups: callbacks * lookupBatchSize,
      matched: callbacks * lookupBatchSize,
    };
  const result = lookupDistribution(samples, counts);
  assert.equal(result.p50, 499.5);
  assert.equal(result.p95, 949.05);
  assert.equal(result.max, 999);
  assert.equal(result.individualLookupPercentiles, null);
  assert.equal(result.unit, 'milliseconds-per-256-lookup-batch');
  for (const value of [
    samples.slice(1),
    [...samples.slice(1), NaN],
    [...samples.slice(1), Infinity],
    [...samples.slice(1), -1],
  ])
    assert.throws(() => lookupDistribution(value, counts));
  for (const key of Object.keys(counts))
    assert.throws(() => lookupDistribution(samples, { ...counts, [key]: counts[key] - 1 }));
  const expected = Object.freeze({
    operationId: 'owned.read',
    implementationId: 'installed',
    revision: 'owned',
    activationGeneration: 7,
    kind: 'handler',
  });
  const bad = lookupBatch(
    () => ({ revision: 'wrong' }),
    'owned.read',
    [{}, {}],
    [expected, expected],
  );
  for (let index = 0; index < callbacks; index++) bad.work();
  assert.equal(bad.counts.matched, 0);
  assert.throws(() => lookupDistribution(samples, bad.counts));
  assert.throws(bad.work);
  for (const field of Object.keys(expected)) {
    const fault = lookupBatch(
      () => Object.freeze({ ...expected, [field]: 'incorrect' }),
      'owned.read',
      [{}, {}],
      [expected, expected],
    );
    assert.equal(fault.work(), 0, 'Every resolution field must contribute to the match count');
  }
  const mutable = lookupBatch(
    () => ({ ...expected }),
    'owned.read',
    [{}, {}],
    [expected, expected],
  );
  assert.equal(mutable.work(), 0);
});

test('Individual observations alternate authenticated actors across callbacks and retain their own quantiles', () => {
  const actors = [{ id: 0 }, { id: 1 }],
    expected = actors.map((actor) =>
      Object.freeze({
        operationId: 'owned.read',
        implementationId: 'installed-' + actor.id,
        revision: 'owned',
        activationGeneration: 7,
        kind: 'handler',
      }),
    ),
    callbacks = lookupSamples + lookupWarmupSamples;
  for (const present of [true, false]) {
    const selected = [],
      batch = lookupBatch(
        (operationId, actor) => {
          assert.equal(operationId, 'owned.read');
          selected.push(actor.id);
          return present ? Object.freeze({ ...expected[actor.id] }) : null;
        },
        'owned.read',
        actors,
        present ? expected : null,
        1,
      );
    for (let index = 0; index < callbacks; index++) assert.equal(batch.work(), 1);
    assert.deepEqual(
      selected,
      Array.from({ length: callbacks }, (_, index) => index % 2),
    );
    assert.deepEqual(batch.counts, { callbacks, lookups: callbacks, matched: callbacks });
    const samples = Array.from({ length: lookupSamples }, (_, index) => index),
      result = lookupDistribution(samples, batch.counts, 1);
    assert.equal(result.unit, 'milliseconds-per-lookup');
    assert.deepEqual(result.individualLookupPercentiles, {
      p50: 499.5,
      p95: 949.05,
      p99: 989.01,
      max: 999,
    });
    for (const key of Object.keys(batch.counts))
      assert.throws(() =>
        lookupDistribution(samples, { ...batch.counts, [key]: callbacks - 1 }, 1),
      );
    assert.throws(batch.work);
  }
});

test('Lookup sampling rejects unsupported batch sizes instead of inventing observation units', () => {
  const counts = { callbacks: 1100, lookups: 1100, matched: 1100 },
    samples = Array(lookupSamples).fill(1);
  for (const size of [0, 2, 255, 257, -1, NaN, Infinity, '1', null]) {
    assert.throws(() => lookupBatch(() => null, 'missing', [{}, {}], null, size));
    assert.throws(() => lookupDistribution(samples, counts, size));
  }
});
