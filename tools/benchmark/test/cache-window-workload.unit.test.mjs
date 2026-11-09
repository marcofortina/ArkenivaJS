// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { cacheWindowWorkload } from '../cache-window-workload.mjs';

function unitStore({ falseDelete = false, wrongValue = false } = {}) {
  // This unit double checks callback/readback guards, never Redis, TLS or performance.
  const rows = new Map(),
    physical = (key) => 'unit:' + key;
  return {
    rows,
    physical,
    cache: {
      async set(key, value) {
        rows.set(physical(key), JSON.stringify({ schemaVersion: 1, value }));
      },
      async get(key) {
        return wrongValue ? { unexpected: true } : JSON.parse(rows.get(physical(key))).value;
      },
      async delete(key) {
        return falseDelete ? true : rows.delete(physical(key));
      },
    },
    inspect: () => ({ isReady: true, get: async (key) => rows.get(key) ?? null }),
  };
}
const operation = 'roundtrip',
  fixture = { marker: 'unit-private-cache-value' },
  record = { operation, helperCalls: 2, warmupHelperCalls: 1 };

test('Checked cache windows require validated acknowledged roundtrips and bounded completion', async () => {
  const service = unitStore();
  for (const maxCalls of [0, 4801, 1.5])
    assert.throws(() => cacheWindowWorkload(service, fixture, { maxCalls }));
  const active = cacheWindowWorkload(service, fixture, { maxCalls: 3 });
  await assert.rejects(active.workload.roundtrip());
  assert.throws(() => active.validate('unknown'));
  const check = active.validate(operation);
  for (let index = 0; index < 3; index++) {
    const result = await active.workload.roundtrip();
    assert.throws(() => check(false));
    check(result);
  }
  await assert.rejects(active.workload.roundtrip());
  const observed = await active.complete([record]);
  assert.equal(observed.actualCompletedRoundtrips, 3);
  assert.equal(observed.checkedRoundtrips, 3);
  assert.equal(observed.acknowledgedCacheCalls, 9);
  assert.equal(observed.independentAbsentKeyReadbacks, 4);
  assert.equal(observed.nativeRedisReady, true);
  assert.equal(observed.activeCallbacks, 0);
  assert.equal(observed.retainedPrivateResultsAfterCompletion, 0);
  assert.equal(service.rows.size, 0);
  await assert.rejects(active.complete([record]));
  await assert.rejects(active.workload.roundtrip());
});

test('Wrong decoded values and unvalidated callbacks cannot complete cache windows', async () => {
  const wrong = cacheWindowWorkload(unitStore({ wrongValue: true }), fixture);
  wrong.validate(operation);
  await assert.rejects(wrong.workload.roundtrip());
  await assert.rejects(wrong.complete([record]));
  const unchecked = cacheWindowWorkload(unitStore(), fixture);
  unchecked.validate(operation);
  for (let i = 0; i < 3; i++) await unchecked.workload.roundtrip();
  await assert.rejects(unchecked.complete([record]));
});

test('A claimed deletion cannot hide residual native state from completion readback', async () => {
  const service = unitStore({ falseDelete: true }),
    active = cacheWindowWorkload(service, fixture),
    check = active.validate(operation);
  for (let i = 0; i < 3; i++) check(await active.workload.roundtrip());
  assert.equal(service.rows.size, 1);
  await assert.rejects(active.complete([record]));
  service.rows.clear();
});
