// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { mysqlQueryWindowWorkload } from '../mysql-query-window-workload.mjs';

const fixture = { marker: 'unit-only-bound-value', exact: '9007199254740993' };
const records = [
  {
    operation: 'queryOne',
    helperCalls: 2,
    warmupHelperCalls: 1,
    sampleCount: 2,
    rawLatency: { unit: 'batch-milliseconds', values: [1, 2] },
  },
];
/** Policy models only; actual TLS, driver and pool evidence belongs to integration. */
function model() {
  let calls = 0,
    transform = (value) => value;
  const pool = { active: 0, pendingAcquires: 0, observerFailures: 0, cleanupFailures: 0 };
  return {
    pool,
    calls: () => calls,
    transform: (next) => {
      transform = next;
    },
    service: {
      stats: () => pool,
      async queryOne(name, input) {
        assert.equal(name, 'main');
        assert.equal(input.bindings.marker, fixture.marker);
        calls++;
        return transform({
          text_value: fixture.marker,
          repeated: fixture.marker,
          exact_value: fixture.exact,
        });
      },
    },
  };
}

test('MySQL checked windows bound offers and reconcile every actual row before reporting', async () => {
  const f = model();
  for (const maxCalls of [0, 4801, 1.5])
    assert.throws(() => mysqlQueryWindowWorkload(f.service, fixture, { maxCalls }));
  const window = mysqlQueryWindowWorkload(f.service, fixture, { maxCalls: 3 }),
    check = window.validate('queryOne');
  assert.throws(() => window.validate('foreign'));
  for (let i = 0; i < 3; i++) check(await window.workload.queryOne());
  await assert.rejects(window.workload.queryOne());
  const result = await window.complete(records);
  assert.equal(result.checkedBoundQueries, 3);
  assert.equal(result.trackedCheckoutsDrained, true);
  assert.equal(result.activeCallbacks, 0);
  assert.equal(result.retainedPrivateResultsAfterCompletion, 0);
  assert.equal(f.calls(), 3);
  assert.doesNotMatch(JSON.stringify(result), /unit-only-bound-value/);
  await assert.rejects(window.workload.queryOne());
});

test('MySQL checked windows reject changed rows, unvalidated results, malformed records and occupied pools', async () => {
  for (const kind of [
    'changed',
    'unchecked',
    'malformed',
    'active',
    'pendingAcquires',
    'observerFailures',
    'cleanupFailures',
  ]) {
    const f = model(),
      window = mysqlQueryWindowWorkload(f.service, fixture),
      check = window.validate('queryOne');
    if (kind === 'changed') {
      f.transform((value) => ({ ...value, repeated: 8 }));
      await assert.rejects(window.workload.queryOne());
    } else
      for (let i = 0; i < 3; i++) {
        const result = await window.workload.queryOne();
        if (kind !== 'unchecked') check(result);
      }
    if (Object.hasOwn(f.pool, kind)) f.pool[kind] = 1;
    await assert.rejects(
      window.complete(kind === 'malformed' ? [{ ...records[0], sampleCount: 999 }] : records),
    );
    await assert.rejects(window.workload.queryOne());
    window.close();
  }
});

test('MySQL checked windows cannot queue or accept late rows after disposal', async () => {
  const f = model();
  let release, enter;
  const gate = new Promise((done) => {
      release = done;
    }),
    ready = new Promise((done) => {
      enter = done;
    });
  f.transform(async (value) => {
    enter();
    await gate;
    return value;
  });
  const window = mysqlQueryWindowWorkload(f.service, fixture);
  window.validate('queryOne');
  const pending = window.workload.queryOne();
  try {
    await ready;
    await assert.rejects(window.workload.queryOne());
    window.close();
    await assert.rejects(window.complete(records));
  } finally {
    release();
    await assert.rejects(pending);
    window.close();
  }
  assert.equal(f.calls(), 1);
});
