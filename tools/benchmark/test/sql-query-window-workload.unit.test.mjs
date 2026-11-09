// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { sqlQueryWindowWorkload } from '../sql-query-window-workload.mjs';

const fixture = { marker: 'unit-only-bound-value' };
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
  const pool = { waitingCount: 0, idleCount: 1, totalCount: 1 };
  return {
    pool,
    calls: () => calls,
    transform: (next) => {
      transform = next;
    },
    service: {
      native: () => pool,
      async queryOne(name, input) {
        assert.equal(name, 'main');
        assert.equal(input.bindings.marker, fixture.marker);
        calls++;
        return transform({ value: 7, text_value: fixture.marker, repeated: 7 });
      },
    },
  };
}

test('SQL checked windows bound offers and reconcile every actual row before reporting', async () => {
  const f = model();
  for (const maxCalls of [0, 4801, 1.5])
    assert.throws(() => sqlQueryWindowWorkload(f.service, fixture, { maxCalls }));
  const window = sqlQueryWindowWorkload(f.service, fixture, { maxCalls: 3 }),
    check = window.validate('queryOne');
  assert.throws(() => window.validate('foreign'));
  for (let i = 0; i < 3; i++) check(await window.workload.queryOne());
  await assert.rejects(window.workload.queryOne());
  const result = await window.complete(records);
  assert.equal(result.checkedBoundQueries, 3);
  assert.equal(result.nativePoolDrained, true);
  assert.equal(result.activeCallbacks, 0);
  assert.equal(result.retainedPrivateResultsAfterCompletion, 0);
  assert.equal(f.calls(), 3);
  assert.doesNotMatch(JSON.stringify(result), /unit-only-bound-value/);
  await assert.rejects(window.workload.queryOne());
});

test('SQL checked windows reject changed rows, unvalidated results, malformed records and occupied pools', async () => {
  for (const kind of ['changed', 'unchecked', 'malformed', 'busy']) {
    const f = model(),
      window = sqlQueryWindowWorkload(f.service, fixture),
      check = window.validate('queryOne');
    if (kind === 'changed') {
      f.transform((value) => ({ ...value, repeated: 8 }));
      await assert.rejects(window.workload.queryOne());
    } else
      for (let i = 0; i < 3; i++) {
        const result = await window.workload.queryOne();
        if (kind !== 'unchecked') check(result);
      }
    if (kind === 'busy') f.pool.waitingCount = 1;
    await assert.rejects(
      window.complete(kind === 'malformed' ? [{ ...records[0], sampleCount: 999 }] : records),
    );
    await assert.rejects(window.workload.queryOne());
    window.close();
  }
});

test('SQL checked windows cannot queue or accept late rows after disposal', async () => {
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
  const window = sqlQueryWindowWorkload(f.service, fixture);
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
