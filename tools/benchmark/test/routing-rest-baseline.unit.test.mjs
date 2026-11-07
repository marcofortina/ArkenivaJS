// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createRestBaseline, assertRestHandlerDelta } from '../routing-rest-baseline-workload.mjs';

test('REST source counters reject loss, duplicate effects and a callback in the wrong tenant', () => {
  const before = { north: 11, south: 13, status: 0, denied: 0 };
  assertRestHandlerDelta(before, { north: 13, south: 16, status: 0, denied: 0 }, [2, 3]);
  for (const after of [
    { north: 12, south: 16, status: 0, denied: 0 },
    { north: 14, south: 16, status: 0, denied: 0 },
    { north: 14, south: 15, status: 0, denied: 0 },
    { north: 13, south: 16, status: 1, denied: 0 },
    { north: 13, south: 16, status: 0, denied: 1 },
  ])
    assert.throws(() => assertRestHandlerDelta(before, after, [2, 3]));
});

test('REST refuses an unsupported profile before touching fixture credentials or starting an app', async () => {
  let accesses = 0;
  const fixture = new Proxy(
    {},
    {
      get() {
        accesses++;
        throw new Error('Fixture access is forbidden');
      },
    },
  );
  await assert.rejects(createRestBaseline(fixture, 'BASELINE', '/unused'), {
    code: 'ERR_ASSERTION',
  });
  assert.equal(accesses, 0);
});
