// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { performance } from 'node:perf_hooks';
import { waitForBenchmarkDeadline } from '../monotonic-deadline.mjs';

test('An elapsed benchmark deadline performs no timer wait', async () => {
  await waitForBenchmarkDeadline(100, {
    now: () => 100,
    wait() {
      assert.fail('An elapsed deadline must not schedule a timer');
    },
  });
});

test('Repeated early wakes preserve the complete fractional deadline', async () => {
  let now = 0;
  const waits = [];
  await waitForBenchmarkDeadline(1000.5, {
    now: () => now,
    async wait(milliseconds) {
      waits.push(milliseconds);
      assert.ok(waits.length < 10);
      now += milliseconds - 0.75;
    },
  });
  assert.deepEqual(waits, [1001, 1]);
  assert.equal(now, 1000.5);
});

test('A failed timer propagates without hidden retries', async () => {
  const failure = new Error('Owned timer failure');
  let calls = 0;
  await assert.rejects(
    waitForBenchmarkDeadline(10, {
      now: () => 0,
      async wait() {
        calls++;
        throw failure;
      },
    }),
    (error) => error === failure,
  );
  assert.equal(calls, 1);
});

test('Nonfinite deadlines fail before invoking injected components', async () => {
  const dependencies = {
    now() {
      assert.fail('Invalid deadlines must not read a clock');
    },
    wait() {
      assert.fail('Invalid deadlines must not schedule a timer');
    },
  };
  for (const value of [NaN, Infinity, -Infinity, '10', null])
    await assert.rejects(waitForBenchmarkDeadline(value, dependencies));
});

test('The real monotonic clock reaches its complete native timer deadline', async () => {
  const deadline = performance.now() + 20;
  await waitForBenchmarkDeadline(deadline);
  assert.ok(performance.now() >= deadline);
});
