// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { mongoWindowWorkload } from '../mongodb-window-workload.mjs';
import { summarizeMongoRead } from '../mongodb-workload.mjs';

test('MongoDB window capacity rejects invalid inputs before requiring native service state', () => {
  for (const maxCalls of [0, 4801, 1.5, NaN, Infinity])
    assert.throws(() => mongoWindowWorkload({}, {}, { maxCalls }));
});

test('Checked MongoDB accounting rejects failed, extra, active and unmatched command observations', () => {
  // Policy-model counters and timings only; real driver/BSON evidence is verified in integration.
  const state = {
      checkedWindow: true,
      active: false,
      returnedBsonBytes: [128, 128, 128],
      started: 3,
      succeeded: 3,
      failed: 0,
      getMore: 0,
      pending: new Set(),
    },
    record = {
      operation: 'find-one-owned-bson-document',
      sampleCount: 2,
      helperCalls: 2,
      warmupHelperCalls: 1,
      rawLatency: { unit: 'batch-milliseconds', values: [0, 0] },
    };
  assert.equal(summarizeMongoRead(state, record).actualCallbacks, 3);
  for (const patch of [
    { active: true },
    { started: 4 },
    { succeeded: 2 },
    { failed: 1 },
    { getMore: 1 },
    { pending: new Set([1]) },
    { returnedBsonBytes: [128, 128] },
  ])
    assert.throws(() => summarizeMongoRead({ ...state, ...patch }, record));
  for (const patch of [
    { sampleCount: 1 },
    { helperCalls: 0 },
    { warmupHelperCalls: 0 },
    { rawLatency: { unit: 'milliseconds', values: [0, 0] } },
    { rawLatency: { unit: 'batch-milliseconds', values: [0, NaN] } },
  ])
    assert.throws(() => summarizeMongoRead(state, { ...record, ...patch }));
});
