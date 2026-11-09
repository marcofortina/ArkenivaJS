// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { nativeDiagnostics } from '../diagnostics-workload.mjs';
import {
  readyWindowValidator,
  diagnosticsWindowValidator,
  expectedReadyWindowProbes,
} from '../foundation-window-validation.mjs';

test('Readiness checks reject failing, mutable and forged getter outcomes without invoking getters', () => {
  const check = readyWindowValidator('ready');
  check(Object.freeze({ status: 'ready', failing: Object.freeze([]) }));
  for (const invalid of [
    null,
    [],
    { status: 'ready', failing: [] },
    Object.freeze({ status: 'not_ready', failing: Object.freeze(['dependency']) }),
    Object.freeze({ status: 'ready', failing: [] }),
  ])
    assert.throws(() => check(invalid));
  let getters = 0;
  const value = Object.freeze({
    get status() {
      getters++;
      return 'ready';
    },
    failing: Object.freeze([]),
  });
  assert.throws(() => check(value));
  assert.equal(getters, 0);
  assert.throws(() => readyWindowValidator('unknown'));
});

test('Diagnostic checks consume real native counters and reject stale, foreign or malformed snapshots', () => {
  const service = nativeDiagnostics(),
    check = diagnosticsWindowValidator('snapshot');
  try {
    for (let index = 0; index < 10; index++) check(service.snapshot());
    const value = service.snapshot();
    for (const changed of [
      { processId: process.pid + 1 },
      { timestamp: '2000-01-01T00:00:00.000Z' },
      { cpuUserMicros: Number.MAX_SAFE_INTEGER },
      { memoryRssBytes: 0 },
      { heapUsedBytes: NaN },
      { eventLoopUtilization: 2 },
      { unexpected: true },
    ])
      assert.throws(() => check(Object.freeze({ ...value, ...changed })));
    assert.throws(() => check({ ...value }));
  } finally {
    service.close();
  }
  assert.throws(() => diagnosticsWindowValidator('unknown'));
});

test('Readiness counts include preflight, real framework startup and every offered probe', () => {
  assert.equal(expectedReadyWindowProbes({ rate: 5, warmupSeconds: 1, steadySeconds: 2 }), 99);
  assert.equal(expectedReadyWindowProbes({ rate: 5, warmupSeconds: 60, steadySeconds: 180 }), 4839);
  for (const invalid of [
    { rate: 0, warmupSeconds: 1, steadySeconds: 2 },
    { rate: 5, warmupSeconds: 0, steadySeconds: 2 },
  ])
    assert.throws(() => expectedReadyWindowProbes(invalid));
});
