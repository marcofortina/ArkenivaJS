// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { types } from 'node:util';

function snapshotData(value) {
  assert.ok(value && typeof value === 'object' && !Array.isArray(value) && !types.isProxy(value));
  const fields = Object.getOwnPropertyDescriptors(value);
  for (const key of Reflect.ownKeys(fields))
    assert.ok('value' in fields[key], 'Snapshot fields must contain data');
  assert.ok(Object.isFrozen(value));
}

/** A successful readiness offer must preserve the exact immutable public outcome. */
export function readyWindowValidator(operation) {
  assert.equal(operation, 'ready');
  return (value) => {
    snapshotData(value);
    assert.deepEqual(value, { status: 'ready', failing: [] });
    assert.ok(Object.isFrozen(value.failing));
  };
}

/** Validate cumulative process counters without retaining snapshot payloads in reports. */
export function diagnosticsWindowValidator(operation) {
  assert.equal(operation, 'snapshot');
  let previousTime = Date.now(),
    previousCpu = process.cpuUsage();
  const fields = new Set([
    'timestamp',
    'processId',
    'cpuUserMicros',
    'cpuSystemMicros',
    'memoryRssBytes',
    'heapUsedBytes',
    'eventLoopUtilization',
  ]);
  return (value) => {
    snapshotData(value);
    assert.ok(Reflect.ownKeys(value).every((key) => fields.has(key)));
    assert.equal(value.processId, process.pid);
    const captured = Date.parse(value.timestamp),
      currentCpu = process.cpuUsage();
    assert.equal(new Date(captured).toISOString(), value.timestamp);
    assert.ok(captured >= previousTime && captured <= Date.now());
    for (const [field, native] of [
      ['cpuUserMicros', 'user'],
      ['cpuSystemMicros', 'system'],
    ]) {
      assert.ok(Number.isSafeInteger(value[field]));
      assert.ok(value[field] >= previousCpu[native] && value[field] <= currentCpu[native]);
    }
    for (const field of ['memoryRssBytes', 'heapUsedBytes'])
      assert.ok(Number.isSafeInteger(value[field]) && value[field] > 0);
    assert.ok(
      value.eventLoopUtilization === undefined ||
        (Number.isFinite(value.eventLoopUtilization) &&
          value.eventLoopUtilization >= 0 &&
          value.eventLoopUtilization <= 1),
    );
    previousTime = captured;
    previousCpu = { user: value.cpuUserMicros, system: value.cpuSystemMicros };
  };
}

/** The registry adds one genuine startup probe in each of three framework profiles. */
export function expectedReadyWindowProbes({ rate, warmupSeconds, steadySeconds }) {
  assert.ok(Number.isSafeInteger(rate) && rate >= 1 && rate <= 20);
  assert.ok(
    (warmupSeconds === 1 && steadySeconds === 2) || (warmupSeconds === 60 && steadySeconds === 180),
  );
  return 39 + 4 * rate * (warmupSeconds + steadySeconds);
}
