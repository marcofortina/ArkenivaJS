// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';

export function checkCoordinatorResource(resource) {
  assert.equal(resource.scope, 'coordinator-profile-lifecycle');
  assert.equal(resource.collectorIncluded, true);
  assert.equal(resource.coordinatorHostedFixtureWorkIncluded, true);
  assert.equal(resource.observerOverheadIncluded, true);
  assert.equal(resource.childProcessesIncluded, false);
  assert.equal(resource.externalProcessesIncluded, false);
  for (const name of ['elapsedMs', 'userCpuSeconds', 'systemCpuSeconds'])
    assert.ok(Number.isFinite(resource[name]) && resource[name] >= 0);
  assert.equal(resource.memory.sampleIntervalMs, 50);
  assert.equal(resource.memory.rawSamplesRetained, 0);
  assert.equal(resource.memory.samplingIsExhaustive, false);
  assert.ok(Number.isSafeInteger(resource.memory.samples) && resource.memory.samples >= 2);
  assert.ok(resource.memory.maxSamplingGapMs >= 0);
  for (const name of ['rss', 'heapTotal', 'heapUsed', 'external', 'arrayBuffers']) {
    const start = resource.memory.startBytes[name],
      end = resource.memory.endBytes[name],
      peak = resource.memory.sampledPeakBytes[name];
    assert.ok(Number.isSafeInteger(start) && start >= 0);
    assert.ok(Number.isSafeInteger(end) && end >= 0);
    assert.ok(Number.isSafeInteger(peak) && peak >= Math.max(start, end));
  }
  assert.ok(resource.eventLoop.utilization >= 0 && resource.eventLoop.utilization <= 1);
  for (const value of Object.values(resource.eventLoop.delayMs))
    if (resource.eventLoop.delaySamples === 0) assert.equal(value, null);
    else assert.ok(Number.isFinite(value) && value >= 0);
  assert.ok(Number.isSafeInteger(resource.gc.count) && resource.gc.count >= 0);
  assert.ok(Number.isFinite(resource.gc.durationMs) && resource.gc.durationMs >= 0);
  assert.equal(resource.gcDelivery.observerDisconnected, true);
  assert.equal(resource.gcDelivery.drainedEventLoopTurns, 2);
  assert.ok(resource.gcDelivery.windowEndMs >= resource.gcDelivery.windowStartMs);
}
