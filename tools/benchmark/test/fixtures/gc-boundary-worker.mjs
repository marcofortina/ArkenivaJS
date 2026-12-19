// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { performance, PerformanceObserver } from 'node:perf_hooks';
import { setImmediate } from 'node:timers/promises';
import { observeSessionsParent } from '../../sessions-workload.mjs';
import { observeCsrfWindow } from '../../csrf-resources.mjs';

assert.equal(typeof globalThis.gc, 'function');
const factories = { parent: observeSessionsParent, csrf: observeCsrfWindow };
const factory = factories[process.argv[2]];
assert.ok(factory);
// Flush module-startup collections before the independently observed experiment.
globalThis.gc();
await setImmediate();
await setImmediate();
const independentlyObserved = [],
  independent = new PerformanceObserver((list) => {
    for (const entry of list.getEntries())
      independentlyObserved.push({ start: entry.startTime, duration: entry.duration });
  });
independent.observe({ entryTypes: ['gc'] });
const baseCpu = process.cpuUsage(),
  stop = factory();
globalThis.gc();
const cpuBeforeStop = process.cpuUsage(baseCpu),
  beforeStop = performance.now(),
  pending = stop.finishAsync(),
  afterStop = performance.now(),
  cpuAfterStop = process.cpuUsage(baseCpu);
assert.throws(() => stop());
await assert.rejects(stop.finishAsync());
// This collection and resident allocation happen after the captured measurement boundary.
const outsideMemory = Buffer.alloc(128 * 1048576, 173);
globalThis.gc();
let value = 0;
const busy = process.cpuUsage();
while (process.cpuUsage(busy).user + process.cpuUsage(busy).system < 20000)
  for (let index = 0; index < 10000; index++) value += Math.sqrt(index + 1);
const afterOutsideMemory = process.memoryUsage(),
  report = await pending;
for (const entry of independent.takeRecords())
  independentlyObserved.push({ start: entry.startTime, duration: entry.duration });
independent.disconnect();
const referenceCount = independentlyObserved.length;
// Later collections cannot extend the reference beyond collector completion.
globalThis.gc();
await setImmediate();
await setImmediate();
assert.equal(independentlyObserved.length, referenceCount);
assert.throws(() => stop());
await assert.rejects(stop.finishAsync());
const quality = report.gcDelivery,
  observed = independentlyObserved.filter(
    (entry) =>
      entry.start >= quality.windowStartMs && entry.start + entry.duration <= quality.windowEndMs,
  ),
  outside = independentlyObserved.filter((entry) => entry.start >= quality.windowEndMs),
  count = report.gc?.count ?? report.gcCount,
  duration = report.gc?.durationMs ?? report.gcDurationMs;
assert.ok(observed.length >= 1, 'The forced final in-window GC was not independently delivered');
assert.ok(outside.length >= 1, 'The forced post-window GC was not independently delivered');
assert.equal(count, observed.length);
assert.equal(
  duration,
  observed.reduce((sum, entry) => sum + entry.duration, 0),
);
assert.ok(quality.excludedAfterWindow >= outside.length);
assert.ok(quality.inWindowEntriesDeliveredAfterEnd >= 1);
assert.equal(quality.drainedEventLoopTurns, 2);
assert.equal(quality.invalidEntries, 0);
assert.equal(quality.observerDisconnected, true);
assert.ok(quality.windowEndMs >= beforeStop && quality.windowEndMs <= afterStop);
for (const part of ['user', 'system']) {
  // The factory captures its own CPU base just after baseCpu, hence lower bounds are unnecessary.
  assert.ok(report.cpuDeltaMicros[part] <= cpuAfterStop[part]);
}
assert.ok(report.memoryBytes.peakRss < afterOutsideMemory.rss);
assert.ok(report.elapsedMs < performance.now() - quality.windowStartMs);
assert.ok(outsideMemory[0] === 173 && Number.isFinite(value));
const legacy = factory(),
  sync = legacy();
assert.equal(Object.hasOwn(sync, 'gcDelivery'), false);
assert.deepEqual(
  Object.keys(sync).sort(),
  (process.argv[2] === 'parent'
    ? [
        'scope',
        'elapsedMs',
        'cpuDeltaMicros',
        'memoryBytes',
        'eventLoopUtilization',
        'eventLoopDelayMeanMs',
        'gc',
        'postgresServerResources',
        'limitations',
        'releaseGate',
      ]
    : [
        'elapsedMs',
        'cpuDeltaMicros',
        'memoryBytes',
        'eventLoopUtilization',
        'eventLoopDelayMs',
        'gcCount',
        'gcDurationMs',
      ]
  ).sort(),
);
assert.throws(() => legacy());
await assert.rejects(legacy.finishAsync());
assert.ok(cpuBeforeStop.user <= process.cpuUsage(baseCpu).user);
process.stdout.write(
  JSON.stringify({
    implementation: process.argv[2],
    count,
    durationMs: duration,
    independentInWindow: observed.length,
    independentOutside: outside.length,
    quality,
    cpuCapturedBeforeDrain: true,
    residentAllocationExcluded: true,
    synchronousShapePreserved: true,
  }) + '\n',
);
