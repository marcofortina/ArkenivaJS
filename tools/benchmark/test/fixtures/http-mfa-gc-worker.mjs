// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { performance, PerformanceObserver } from 'node:perf_hooks';
import { setImmediate } from 'node:timers/promises';
import { observeHttpGc } from '../../http-gc.mjs';
import { observeMfaWindow } from '../../mfa-resources.mjs';
import { quantile } from '../../http-analysis.mjs';

assert.equal(typeof globalThis.gc, 'function');
const collector = process.argv[2];
assert.ok(['http', 'mfa'].includes(collector));
globalThis.gc();
await setImmediate();
await setImmediate();
const entries = [],
  independent = new PerformanceObserver((list) => {
    for (const entry of list.getEntries())
      entries.push({ start: entry.startTime, duration: entry.duration });
  });
independent.observe({ entryTypes: ['gc'] });
const cpuBase = process.cpuUsage(),
  start = performance.now(),
  owner = collector === 'http' ? observeHttpGc(start) : observeMfaWindow();
globalThis.gc();
globalThis.gc();
const end = performance.now(),
  pending = owner.finishAsync(end),
  afterCapture = performance.now(),
  cpuAtCapture = process.cpuUsage(cpuBase);
await assert.rejects(owner.finishAsync(end));
const outsideMemory = Buffer.alloc(128 * 1048576, 173);
globalThis.gc();
const busyCpu = process.cpuUsage();
let value = 0;
while (process.cpuUsage(busyCpu).user + process.cpuUsage(busyCpu).system < 20000)
  for (let index = 0; index < 10000; index++) value += Math.sqrt(index + 1);
const outsideRss = process.memoryUsage().rss,
  result = await pending;
for (const entry of independent.takeRecords())
  entries.push({ start: entry.startTime, duration: entry.duration });
independent.disconnect();
const referenceCount = entries.length;
globalThis.gc();
await setImmediate();
await setImmediate();
assert.equal(entries.length, referenceCount);
await assert.rejects(owner.finishAsync(end));
const quality = collector === 'http' ? result.delivery : result.gcDelivery,
  inside = entries.filter(
    (entry) =>
      entry.start >= quality.windowStartMs && entry.start + entry.duration <= quality.windowEndMs,
  ),
  outside = entries.filter((entry) => entry.start >= quality.windowEndMs),
  count = collector === 'http' ? result.count : result.gc.count,
  duration = collector === 'http' ? result.durationMs : result.gc.durationMs;
assert.ok(inside.length >= 2);
assert.ok(outside.length >= 1);
assert.equal(count, inside.length);
assert.equal(
  duration,
  inside.reduce((sum, entry) => sum + entry.duration, 0),
);
assert.ok(quality.excludedAfterWindow >= outside.length);
assert.ok(quality.inWindowEntriesDeliveredAfterEnd >= 2);
assert.equal(quality.observerDisconnected, true);
assert.equal(quality.drainedEventLoopTurns, 2);
assert.ok(quality.windowEndMs >= end && quality.windowEndMs <= afterCapture);
const proof = {
  collector,
  independentInWindow: inside.length,
  independentOutside: outside.length,
  originalWindowOnly: true,
  repeatedCloseRejected: true,
};
if (collector === 'http') {
  assert.equal(result.discardedObservations, 0);
  assert.equal(result.delivery.retainedPauseLimit, 50000);
  assert.equal(result.delivery.inWindowCount, inside.length);
  assert.equal(result.delivery.inWindowDurationMs, duration);
  const pauses = inside.map((entry) => entry.duration);
  for (const [key, fraction] of [
    ['p50Ms', 0.5],
    ['p95Ms', 0.95],
    ['p99Ms', 0.99],
  ])
    assert.equal(result[key], quantile(pauses, fraction));
  assert.throws(() => owner.disconnect());
  proof.originalPausePercentilesPreserved = true;
} else {
  for (const field of ['user', 'system'])
    assert.ok(result.cpuDeltaMicros[field] <= cpuAtCapture[field]);
  assert.ok(result.memory.length >= 1);
  assert.ok(Math.max(...result.memory.map((entry) => entry.rss)) < outsideRss);
  assert.ok(result.elapsedMs < performance.now() - quality.windowStartMs);
  proof.outsideCpuExcluded = true;
  proof.outsideMemoryExcluded = true;
}
assert.equal(outsideMemory[0], 173);
assert.ok(Number.isFinite(value));
process.stdout.write(JSON.stringify(proof) + '\n');
