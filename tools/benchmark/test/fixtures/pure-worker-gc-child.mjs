// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import timers from 'node:timers';
import promiseTimers from 'node:timers/promises';
import { syncBuiltinESMExports } from 'node:module';
import perfHooks, { performance, PerformanceObserver as NativeObserver } from 'node:perf_hooks';
import { runPureWorker } from '../../pure-worker.mjs';

assert.equal(typeof globalThis.gc, 'function');
const actualImmediate = timers.setImmediate,
  actualPromiseImmediate = promiseTimers.setImmediate,
  actualCpuUsage = process.cpuUsage,
  independentlyObserved = [];
let calls = 0,
  forcedInside = false,
  forcedOutside = false,
  capturedCpu,
  outsideMemory,
  outsideRss,
  independent,
  independentFrozenAt,
  referenceFreezeCount = 0,
  lateGcIsolationVerified = false,
  restored = false;

const collectorObservers = new WeakSet();
// Freeze the reference at the collector's disconnect, before later completion work.
perfHooks.PerformanceObserver = class extends NativeObserver {
  constructor(callback) {
    super(callback);
    if (new Error().stack.includes('/gc-observer.mjs:')) collectorObservers.add(this);
  }
  disconnect() {
    if (collectorObservers.has(this) && independent && independentFrozenAt === undefined) {
      for (const entry of independent.takeRecords())
        independentlyObserved.push({ start: entry.startTime, duration: entry.duration });
      independent.disconnect();
      independentFrozenAt = performance.now();
      referenceFreezeCount++;
    }
    super.disconnect();
  }
};

// The final native collection occurs on the worker's existing pre-finalization turn.
timers.setImmediate = (callback, ...args) =>
  actualImmediate(
    (...values) => {
      if (calls === 120 && !forcedInside) {
        forcedInside = true;
        globalThis.gc();
      }
      callback(...values);
    },
    ...args,
  );
process.cpuUsage = (previous) => {
  const value = actualCpuUsage(previous);
  if (previous && forcedInside && !forcedOutside && capturedCpu === undefined)
    capturedCpu = { ...value };
  return value;
};
// This is actual work during the collector's drain, not a fabricated PerformanceEntry.
promiseTimers.setImmediate = async (...args) => {
  const value = await actualPromiseImmediate(...args);
  if (forcedInside && !forcedOutside) {
    forcedOutside = true;
    outsideMemory = Buffer.alloc(128 * 1048576, 173);
    globalThis.gc();
    const began = actualCpuUsage();
    while (actualCpuUsage(began).user + actualCpuUsage(began).system < 20000)
      for (let index = 0; index < 1000; index++) Math.sqrt(index + 1);
    outsideRss = process.memoryUsage().rss;
  }
  return value;
};
syncBuiltinESMExports();
const restore = () => {
  if (restored) return;
  restored = true;
  timers.setImmediate = actualImmediate;
  promiseTimers.setImmediate = actualPromiseImmediate;
  process.cpuUsage = actualCpuUsage;
  perfHooks.PerformanceObserver = NativeObserver;
  syncBuiltinESMExports();
  independent?.disconnect();
};

runPureWorker({
  name: 'actual-pure-worker-gc',
  native: () => ({}),
  async verify() {
    globalThis.gc();
    await actualPromiseImmediate();
    await actualPromiseImmediate();
    independent = new NativeObserver((list) => {
      for (const entry of list.getEntries())
        independentlyObserved.push({ start: entry.startTime, duration: entry.duration });
    });
    independent.observe({ entryTypes: ['gc'] });
    return { actualNativeGc: true, callsBeforeWorkload: calls };
  },
  iterations: 100,
  warmupIterations: 20,
  retainRawSamples: true,
  workload: () => ({ increment: () => ++calls }),
  async complete() {
    const frozenCount = independentlyObserved.length;
    if (forcedOutside) {
      assert.ok(Number.isFinite(independentFrozenAt));
      // An actual later collection must not extend the already frozen reference.
      globalThis.gc();
    }
    await actualPromiseImmediate();
    await actualPromiseImmediate();
    for (const entry of independent.takeRecords())
      independentlyObserved.push({ start: entry.startTime, duration: entry.duration });
    if (forcedOutside) {
      lateGcIsolationVerified = independentlyObserved.length === frozenCount;
      assert.equal(lateGcIsolationVerified, true);
    }
    assert.ok(independentlyObserved.length <= 1024);
    const result = {
      actualCalls: calls,
      independentlyObserved,
      forcedInside,
      forcedOutside,
      independentFrozenAt: independentFrozenAt ?? null,
      referenceFreezeCount,
      lateGcIsolationVerified,
      capturedCpu,
      outsideRss,
      completionAt: performance.now(),
      outsideResidentBytes: outsideMemory?.length ?? 0,
    };
    restore();
    return result;
  },
  close: restore,
});
