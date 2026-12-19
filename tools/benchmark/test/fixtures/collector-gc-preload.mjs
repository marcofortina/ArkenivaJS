// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import perfHooks from 'node:perf_hooks';
import timers from 'node:timers';
import promiseTimers from 'node:timers/promises';
import { syncBuiltinESMExports } from 'node:module';
import { pathToFileURL } from 'node:url';

assert.equal(typeof globalThis.gc, 'function');
const worker = pathToFileURL(process.argv[1]).href,
  nativeCpuUsage = process.cpuUsage.bind(process),
  originalMemoryUsage = process.memoryUsage,
  nativeMemoryUsage = process.memoryUsage.bind(process),
  nativeElu = perfHooks.performance.eventLoopUtilization.bind(perfHooks.performance),
  nativeImmediate = promiseTimers.setImmediate,
  nativeCallbackImmediate = timers.setImmediate,
  NativeObserver = perfHooks.PerformanceObserver,
  nativeSend = process.send.bind(process),
  nativeDisconnect = process.disconnect.bind(process),
  entries = [],
  collectorObservers = new WeakSet();
let collectorCount = 0,
  disconnects = 0,
  finalCpu,
  finalMemory,
  finalElu,
  outsideMemory,
  outsideCpu,
  outsideElu,
  frozenAtDrain,
  outsideSpentCpu,
  referenceFrozenAt,
  drained = false;
const independent = new NativeObserver((list) => {
  for (const entry of list.getEntries())
    entries.push({ start: entry.startTime, duration: entry.duration });
});
independent.observe({ entryTypes: ['gc'] });
function directWorkerCall() {
  return new Error().stack.split('\n')[3]?.includes(worker);
}
perfHooks.PerformanceObserver = class extends NativeObserver {
  constructor(callback) {
    super(callback);
    if (new Error().stack.includes('/gc-observer.mjs:')) {
      assert.equal(collectorCount++, 0);
      collectorObservers.add(this);
    }
  }
  disconnect() {
    if (collectorObservers.has(this)) {
      disconnects++;
      // The reference covers the same bounded delivery interval as the collector.
      for (const entry of independent.takeRecords())
        entries.push({ start: entry.startTime, duration: entry.duration });
      independent.disconnect();
      referenceFrozenAt = perfHooks.performance.now();
    }
    super.disconnect();
  }
};
process.memoryUsage = (...args) => {
  const value = nativeMemoryUsage(...args);
  if (directWorkerCall()) finalMemory = { ...value };
  return value;
};
Object.assign(process.memoryUsage, originalMemoryUsage);
process.cpuUsage = (...args) => {
  if (args.length && directWorkerCall()) {
    assert.equal(finalCpu, undefined);
    globalThis.gc();
    finalCpu = nativeCpuUsage(...args);
    return { ...finalCpu };
  }
  return nativeCpuUsage(...args);
};
Object.defineProperty(perfHooks.performance, 'eventLoopUtilization', {
  configurable: true,
  value(...args) {
    const value = nativeElu(...args);
    if (args.length && directWorkerCall()) finalElu = { ...value };
    return value;
  },
});
promiseTimers.setImmediate = async (...args) => {
  if (finalCpu && !drained && new Error().stack.includes('/gc-observer.mjs:')) {
    drained = true;
    frozenAtDrain = {
      cpu: { ...finalCpu },
      memory: { ...finalMemory },
      elu: { ...finalElu },
      startedMs: perfHooks.performance.now(),
    };
    // Touch resident pages and spend CPU only after every collector boundary is frozen.
    outsideMemory = Buffer.alloc(128 * 1048576, 173);
    globalThis.gc();
    const started = nativeCpuUsage();
    let value = 0;
    while (true) {
      for (let index = 0; index < 10000; index++) value += Math.sqrt(index + 1);
      const elapsed = nativeCpuUsage(started);
      if (elapsed.user + elapsed.system >= 20000) {
        outsideSpentCpu = elapsed;
        break;
      }
    }
    assert.ok(Number.isFinite(value));
    outsideCpu = nativeCpuUsage();
    outsideElu = nativeElu();
  }
  return nativeImmediate(...args);
};
timers.setImmediate = (...args) => {
  if (process.env.ARKENIVA_COLLECTOR_GC_FAULT === 'flush' && directWorkerCall())
    throw new Error('The owned collector flush boundary failed');
  return nativeCallbackImmediate(...args);
};
syncBuiltinESMExports();
process.send = (message, ...args) => {
  if (message.type === 'result') {
    for (const entry of independent.takeRecords())
      entries.push({ start: entry.startTime, duration: entry.duration });
    const quality = message.report.gcDelivery;
    assert.ok(quality);
    const contained = entries.filter(
        (entry) =>
          entry.start >= quality.windowStartMs &&
          entry.start + entry.duration <= quality.windowEndMs,
      ),
      outside = entries.filter((entry) => entry.start >= quality.windowEndMs);
    message.gcBoundaryProof = {
      contained,
      outside,
      frozenCpu: frozenAtDrain?.cpu,
      frozenMemory: frozenAtDrain?.memory,
      frozenElu: frozenAtDrain?.elu,
      drainStartedMs: frozenAtDrain?.startedMs,
      outsideSpentCpu,
      outsideRss: nativeMemoryUsage().rss,
      outsideCpu,
      outsideElu,
      outsideAllocationBytes: outsideMemory?.length ?? 0,
      observerDisconnects: disconnects,
      referenceFrozenAt,
      drainInjected: drained,
    };
  }
  return nativeSend(message, ...args);
};
process.disconnect = () => {
  independent.disconnect();
  nativeSend({ type: 'gc-boundary-closed', observerDisconnects: disconnects });
  nativeDisconnect();
};
