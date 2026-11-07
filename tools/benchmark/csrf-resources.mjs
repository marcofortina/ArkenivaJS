// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { performance, monitorEventLoopDelay } from 'node:perf_hooks';
import { setInterval, clearInterval } from 'node:timers';
import { observeGc } from './gc-observer.mjs';

export function observeCsrfWindow() {
  const start = performance.now(),
    cpu = process.cpuUsage(),
    before = process.memoryUsage(),
    elu = performance.eventLoopUtilization(),
    loop = monitorEventLoopDelay({ resolution: 10 });
  const gc = observeGc(start);
  let stopped = false;
  let peakRss = before.rss,
    peakHeap = before.heapUsed;
  let rssSum = 0,
    heapSum = 0,
    memorySamples = 0;
  const sample = () => {
    const current = process.memoryUsage();
    peakRss = Math.max(peakRss, current.rss);
    peakHeap = Math.max(peakHeap, current.heapUsed);
    rssSum += current.rss;
    heapSum += current.heapUsed;
    memorySamples++;
  };
  const timer = setInterval(sample, 10);
  loop.enable();
  const capture = () => {
    assert.equal(stopped, false, 'The CSRF resource observer must close exactly once');
    stopped = true;
    sample();
    clearInterval(timer);
    loop.disable();
    const ended = performance.now();
    const observed = gc.snapshot();
    return {
      ended,
      report: {
        elapsedMs: ended - start,
        cpuDeltaMicros: process.cpuUsage(cpu),
        memoryBytes: {
          rssBefore: before.rss,
          peakRss,
          heapBefore: before.heapUsed,
          peakHeap,
          meanRss: rssSum / memorySamples,
          meanHeap: heapSum / memorySamples,
          sampleCount: memorySamples,
        },
        eventLoopUtilization: performance.eventLoopUtilization(elu).utilization,
        eventLoopDelayMs: {
          mean: Number.isFinite(loop.mean) ? loop.mean / 1e6 : null,
          p95: loop.count ? loop.percentile(95) / 1e6 : null,
          max: loop.count ? loop.max / 1e6 : null,
        },
        gcCount: observed.count,
        gcDurationMs: observed.durationMs,
      },
    };
  };
  const stop = () => {
    const { report } = capture();
    gc.disconnect();
    return report;
  };
  Object.defineProperty(stop, 'finishAsync', {
    async value() {
      const { ended, report } = capture();
      const observed = await gc.finishAsync(ended);
      return {
        ...report,
        gcCount: observed.count,
        gcDurationMs: observed.durationMs,
        gcDelivery: observed.gcDelivery,
      };
    },
  });
  return stop;
}
