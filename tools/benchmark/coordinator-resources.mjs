// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { performance, monitorEventLoopDelay } from 'node:perf_hooks';
import { setInterval, clearInterval } from 'node:timers';
import { observeGc } from './gc-observer.mjs';

/** Observe the coordinator process separately, retaining only bounded memory summaries. */
export function observeCoordinatorResources() {
  const started = performance.now(),
    cpu = process.cpuUsage(),
    utilization = performance.eventLoopUtilization(),
    loop = monitorEventLoopDelay({ resolution: 10 }),
    startMemory = process.memoryUsage(),
    peaks = { ...startMemory },
    gc = observeGc(started);
  let finished = false,
    samples = 1,
    lastSampleMs = started,
    maxSamplingGapMs = 0;
  const sample = () => {
    const memory = process.memoryUsage(),
      now = performance.now();
    maxSamplingGapMs = Math.max(maxSamplingGapMs, now - lastSampleMs);
    lastSampleMs = now;
    samples++;
    for (const name of Object.keys(peaks)) peaks[name] = Math.max(peaks[name], memory[name]);
    return memory;
  };
  loop.enable();
  const sampler = setInterval(sample, 50);
  sampler.unref();
  return {
    async finishAsync() {
      assert.equal(finished, false, 'The coordinator observer must close exactly once');
      finished = true;
      clearInterval(sampler);
      loop.disable();
      const endMemory = sample(),
        ended = performance.now(),
        cpuDelta = process.cpuUsage(cpu),
        eventLoop = performance.eventLoopUtilization(utilization),
        delaySamples = loop.count;
      // Resource boundaries are frozen before the bounded pending-GC delivery drain.
      const observedGc = await gc.finishAsync(ended);
      return {
        scope: 'coordinator-profile-lifecycle',
        elapsedMs: ended - started,
        userCpuSeconds: cpuDelta.user / 1e6,
        systemCpuSeconds: cpuDelta.system / 1e6,
        collectorIncluded: true,
        coordinatorHostedFixtureWorkIncluded: true,
        observerOverheadIncluded: true,
        childProcessesIncluded: false,
        externalProcessesIncluded: false,
        memory: {
          startBytes: startMemory,
          endBytes: endMemory,
          sampledPeakBytes: peaks,
          samples,
          sampleIntervalMs: 50,
          maxSamplingGapMs,
          rawSamplesRetained: 0,
          samplingIsExhaustive: false,
        },
        eventLoop: {
          utilization: eventLoop.utilization,
          delaySamples,
          delayMs: {
            p50: delaySamples ? loop.percentile(50) / 1e6 : null,
            p95: delaySamples ? loop.percentile(95) / 1e6 : null,
            p99: delaySamples ? loop.percentile(99) / 1e6 : null,
          },
        },
        gc: { count: observedGc.count, durationMs: observedGc.durationMs },
        gcDelivery: observedGc.gcDelivery,
      };
    },
  };
}
