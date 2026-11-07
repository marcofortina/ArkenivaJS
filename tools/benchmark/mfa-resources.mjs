// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { performance, monitorEventLoopDelay } from 'node:perf_hooks';
import { setInterval, clearInterval } from 'node:timers';
import { observeGc } from './gc-observer.mjs';

/** Capture MFA preparation and verification resources before exporter flush. */
export function observeMfaWindow() {
  const cpu = process.cpuUsage(),
    start = performance.now(),
    elu = performance.eventLoopUtilization(),
    loop = monitorEventLoopDelay({ resolution: 10 }),
    memory = [],
    gc = observeGc(start);
  let finished = false;
  loop.enable();
  const sampler = setInterval(() => memory.push(process.memoryUsage()), 20);
  return {
    start,
    async finishAsync() {
      assert.equal(finished, false, 'The MFA observer must close exactly once');
      finished = true;
      clearInterval(sampler);
      loop.disable();
      memory.push(process.memoryUsage());
      const ended = performance.now(),
        elapsedMs = ended - start,
        cpuDeltaMicros = process.cpuUsage(cpu),
        eventLoop = {
          utilization: performance.eventLoopUtilization(elu).utilization,
          delayMs: {
            p50: loop.percentile(50) / 1e6,
            p95: loop.percentile(95) / 1e6,
            p99: loop.percentile(99) / 1e6,
          },
        };
      const observed = await gc.finishAsync(ended);
      return {
        elapsedMs,
        cpuDeltaMicros,
        eventLoop,
        memory,
        gc: { count: observed.count, durationMs: observed.durationMs },
        gcDelivery: observed.gcDelivery,
      };
    },
  };
}
