// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import { PerformanceObserver } from 'node:perf_hooks';
import { observeGc } from './gc-observer.mjs';

const maximumPauses = 50000;
const rank = (values, quantile) => {
  if (!values.length) return null;
  const sorted = [...values].sort((a, b) => a - b),
    index = (sorted.length - 1) * quantile;
  return (
    sorted[Math.floor(index)] +
    (sorted[Math.ceil(index)] - sorted[Math.floor(index)]) * (index - Math.floor(index))
  );
};

/** Preserve bounded HTTP pause distributions within the captured server window. */
export function observeHttpGc(started) {
  const pauses = [];
  let discarded = 0;
  const observer = observeGc(started, (duration) => {
    if (pauses.length < maximumPauses) pauses.push(duration);
    else discarded++;
  });
  return {
    disconnect: () => observer.disconnect(),
    async finishAsync(ended) {
      const result = await observer.finishAsync(ended);
      return {
        count: pauses.length,
        discardedObservations: discarded,
        supported: PerformanceObserver.supportedEntryTypes.includes('gc'),
        durationMs: pauses.reduce((sum, value) => sum + value, 0),
        p50Ms: rank(pauses, 0.5),
        p95Ms: rank(pauses, 0.95),
        p99Ms: rank(pauses, 0.99),
        delivery: {
          ...result.gcDelivery,
          inWindowCount: result.count,
          inWindowDurationMs: result.durationMs,
          retainedPauseLimit: maximumPauses,
        },
      };
    },
  };
}
