// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { PerformanceObserver } from 'node:perf_hooks';
import { setImmediate } from 'node:timers/promises';

/** Separate legacy delivered counters from an explicit, bounded original-window GC drain. */
export function observeGc(started, onInWindowEntry) {
  assert.ok(Number.isFinite(started));
  assert.ok(onInWindowEntry === undefined || typeof onInWindowEntry === 'function');
  let ended,
    closed = false,
    legacyCount = 0,
    legacyDuration = 0,
    count = 0,
    duration = 0,
    beforeWindow = 0,
    afterWindow = 0,
    crossing = 0,
    deliveredAfterEnd = 0,
    invalidEntries = 0,
    takeRecordsCalls = 0;
  const accept = (entries) => {
    for (const entry of entries) {
      const start = entry.startTime,
        elapsed = entry.duration;
      if (!Number.isFinite(start) || !Number.isFinite(elapsed) || elapsed < 0) {
        invalidEntries++;
        continue;
      }
      legacyCount++;
      legacyDuration += elapsed;
      if (start < started) {
        if (start + elapsed > started) crossing++;
        else beforeWindow++;
      } else if (ended !== undefined && start + elapsed > ended) {
        if (start < ended) crossing++;
        else afterWindow++;
      } else {
        count++;
        duration += elapsed;
        onInWindowEntry?.(elapsed);
        if (ended !== undefined) deliveredAfterEnd++;
      }
    }
  };
  const observer = new PerformanceObserver((list) => accept(list.getEntries()));
  observer.observe({ entryTypes: ['gc'] });
  return {
    snapshot: () => ({ count: legacyCount, durationMs: legacyDuration }),
    disconnect() {
      assert.equal(closed, false, 'The GC observer must close exactly once');
      closed = true;
      observer.disconnect();
    },
    async finishAsync(windowEnd) {
      assert.equal(closed, false, 'The GC observer must close exactly once');
      assert.equal(ended, undefined);
      assert.ok(Number.isFinite(windowEnd) && windowEnd >= started);
      ended = windowEnd;
      closed = true;
      const take = () => {
        takeRecordsCalls++;
        accept(observer.takeRecords());
      };
      try {
        take();
        for (let turn = 0; turn < 2; turn++) {
          await setImmediate();
          take();
        }
        return {
          count,
          durationMs: duration,
          gcDelivery: {
            windowStartMs: started,
            windowEndMs: ended,
            drainedEventLoopTurns: 2,
            takeRecordsCalls,
            inWindowEntriesDeliveredAfterEnd: deliveredAfterEnd,
            excludedBeforeWindow: beforeWindow,
            excludedAfterWindow: afterWindow,
            excludedBoundaryCrossing: crossing,
            invalidEntries,
            strategy:
              'Two bounded Immediate turns and pending-record reads; boundary-crossing events are excluded',
            observerDisconnected: true,
          },
        };
      } finally {
        observer.disconnect();
      }
    },
  };
}
