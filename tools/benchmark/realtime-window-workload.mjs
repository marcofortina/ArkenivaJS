// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';

export const realtimeWindowOperations = Object.freeze(['finiteSseResponse']);

/** Check each independently consumed authenticated response without retaining a receipt list. */
export function realtimeWindowWorkload(exchange, expectedUtf8Bytes, { maxCalls = 4800 } = {}) {
  assert.equal(typeof exchange, 'function');
  assert.ok(
    Number.isSafeInteger(expectedUtf8Bytes) && expectedUtf8Bytes > 0 && expectedUtf8Bytes <= 4096,
  );
  assert.ok(Number.isSafeInteger(maxCalls) && maxCalls >= 1 && maxCalls <= 4800);
  const expected = Object.freeze({
    actualHttpStatus: 200,
    actualEvents: 3,
    actualUtf8Bytes: expectedUtf8Bytes,
    tenantScopedFramesVerified: true,
    physicalSocketClosed: true,
  });
  let selected = false,
    started = 0,
    finished = 0,
    checked = 0,
    active = 0,
    closed = false;
  return {
    workload: {
      async finiteSseResponse() {
        assert.equal(closed, false);
        assert.equal(selected, true);
        assert.equal(active, 0);
        assert.ok(started < maxCalls, 'The checked SSE window capacity is exceeded');
        started++;
        active++;
        try {
          const receipt = await exchange();
          assert.deepEqual(receipt, expected);
          finished++;
          return receipt;
        } finally {
          active--;
        }
      },
    },
    validate(operation) {
      assert.equal(operation, realtimeWindowOperations[0]);
      selected = true;
      return (receipt) => {
        assert.equal(closed, false);
        assert.ok(checked < finished);
        assert.deepEqual(receipt, expected);
        checked++;
      };
    },
    complete({ measure, records }) {
      try {
        assert.equal(closed, false);
        assert.equal(measure, true);
        assert.equal(records.length, 1);
        const record = records[0];
        assert.equal(record.operation, realtimeWindowOperations[0]);
        for (const n of [record.helperCalls, record.warmupHelperCalls])
          assert.ok(Number.isSafeInteger(n) && n > 0);
        const total = record.helperCalls + record.warmupHelperCalls;
        assert.ok(total <= maxCalls);
        assert.equal(active, 0);
        assert.equal(started, total);
        assert.equal(finished, total);
        assert.equal(checked, total);
        assert.equal(record.sampleCount, record.helperCalls);
        assert.equal(record.rawLatency.unit, 'batch-milliseconds');
        assert.equal(record.rawLatency.values.length, record.sampleCount);
        assert.ok(record.rawLatency.values.every((v) => Number.isFinite(v) && v >= 0));
        return {
          sampledStreams: record.helperCalls,
          warmupStreams: record.warmupHelperCalls,
          checkedStreams: checked,
          actualEvents: checked * 3,
          actualUtf8Bytes: checked * expectedUtf8Bytes,
          independentlyVerifiedFrames: true,
          retainedReceipts: 0,
          retainedEventBodies: 0,
          activeCallbacks: active,
          numericObservationLimit: maxCalls,
        };
      } finally {
        closed = true;
      }
    },
  };
}
