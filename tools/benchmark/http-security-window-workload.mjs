// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import {
  headerExchange,
  verifyHeaderResponse,
  headerSourceObservations,
  closeHeaderObservations,
} from './http-security-workload.mjs';

export const headerWindowOperations = Object.freeze(['headers']);

/** Check every real header response and reconcile actual route handlers without retaining bodies. */
export function headerWindowWorkload(service, fixture, { maxCalls = 4800 } = {}) {
  assert.ok(Number.isSafeInteger(maxCalls) && maxCalls >= 1 && maxCalls <= 4800);
  let selected = false,
    started = 0,
    finished = 0,
    checked = 0,
    active = 0,
    closed = false;
  return {
    workload: {
      async headers() {
        assert.equal(closed, false);
        assert.equal(selected, true);
        assert.equal(active, 0);
        assert.ok(started < maxCalls, 'The checked header window capacity is exceeded');
        started++;
        active++;
        try {
          const result = await headerExchange(service, '/headers', { awaitSocketClose: true });
          verifyHeaderResponse(result, fixture);
          finished++;
          return true;
        } finally {
          active--;
        }
      },
    },
    validate(operation) {
      assert.equal(operation, headerWindowOperations[0]);
      selected = true;
      return (receipt) => {
        assert.equal(closed, false);
        assert.ok(checked < finished);
        assert.equal(receipt, true);
        checked++;
      };
    },
    complete({ measure, records }) {
      try {
        assert.equal(closed, false);
        assert.equal(measure, true);
        assert.equal(records.length, 1);
        const record = records[0];
        assert.equal(record.operation, headerWindowOperations[0]);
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
        const source = headerSourceObservations(fixture);
        assert.equal(source.successHandlers, total + 1);
        assert.equal(source.failureHandlers, 1);
        assert.equal(source.rejectedRequests, 0);
        return {
          sampledResponses: record.helperCalls,
          warmupResponses: record.warmupHelperCalls,
          checkedHeaderResponses: checked,
          actualSuccessHandlers: source.successHandlers,
          actualFailureHandlers: source.failureHandlers,
          rejectedRequests: source.rejectedRequests,
          physicalSocketsClosed: true,
          retainedResults: 0,
          activeCallbacks: active,
          numericObservationLimit: maxCalls,
          csrfMeasured: false,
          tlsMeasured: false,
        };
      } finally {
        closed = true;
        closeHeaderObservations(fixture);
      }
    },
  };
}
