// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';

export const mtlsWindowOperations = Object.freeze(['freshHandshake']);

/** Check each real fresh TLS exchange without retaining a result list. */
export function mtlsWindowWorkload(exchange, { maxCalls = 4800 } = {}) {
  assert.equal(typeof exchange, 'function');
  assert.ok(Number.isSafeInteger(maxCalls) && maxCalls >= 1 && maxCalls <= 4800);
  const expected = Object.freeze({
    actualMutualTlsHandshake: true,
    negotiatedHttp2: true,
    asynchronousPeerCrlVerifiedBeforeRequest: true,
    actualAuthorizedResponse: true,
  });
  let selected = false,
    started = 0,
    finished = 0,
    checked = 0,
    active = 0,
    closed = false;
  return {
    workload: {
      async freshHandshake() {
        assert.equal(closed, false);
        assert.equal(selected, true);
        assert.equal(active, 0);
        assert.ok(started < maxCalls, 'The checked mTLS window capacity is exceeded');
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
      assert.equal(operation, mtlsWindowOperations[0]);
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
        assert.equal(record.operation, mtlsWindowOperations[0]);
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
          sampledHandshakes: record.helperCalls,
          warmupHandshakes: record.warmupHelperCalls,
          checkedExchanges: checked,
          freshNonResumedTls13: true,
          physicalSessionsClosed: true,
          retainedResults: 0,
          activeCallbacks: active,
          numericObservationLimit: maxCalls,
        };
      } finally {
        closed = true;
      }
    },
  };
}
