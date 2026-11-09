// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { mariadbQueryWorkload, completeMariadbQuery } from './mariadb-query-workload.mjs';

export const mariadbQueryWindowOperations = Object.freeze(['queryOne']);

/** Reuse actual verified-TLS bound SELECT rows while checking every result. */
export function mariadbQueryWindowWorkload(service, fixture, { maxCalls = 4800 } = {}) {
  assert.ok(Number.isSafeInteger(maxCalls) && maxCalls >= 1 && maxCalls <= 4800);
  let base = mariadbQueryWorkload(service, fixture);
  const operation = mariadbQueryWindowOperations[0];
  let selected = false,
    started = 0,
    finished = 0,
    checked = 0,
    active = 0,
    completed = false;
  return {
    workload: {
      async [operation]() {
        assert.equal(completed, false);
        assert.equal(selected, true);
        assert.equal(active, 0);
        assert.ok(started < maxCalls, 'The selected MariaDB window capacity is exceeded');
        started++;
        active++;
        try {
          await base[operation]();
          assert.equal(completed, false);
          finished++;
          return true;
        } finally {
          active--;
        }
      },
    },
    validate(selectedOperation) {
      assert.equal(selectedOperation, operation);
      selected = true;
      return (value) => {
        assert.equal(completed, false);
        assert.ok(checked < finished);
        assert.equal(value, true);
        checked++;
      };
    },
    close() {
      completed = true;
      base = undefined;
    },
    async complete(records) {
      assert.equal(completed, false);
      completed = true;
      try {
        assert.equal(records.length, 1);
        const record = records[0],
          expected = record.helperCalls + record.warmupHelperCalls;
        assert.equal(record.operation, operation);
        assert.equal(record.sampleCount, record.helperCalls);
        assert.equal(record.rawLatency.unit, 'batch-milliseconds');
        assert.equal(record.rawLatency.values.length, record.sampleCount);
        assert.ok(record.rawLatency.values.every((value) => Number.isFinite(value) && value >= 0));
        for (const count of [record.helperCalls, record.warmupHelperCalls])
          assert.ok(Number.isSafeInteger(count) && count > 0);
        assert.ok(expected <= maxCalls);
        assert.equal(active, 0);
        assert.equal(started, expected);
        assert.equal(finished, expected);
        assert.equal(checked, expected);
        const observed = await completeMariadbQuery(service);
        return {
          ...observed,
          checkedBoundQueries: checked,
          activeCallbacks: active,
          retainedPrivateResultsAfterCompletion: 0,
          numericObservationLimit: maxCalls,
        };
      } finally {
        base = undefined;
      }
    },
  };
}
