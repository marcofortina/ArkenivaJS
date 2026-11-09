// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { cacheKeys, cacheWorkload } from './cache-workload.mjs';

export const cacheWindowOperations = Object.freeze(['roundtrip']);

/** Reuse real verified-TLS set/get/delete calls while checking each completed roundtrip. */
export function cacheWindowWorkload(service, fixture, { maxCalls = 4800 } = {}) {
  assert.ok(Number.isSafeInteger(maxCalls) && maxCalls >= 1 && maxCalls <= 4800);
  const base = cacheWorkload(service, fixture),
    operation = cacheWindowOperations[0];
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
        assert.ok(started < maxCalls, 'The selected cache window capacity is exceeded');
        started++;
        active++;
        try {
          const result = await base[operation]();
          assert.equal(result, undefined);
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
    async complete(records) {
      assert.equal(completed, false);
      completed = true;
      assert.equal(records.length, 1);
      assert.equal(records[0].operation, operation);
      const expected = records[0].helperCalls + records[0].warmupHelperCalls;
      for (const count of [records[0].helperCalls, records[0].warmupHelperCalls])
        assert.ok(Number.isSafeInteger(count) && count > 0);
      assert.ok(expected <= maxCalls);
      assert.equal(active, 0);
      assert.equal(started, expected);
      assert.equal(finished, expected);
      assert.equal(checked, expected);
      assert.equal(service.inspect().isReady, true);
      for (const key of cacheKeys)
        assert.equal(await service.inspect().get(service.physical(key)), null);
      return {
        actualCompletedRoundtrips: finished,
        checkedRoundtrips: checked,
        sampledRoundtrips: records[0].helperCalls,
        warmupRoundtrips: records[0].warmupHelperCalls,
        acknowledgedCacheCalls: 3 * finished,
        independentAbsentKeyReadbacks: cacheKeys.length,
        nativeRedisReady: true,
        activeCallbacks: active,
        retainedPrivateResultsAfterCompletion: 0,
        numericObservationLimit: maxCalls,
      };
    },
  };
}
