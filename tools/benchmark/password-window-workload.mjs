// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';

export const passwordWindowOperations = Object.freeze(['verifyCurrentPassword']);

/** Consume each actual KDF verification result without accumulating private outcomes. */
export function passwordWindowWorkload(service, fixture, { maxCalls = 4800 } = {}) {
  assert.ok(Number.isSafeInteger(maxCalls) && maxCalls >= 1 && maxCalls <= 4800);
  assert.equal(typeof fixture.plain, 'string');
  assert.equal(typeof fixture.currentPhc, 'string');
  const stored = Object.freeze({ scheme: 'argon2id', phc: fixture.currentPhc });
  let selected = false,
    started = 0,
    finished = 0,
    checked = 0,
    active = 0,
    completed = false;
  return {
    workload: {
      async verifyCurrentPassword() {
        assert.equal(completed, false);
        assert.equal(selected, true);
        assert.equal(active, 0);
        assert.ok(started < maxCalls, 'The selected password window capacity is exceeded');
        started++;
        active++;
        try {
          const result = await service.verify(fixture.plain, stored);
          finished++;
          return result;
        } finally {
          active--;
        }
      },
    },
    validate(operation) {
      assert.equal(operation, 'verifyCurrentPassword');
      selected = true;
      return (value) => {
        assert.equal(completed, false);
        assert.ok(checked < finished);
        assert.deepEqual(value, { valid: true, rehashRecommended: false });
        checked++;
      };
    },
    complete(records) {
      assert.equal(completed, false);
      completed = true;
      assert.equal(records.length, 1);
      const record = records[0],
        expected = record.helperCalls + record.warmupHelperCalls;
      assert.equal(record.operation, 'verifyCurrentPassword');
      for (const count of [record.helperCalls, record.warmupHelperCalls])
        assert.ok(Number.isSafeInteger(count) && count > 0);
      assert.ok(expected <= maxCalls);
      assert.equal(active, 0);
      assert.equal(started, expected);
      assert.equal(finished, expected);
      assert.equal(checked, expected);
      return {
        sampledVerifications: record.helperCalls,
        warmupVerifications: record.warmupHelperCalls,
        checkedVerifications: checked,
        actualCompletedVerifications: finished,
        allPositiveAndCurrent: true,
        activeCallbacks: active,
        retainedVerificationResultsAfterCompletion: 0,
        numericObservationLimit: maxCalls,
      };
    },
  };
}
