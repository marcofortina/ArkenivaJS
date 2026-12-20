// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';

export const ldapGroupWindowOperations = Object.freeze(['resolveNestedGroups']);

/** Require validation of every offered traversal while retaining only bounded numeric counters. */
export function ldapGroupWindowWorkload(controller, { maxCalls = 4800 } = {}) {
  assert.ok(Number.isSafeInteger(maxCalls) && maxCalls >= 1 && maxCalls <= 4800);
  const operation = ldapGroupWindowOperations[0];
  let selected = false,
    started = 0,
    finished = 0,
    checked = 0,
    active = false,
    closed = false;
  return {
    workload: {
      async [operation]() {
        try {
          assert.equal(closed, false);
          assert.equal(selected, true);
          assert.equal(active, false);
          assert.ok(started < maxCalls, 'The LDAP group offer capacity is exceeded');
          started++;
          active = true;
          const value = await controller.workload[operation]();
          assert.equal(closed, false);
          finished++;
          return value;
        } catch (cause) {
          closed = true;
          controller.close();
          throw cause;
        } finally {
          active = false;
        }
      },
    },
    validate(name) {
      assert.equal(closed, false);
      assert.equal(name, operation);
      selected = true;
      return (value) => {
        assert.equal(closed, false);
        assert.ok(checked < finished);
        assert.equal(value, true);
        checked++;
      };
    },
    async complete(records) {
      try {
        assert.equal(closed, false);
        assert.equal(active, false);
        closed = true;
        assert.equal(records.length, 1);
        const row = records[0],
          expected = row.helperCalls + row.warmupHelperCalls;
        assert.equal(row.operation, operation);
        for (const count of [row.helperCalls, row.warmupHelperCalls])
          assert.ok(Number.isSafeInteger(count) && count > 0);
        assert.ok(expected <= maxCalls);
        for (const count of [started, finished, checked]) assert.equal(count, expected);
        return {
          ...(await controller.complete(expected)),
          checkedOfferedGroupResults: checked,
          retainedPrivateResultsAfterCompletion: 0,
          numericObservationLimit: maxCalls,
        };
      } finally {
        closed = true;
        controller.close();
      }
    },
  };
}
