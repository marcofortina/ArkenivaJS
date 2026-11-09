// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { ldapWorkload, ldapObservations, closeLdapObservations } from './ldap-workload.mjs';

export const ldapWindowOperations = Object.freeze(['verified-service-bind-and-user-search']);

/** Reuse actual verified LDAPS binds and projected searches while checking every result. */
export function ldapWindowWorkload(service, fixture, { maxCalls = 4800 } = {}) {
  assert.ok(Number.isSafeInteger(maxCalls) && maxCalls >= 1 && maxCalls <= 4800);
  const base = ldapWorkload(service, fixture),
    operation = ldapWindowOperations[0];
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
        assert.ok(started < maxCalls, 'The selected LDAP window capacity is exceeded');
        started++;
        active++;
        try {
          const result = await base[operation]();
          finished++;
          return result;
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
      try {
        assert.equal(records.length, 1);
        const expected = records[0].helperCalls + records[0].warmupHelperCalls;
        for (const count of [records[0].helperCalls, records[0].warmupHelperCalls])
          assert.ok(Number.isSafeInteger(count) && count > 0);
        assert.ok(expected <= maxCalls);
        assert.equal(active, 0);
        assert.equal(started, expected);
        assert.equal(finished, expected);
        assert.equal(checked, expected);
        const observed = await ldapObservations(service, { measure: true, records, fixture });
        assert.equal(observed.actualSearchCallbacks, checked);
        assert.equal(observed.successfulProjectedSearches, checked);
        return {
          ...observed,
          checkedProjectedSearches: checked,
          activeCallbacks: active,
          retainedPrivateResultsAfterCompletion: 0,
          numericObservationLimit: maxCalls,
        };
      } finally {
        closeLdapObservations(service);
      }
    },
  };
}
