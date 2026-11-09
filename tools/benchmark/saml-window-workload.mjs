// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { samlRedirectWorkload, completeSamlRedirect, closeSamlRedirect } from './saml-workload.mjs';

export const samlWindowOperations = Object.freeze(['signedRedirectCreation']);

/** Reuse actual signed Redirect transfers and independent signature verification while checking every result. */
export function samlWindowWorkload(service, fixture, { maxCalls = 4800 } = {}) {
  assert.ok(Number.isSafeInteger(maxCalls) && maxCalls >= 1 && maxCalls <= 4800);
  const base = samlRedirectWorkload(service),
    operation = samlWindowOperations[0];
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
        assert.ok(started < maxCalls, 'The selected SAML window capacity is exceeded');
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
        const observed = await completeSamlRedirect(service, { measure: true, records });
        assert.equal(observed.verifiedSignedCreations, checked);
        return {
          ...observed,
          checkedSignedRedirects: checked,
          activeCallbacks: active,
          retainedPrivateResultsAfterCompletion: 0,
          numericObservationLimit: maxCalls,
        };
      } finally {
        closeSamlRedirect(service);
      }
    },
  };
}
