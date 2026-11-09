// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { natsWorkload, natsObservations, closeNatsWorkload } from './nats-workload.mjs';

export const natsWindowOperations = Object.freeze(['publish-flush-and-dual-observed-receipt']);

/** Reuse actual mutual-TLS Core NATS publications and dual observed receipts while checking each completed publication. */
export function natsWindowWorkload(service, fixture, { maxCalls = 4800 } = {}) {
  assert.ok(Number.isSafeInteger(maxCalls) && maxCalls >= 1 && maxCalls <= 4800);
  const base = natsWorkload(service),
    operation = natsWindowOperations[0];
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
        assert.ok(started < maxCalls, 'The selected NATS window capacity is exceeded');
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
        assert.equal(records[0].operation, operation);
        const expected = records[0].helperCalls + records[0].warmupHelperCalls;
        for (const count of [records[0].helperCalls, records[0].warmupHelperCalls])
          assert.ok(Number.isSafeInteger(count) && count > 0);
        assert.ok(expected <= maxCalls);
        assert.equal(active, 0);
        assert.equal(started, expected);
        assert.equal(finished, expected);
        assert.equal(checked, expected);
        const observed = await natsObservations(service, { measure: true, records });
        for (const key of [
          'actualPublicationCallbacks',
          'completedPublications',
          'nativeObservedDeliveries',
          'serviceHandlerDeliveries',
          'unacknowledgedReceipts',
        ])
          assert.equal(observed[key], checked);
        for (const key of [
          'activeCallbacks',
          'pendingReceipts',
          'ownedSubscriptions',
          'independentConnections',
        ])
          assert.equal(observed[key], 0);
        assert.equal(observed.acknowledged, false);
        return {
          ...observed,
          checkedPublications: checked,
          activeCallbacks: active,
          retainedPrivateResultsAfterCompletion: 0,
          numericObservationLimit: maxCalls,
        };
      } finally {
        await closeNatsWorkload(service);
      }
    },
  };
}
