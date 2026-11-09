// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { mongoReadWorkload, completeMongoRead, closeMongoRead } from './mongodb-workload.mjs';

export const mongoWindowOperations = Object.freeze(['find-one-owned-bson-document']);

/** Reuse actual MongoDB BSON reads and passive driver command accounting while checking each completed read. */
export function mongoWindowWorkload(service, fixture, { maxCalls = 4800 } = {}) {
  assert.ok(Number.isSafeInteger(maxCalls) && maxCalls >= 1 && maxCalls <= 4800);
  const base = mongoReadWorkload(service, fixture),
    operation = mongoWindowOperations[0];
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
        assert.ok(started < maxCalls, 'The selected MongoDB window capacity is exceeded');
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
        assert.equal(value, 1);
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
        const observed = await completeMongoRead(service, { measure: true, records, fixture });
        assert.equal(observed.actualCallbacks, checked);
        assert.equal(observed.findCommandsStarted, checked);
        assert.equal(observed.findCommandsSucceeded, checked);
        assert.equal(observed.findCommandsFailed, 0);
        assert.equal(observed.getMoreCommandsStarted, 0);
        assert.equal(observed.outstandingCommands, 0);
        assert.equal(observed.ownedCollectionsRemaining, 0);
        return {
          ...observed,
          checkedBsonReads: checked,
          activeCallbacks: active,
          retainedPrivateResultsAfterCompletion: 0,
          numericObservationLimit: maxCalls,
        };
      } finally {
        closeMongoRead(service);
      }
    },
  };
}
