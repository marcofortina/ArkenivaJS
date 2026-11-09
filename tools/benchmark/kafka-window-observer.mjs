// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { types } from 'node:util';

function receipt(value) {
  assert.ok(value && typeof value === 'object' && !types.isProxy(value) && !Array.isArray(value));
  const descriptors = Object.getOwnPropertyDescriptors(value);
  assert.deepEqual(Object.keys(descriptors).sort(), ['offset', 'partition']);
  for (const key of ['offset', 'partition']) assert.ok(Object.hasOwn(descriptors[key], 'value'));
  const partition = descriptors.partition.value,
    offset = descriptors.offset.value;
  assert.ok(Number.isSafeInteger(partition) && partition >= 0 && partition <= 1023);
  assert.ok(typeof offset === 'string' && /^(?:0|[1-9][0-9]{0,18})$/.test(offset));
  assert.ok(BigInt(offset) <= 9223372036854775807n);
  return Object.freeze({ partition, offset });
}

/** Match each actual observer offset once without retaining the complete campaign. */
export function createKafkaWindowObserver(markers, expected) {
  assert.ok(Array.isArray(markers) && markers.length === 4 && new Set(markers).size === 4);
  assert.ok(
    markers.every((marker) => typeof marker === 'string' && /^[A-Za-z0-9._-]{1,128}$/.test(marker)),
  );
  assert.ok(Number.isSafeInteger(expected) && expected >= 1 && expected <= 4800);
  const states = new Map(
    markers.map((marker) => [
      marker,
      {
        initial: [],
        pending: undefined,
        previous: undefined,
        lastMatched: undefined,
        seen: 0,
        checked: 0,
        verified: false,
      },
    ]),
  );
  let maximumRetainedRows = 0;
  const state = (marker) => {
    const value = states.get(marker);
    assert.ok(value);
    return value;
  };
  const retained = () =>
    [...states.values()].reduce(
      (sum, value) => sum + value.initial.length + (value.pending ? 1 : 0),
      0,
    );
  return Object.freeze({
    owns: (marker) => states.has(marker),
    index(marker) {
      const value = state(marker);
      assert.equal(value.pending, undefined, 'The previous Kafka observation still owns admission');
      assert.ok(value.seen < expected + 3);
      assert.ok(value.seen < 3 || value.verified);
      return value.seen;
    },
    observe(marker, input) {
      const value = state(marker),
        row = receipt(input);
      this.index(marker);
      if (value.previous) {
        assert.equal(row.partition, value.previous.partition);
        assert.ok(BigInt(row.offset) > BigInt(value.previous.offset));
      }
      if (value.seen < 3) value.initial.push(row);
      else value.pending = row;
      value.seen++;
      value.previous = row;
      maximumRetainedRows = Math.max(maximumRetainedRows, retained());
    },
    verificationReady: (marker) => state(marker).seen === 3,
    confirmVerification(marker, inputs) {
      const value = state(marker);
      assert.equal(value.verified, false);
      assert.equal(value.seen, 3);
      assert.ok(Array.isArray(inputs) && inputs.length === 3);
      assert.deepEqual(inputs.map(receipt), value.initial);
      value.lastMatched = value.initial.at(-1);
      value.initial.length = 0;
      value.verified = true;
    },
    pending: (marker) => state(marker).pending !== undefined,
    verified: (marker) => state(marker).verified,
    preflight(marker, inputs) {
      const value = state(marker);
      assert.ok(value.verified && value.checked < expected);
      assert.ok(Array.isArray(inputs) && inputs.length === 1);
      const row = receipt(inputs[0]);
      assert.equal(row.partition, value.lastMatched.partition);
      assert.ok(BigInt(row.offset) > BigInt(value.lastMatched.offset));
    },
    confirm(marker, inputs) {
      const value = state(marker);
      this.preflight(marker, inputs);
      assert.ok(value.verified && value.pending && value.checked < expected);
      assert.ok(Array.isArray(inputs) && inputs.length === 1);
      assert.deepEqual(receipt(inputs[0]), value.pending);
      value.lastMatched = value.pending;
      value.pending = undefined;
      value.checked++;
    },
    complete() {
      for (const value of states.values()) {
        assert.equal(value.verified, true);
        assert.equal(value.seen, expected + 3);
        assert.equal(value.checked, expected);
        assert.equal(value.pending, undefined);
        assert.equal(value.initial.length, 0);
      }
      return {
        actualObservedRecords: 4 * (expected + 3),
        matchedProfileReceipts: 4,
        matchedSamplingProfiles: 4,
        maximumRetainedReceiptRows: maximumRetainedRows,
        retainedReceiptRowsAfterCompletion: retained(),
      };
    },
  });
}
