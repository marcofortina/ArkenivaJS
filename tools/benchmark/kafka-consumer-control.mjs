// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';

function receipt(value) {
  assert.ok(value && typeof value === 'object' && !Array.isArray(value));
  assert.deepEqual(Object.keys(value).sort(), ['offset', 'partition']);
  assert.ok(
    Number.isSafeInteger(value.partition) && value.partition >= 0 && value.partition <= 1023,
  );
  assert.ok(typeof value.offset === 'string' && /^(?:0|[1-9][0-9]{0,18})$/.test(value.offset));
  assert.ok(BigInt(value.offset) < 9223372036854775807n);
  return { partition: value.partition, offset: value.offset };
}

/** Own one actual injection until the matching group commit is broker-visible. */
export function createKafkaConsumerControl(markers, expected) {
  assert.ok(Array.isArray(markers) && markers.length === 4 && new Set(markers).size === 4);
  assert.ok(
    markers.every((marker) => typeof marker === 'string' && /^[A-Za-z0-9._-]{1,128}$/.test(marker)),
  );
  assert.ok(Number.isSafeInteger(expected) && expected >= 3 && expected <= 4803);
  const states = new Map(
    markers.map((marker) => [
      marker,
      {
        ready: false,
        index: 0,
        pending: undefined,
        checking: false,
        failed: false,
        previous: undefined,
      },
    ]),
  );
  const state = (marker) => {
    const value = states.get(marker);
    assert.ok(value && !value.failed);
    return value;
  };
  const index = (value, selected) => {
    assert.ok(Number.isSafeInteger(selected) && selected === value.index && selected < expected);
    assert.equal(value.ready, true);
  };
  return Object.freeze({
    ready(marker) {
      const value = state(marker);
      assert.equal(value.ready, false);
      value.ready = true;
    },
    async publish(marker, selected, send) {
      const value = state(marker);
      index(value, selected);
      assert.equal(value.pending, undefined, 'The previous Kafka injection still owns admission');
      value.pending = {};
      try {
        const row = receipt(await send());
        if (value.previous) {
          assert.equal(row.partition, value.previous.partition);
          assert.ok(BigInt(row.offset) > BigInt(value.previous.offset));
        }
        value.pending.receipt = Object.freeze(row);
        return { ...row };
      } catch (error) {
        value.failed = true;
        throw error;
      }
    },
    async confirm(marker, selected, input, probe) {
      const value = state(marker);
      index(value, selected);
      assert.equal(value.checking, false);
      assert.ok(value.pending?.receipt);
      assert.deepEqual(receipt(input), value.pending.receipt);
      value.checking = true;
      try {
        const committed = await probe(
          value.pending.receipt.partition,
          (BigInt(value.pending.receipt.offset) + 1n).toString(),
        );
        assert.ok(typeof committed === 'string' && /^(?:0|[1-9][0-9]{0,18})$/.test(committed));
        assert.ok(BigInt(committed) <= 9223372036854775807n);
        assert.ok(BigInt(committed) >= BigInt(value.pending.receipt.offset) + 1n);
        value.previous = value.pending.receipt;
        value.pending = undefined;
        value.index++;
        return { committed: true };
      } catch (error) {
        value.failed = true;
        throw error;
      } finally {
        value.checking = false;
      }
    },
    complete() {
      for (const value of states.values()) {
        assert.equal(value.failed, false);
        assert.equal(value.ready, true);
        assert.equal(value.index, expected);
        assert.equal(value.pending, undefined);
        assert.equal(value.checking, false);
      }
      return {
        actualNativePublications: 4 * expected,
        independentlyObservedGroupCommits: 4 * expected,
        everCommittedConsumerGroups: 4,
        retainedPendingRows: 0,
        releaseGate: false,
      };
    },
  });
}
