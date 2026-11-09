// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { redisConnection } from './redis-workload.mjs';

export const redisWindowOperations = Object.freeze(['roundtrip-ephemeral-keys']);
export const redisWindowKeys = Object.freeze(['window-entry', 'window-counter']);

/** Use two fresh private keys per portable four-command roundtrip; preserve legacy TTL/counters. */
export async function prepareRedisWindow(service, fixture, { maxCalls = 4800 } = {}) {
  assert.ok(Number.isSafeInteger(maxCalls) && maxCalls >= 1 && maxCalls <= 4800);
  redisConnection(fixture);
  const logical = redisWindowKeys.map((name) => fixture.namespace + name),
    physical = logical.map((name) => service.physical(name)),
    inspector = service.inspect();
  for (const key of physical)
    assert.ok((await inspector.get(key)) === null, 'The selected Redis window key already exists');
  let selected = false,
    closed = false,
    started = 0,
    finished = 0,
    checked = 0,
    active = 0,
    settlement = Promise.resolve(),
    closing;
  const open = () => assert.equal(closed, false, 'The Redis window observation is already closed');
  const close = () => {
    closed = true;
    return (closing ??= (async () => {
      await settlement;
      const deleted = await inspector.del(physical);
      assert.ok(Number.isSafeInteger(deleted) && deleted >= 0 && deleted <= 2);
    })());
  };
  return {
    close,
    workload: {
      async [redisWindowOperations[0]]() {
        open();
        assert.equal(selected, true);
        assert.equal(active, 0);
        assert.ok(started < maxCalls, 'The selected Redis window capacity is exceeded');
        started++;
        active++;
        let settle;
        settlement = new Promise((done) => {
          settle = done;
        });
        try {
          assert.equal(await service.redis.set(logical[0], fixture.marker, { ttlMs: 30000 }), true);
          open();
          assert.ok(
            (await service.redis.get(logical[0])) === fixture.marker,
            'The Redis window value changed',
          );
          open();
          assert.equal(await service.redis.increment(logical[1], 1), 1);
          open();
          assert.equal(await service.redis.del(logical), 2);
          open();
          finished++;
          return 4;
        } finally {
          active--;
          settle();
        }
      },
    },
    validate(operation) {
      assert.equal(operation, redisWindowOperations[0]);
      selected = true;
      return (value) => {
        open();
        assert.equal(value, 4);
        assert.ok(checked < finished);
        checked++;
      };
    },
    async complete(records) {
      open();
      closed = true;
      try {
        assert.equal(records.length, 1);
        const record = records[0],
          expected = record.helperCalls + record.warmupHelperCalls;
        assert.equal(record.operation, redisWindowOperations[0]);
        assert.equal(record.sampleCount, record.helperCalls);
        for (const count of [record.helperCalls, record.warmupHelperCalls])
          assert.ok(Number.isSafeInteger(count) && count > 0);
        assert.ok(expected <= maxCalls);
        assert.equal(record.rawLatency.unit, 'batch-milliseconds');
        assert.equal(record.rawLatency.values.length, record.sampleCount);
        assert.ok(record.rawLatency.values.every((value) => Number.isFinite(value) && value >= 0));
        assert.equal(active, 0);
        assert.equal(started, expected);
        assert.equal(finished, expected);
        assert.equal(checked, expected);
        for (const key of physical)
          assert.ok(
            (await inspector.get(key)) === null,
            'An owned Redis window key remains after completion',
          );
        return {
          checkedRoundtrips: checked,
          acknowledgedPortableCommands: 4 * checked,
          independentAbsentKeyReadbacks: 2,
          freshIncrementResultVerified: true,
          deleteCountPerCallback: 2,
          entryTtlMs: 30000,
          ownedEphemeralKeysRemaining: 0,
          activeCallbacks: active,
          retainedPrivateResultsAfterCompletion: 0,
          numericObservationLimit: maxCalls,
        };
      } finally {
        await close();
      }
    },
  };
}
