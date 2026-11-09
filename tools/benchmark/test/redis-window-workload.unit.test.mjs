// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { prepareRedisWindow, redisWindowOperations } from '../redis-window-workload.mjs';

const fixture = {
    url: 'rediss://user:pass@localhost:16379/0?sslca=/owned/ca&prefix=owned:',
    namespace: 'redis-comparison:' + 'a'.repeat(32) + ':',
    marker: 'unit-private-redis-value',
  },
  operation = redisWindowOperations[0];
// Model metadata and literal timings only; native acknowledgments are verified in integration.
const records = [
  {
    operation,
    sampleCount: 2,
    helperCalls: 2,
    warmupHelperCalls: 1,
    rawLatency: { unit: 'batch-milliseconds', values: [0, 0] },
  },
];
function model() {
  const values = new Map(),
    trace = [],
    physical = (key) => 'owned:' + key,
    remove = async (keys) => keys.reduce((sum, key) => sum + Number(values.delete(key)), 0),
    inspector = { get: async (key) => values.get(key) ?? null, del: remove };
  const service = {
    physical,
    inspect: () => inspector,
    redis: {
      async set(key, value, options) {
        trace.push('set');
        assert.equal(options.ttlMs, 30000);
        values.set(physical(key), value);
        return true;
      },
      async get(key) {
        trace.push('get');
        return values.get(physical(key)) ?? null;
      },
      async increment(key, amount) {
        trace.push('increment');
        const next = Number(values.get(physical(key)) ?? 0) + amount;
        values.set(physical(key), String(next));
        return next;
      },
      async del(keys) {
        trace.push('del');
        return remove(keys.map(physical));
      },
    },
  };
  return { service, values, trace };
}

test('Redis windows bound four confirmed model operations and leave both ephemeral keys absent', async () => {
  for (const maxCalls of [0, 4801, 1.5])
    await assert.rejects(prepareRedisWindow({}, fixture, { maxCalls }));
  const f = model(),
    window = await prepareRedisWindow(f.service, fixture, { maxCalls: 3 }),
    check = window.validate(operation);
  assert.throws(() => window.validate('foreign'));
  for (let i = 0; i < 3; i++) check(await window.workload[operation]());
  await assert.rejects(window.workload[operation]());
  const result = await window.complete(records);
  assert.equal(result.checkedRoundtrips, 3);
  assert.equal(result.acknowledgedPortableCommands, 12);
  assert.equal(result.ownedEphemeralKeysRemaining, 0);
  assert.deepEqual(
    f.trace,
    Array.from({ length: 3 }, () => ['set', 'get', 'increment', 'del']).flat(),
  );
  assert.equal(f.values.size, 0);
  await window.close();
});

test('Redis windows preserve preexisting model data and clean partial or unvalidated owned work', async () => {
  const existing = model(),
    key = existing.service.physical(fixture.namespace + 'window-entry');
  existing.values.set(key, 'preexisting');
  await assert.rejects(prepareRedisWindow(existing.service, fixture));
  assert.equal(existing.values.get(key), 'preexisting');
  for (const kind of ['changed', 'unchecked', 'malformed']) {
    const f = model(),
      window = await prepareRedisWindow(f.service, fixture),
      check = window.validate(operation);
    if (kind === 'changed') {
      f.service.redis.get = async () => 'changed';
      await assert.rejects(window.workload[operation]());
    } else
      for (let i = 0; i < 3; i++) {
        const value = await window.workload[operation]();
        if (kind !== 'unchecked') check(value);
      }
    await assert.rejects(
      window.complete(kind === 'malformed' ? [{ ...records[0], sampleCount: 999 }] : records),
    );
    assert.equal(f.values.size, 0);
    await assert.rejects(window.workload[operation]());
  }
});

test('Redis close awaits held model acknowledgment and stops further commands before owned cleanup', async () => {
  const f = model(),
    set = f.service.redis.set.bind(f.service.redis);
  let release, enter;
  const gate = new Promise((done) => {
      release = done;
    }),
    ready = new Promise((done) => {
      enter = done;
    });
  f.service.redis.set = async (...args) => {
    const result = await set(...args);
    enter();
    await gate;
    return result;
  };
  const window = await prepareRedisWindow(f.service, fixture);
  window.validate(operation);
  const pending = window.workload[operation]();
  await ready;
  await assert.rejects(window.workload[operation]());
  const closing = window.close();
  release();
  await assert.rejects(pending);
  await closing;
  assert.equal(f.values.size, 0);
  assert.deepEqual(f.trace, ['set']);
});
