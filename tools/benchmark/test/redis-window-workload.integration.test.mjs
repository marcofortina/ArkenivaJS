// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { randomBytes } from 'node:crypto';
import { nativeRedis, verifyRedis } from '../redis-workload.mjs';
import { prepareRedisWindow, redisWindowOperations } from '../redis-window-workload.mjs';

const operation = redisWindowOperations[0];
// Admission/cleanup schema only; literal timings are not performance evidence.
const records = [
  {
    operation,
    sampleCount: 2,
    helperCalls: 2,
    warmupHelperCalls: 1,
    rawLatency: { unit: 'batch-milliseconds', values: [0, 0] },
  },
];
async function ownedService() {
  assert.equal(process.env.ARKENIVA_REDIS_DISPOSABLE, '1');
  const fixture = {
      url: process.env.ARKENIVA_REDIS_URL,
      namespace: 'redis-comparison:' + randomBytes(16).toString('hex') + ':',
      marker: 'owned-redis-window-value',
    },
    service = await nativeRedis(fixture);
  try {
    await verifyRedis(service, fixture);
    return { fixture, service };
  } catch (error) {
    await service.close();
    throw error;
  }
}

test(
  'Actual verified-TLS Redis windows bound portable acknowledgments and retire ephemeral keys',
  { timeout: 15000 },
  async () => {
    const f = await ownedService();
    let window;
    try {
      window = await prepareRedisWindow(f.service, f.fixture, { maxCalls: 3 });
      const check = window.validate(operation);
      for (let i = 0; i < 3; i++) check(await window.workload[operation]());
      await assert.rejects(window.workload[operation]());
      const result = await window.complete(records);
      assert.equal(result.checkedRoundtrips, 3);
      assert.equal(result.acknowledgedPortableCommands, 12);
      assert.equal(result.deleteCountPerCallback, 2);
      assert.equal(result.independentAbsentKeyReadbacks, 2);
      assert.equal(result.ownedEphemeralKeysRemaining, 0);
    } finally {
      try {
        await window?.close();
      } finally {
        await f.service.close();
      }
    }
  },
);

test(
  'Closing actual Redis windows settles held SET and prevents later mutation before cleanup',
  { timeout: 15000 },
  async () => {
    const f = await ownedService(),
      set = f.service.redis.set.bind(f.service.redis);
    let release, enter, window;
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
    try {
      window = await prepareRedisWindow(f.service, f.fixture);
      window.validate(operation);
      const pending = window.workload[operation]();
      await ready;
      await assert.rejects(window.workload[operation]());
      const closing = window.close();
      release();
      await assert.rejects(pending);
      await closing;
      for (const name of ['window-entry', 'window-counter'])
        assert.equal(
          await f.service.inspect().get(f.service.physical(f.fixture.namespace + name)),
          null,
        );
    } finally {
      release();
      try {
        await window?.close();
      } finally {
        await f.service.close();
      }
    }
  },
);
