// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import { COMPONENTS } from '@arkenivajs/core';
import { redisPlugin } from '@arkenivajs/database-redis';
import { runPureWorker } from './pure-worker.mjs';
import { prepareRedisWindow, redisWindowOperations } from './redis-window-workload.mjs';
import {
  redisConnection,
  cleanupRedis,
  nativeRedis,
  verifyRedis,
  redisWorkload,
  completeRedis,
} from './redis-workload.mjs';

const key = Symbol('redis-comparison');
let active;
runPureWorker({
  sustainedOperations: redisWindowOperations,
  validateSample: (operation) => active.validate(operation),
  name: 'redis',
  retainRawSamples: true,
  asynchronous: true,
  iterations: 100,
  warmupIterations: 20,
  native: nativeRedis,
  framework(fixture) {
    const { prefix } = redisConnection(fixture);
    process.env.ARKENIVA_REDIS_COMPARISON_URL = fixture.url;
    return {
      plugins: [redisPlugin()],
      databases: {
        values: { driver: 'redis', connectionStringEnv: 'ARKENIVA_REDIS_COMPARISON_URL' },
      },
      key,
      plugin: {
        id: 'redis-comparison',
        version: '1.0.0',
        capabilities: new Set(),
        dependencies: ['database-redis'],
        init(context) {
          context.provide(key, {
            redis: context.require(COMPONENTS.redis),
            inspect: () => context.require(COMPONENTS.redis).native(),
            physical: (name) => prefix + name,
            workloadCalls: 0,
          });
        },
        async close(context) {
          try {
            await active?.close();
          } finally {
            await cleanupRedis(context.require(key), fixture);
          }
        },
      },
    };
  },
  async verify(service, fixture) {
    const result = await verifyRedis(service, fixture);
    if (fixture.checkedWindow) active = await prepareRedisWindow(service, fixture);
    return result;
  },
  workload: (service, fixture) =>
    fixture.checkedWindow ? active.workload : redisWorkload(service, fixture),
  complete: (service, state) =>
    state.fixture.checkedWindow ? active.complete(state.records) : completeRedis(service, state),
  close: async (service) => {
    try {
      await active?.close();
    } finally {
      await service.close();
    }
  },
});
