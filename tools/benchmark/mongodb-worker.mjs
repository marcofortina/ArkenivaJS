// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import { COMPONENTS } from '@arkenivajs/core';
import { mongodbPlugin } from '@arkenivajs/database-mongodb';
import { runPureWorker } from './pure-worker.mjs';
import { mongoWindowOperations, mongoWindowWorkload } from './mongodb-window-workload.mjs';
import {
  nativeMongo,
  mongodbConnection,
  verifyMongo,
  prepareMongoRead,
  mongoReadWorkload,
  completeMongoRead,
  closeMongoRead,
} from './mongodb-workload.mjs';

let active, activeService;
runPureWorker({
  sustainedOperations: mongoWindowOperations,
  validateSample: (operation) => active.validate(operation),
  name: 'mongodb',
  asynchronous: true,
  iterations: 100,
  warmupIterations: 20,
  retainRawSamples: true,
  native: nativeMongo,
  framework(fixture) {
    mongodbConnection(fixture);
    process.env.ARKENIVA_MONGODB_COMPARISON_URL = fixture.url;
    return {
      plugin: mongodbPlugin(),
      key: COMPONENTS.mongo,
      dispose: () => closeMongoRead(activeService),
      databases: {
        documents: { driver: 'mongodb', connectionStringEnv: 'ARKENIVA_MONGODB_COMPARISON_URL' },
      },
    };
  },
  async verify(service, fixture) {
    activeService = service;
    const result = await verifyMongo(service, fixture);
    if (fixture.readCollection !== undefined) await prepareMongoRead(service, fixture);
    return result;
  },
  workload(service, fixture) {
    if (fixture.checkedWindow) {
      active = mongoWindowWorkload(service, fixture);
      return active.workload;
    }
    return mongoReadWorkload(service, fixture);
  },
  complete: (service, state) =>
    state.fixture.checkedWindow
      ? active.complete(state.records)
      : completeMongoRead(service, state),
  close: async (service) => {
    closeMongoRead(service);
    await service?.close();
  },
});
