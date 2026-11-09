// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { runPureWorker } from '../../pure-worker.mjs';

runPureWorker({
  name: 'private-failure-stage-fixture',
  asynchronous: true,
  sustainedOperations: ['probe'],
  native: (fixture) => ({ fixture }),
  verify(service) {
    if (service.fixture.failAt === 'verification') throw new Error(service.fixture.marker);
    if (service.fixture.failAt === 'uncaught')
      globalThis.queueMicrotask(() => {
        throw new Error(service.fixture.marker);
      });
    return { unitPreflightCompleted: true };
  },
  workload: () => ({ probe: async () => true }),
  validateSample: () => (value) => assert.equal(value, true),
  complete(service) {
    if (service.fixture.failAt === 'completion') throw new Error(service.fixture.marker);
  },
  close(service) {
    if (service.fixture.failAt === 'cleanup') throw new Error(service.fixture.marker);
  },
});
