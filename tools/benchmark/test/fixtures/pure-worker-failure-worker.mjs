// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { COMPONENTS } from '@arkenivajs/core';
import { runPureWorker } from '../../pure-worker.mjs';

runPureWorker({
  name: 'private-failure-stage-fixture',
  asynchronous: true,
  sustainedOperations: ['probe'],
  native: (fixture) => ({ fixture }),
  framework: () => ({ key: COMPONENTS.telemetry, telemetryOptions: { maxActiveSpans: 1 } }),
  async verify(service, fixture) {
    if (fixture.failAt === 'verification') throw new Error(fixture.marker);
    if (fixture.failAt === 'telemetry')
      await service.withSpan('benchmark.outer', () =>
        service.withSpan('benchmark.inner', () => true),
      );
    if (fixture.failAt === 'uncaught')
      globalThis.queueMicrotask(() => {
        throw new Error(fixture.marker);
      });
    return { unitPreflightCompleted: true };
  },
  workload: () => ({ probe: async () => true }),
  validateSample: () => (value) => assert.equal(value, true),
  complete(_service, { fixture }) {
    if (fixture.failAt === 'completion') throw new Error(fixture.marker);
  },
  close(service) {
    if (service.fixture.failAt === 'cleanup') throw new Error(service.fixture.marker);
  },
});
