// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import { amqpPlugin, AMQP_CAPABILITY } from '@arkenivajs/messaging-amqp';
import { runPureWorker } from './pure-worker.mjs';
import { amqpWindowOperations, createAmqpWindowWorkload } from './amqp-window-workload.mjs';
import {
  amqpSettings,
  nativeAmqp,
  verifyAmqp,
  amqpWorkload,
  completeAmqpWorkload,
  amqpIterations,
  amqpWarmupIterations,
} from './amqp-workload.mjs';

let active;
runPureWorker({
  name: 'amqp',
  sustainedOperations: amqpWindowOperations,
  asynchronousValidation: true,
  validateSample: (operation) => active.validate(operation),
  asynchronous: true,
  iterations: amqpIterations,
  warmupIterations: amqpWarmupIterations,
  retainRawSamples: true,
  native: nativeAmqp,
  framework: (fixture) => ({
    plugin: amqpPlugin(amqpSettings(fixture)),
    key: AMQP_CAPABILITY,
    dispose: () => active?.close(),
  }),
  async verify(service, fixture) {
    const result = await verifyAmqp(service, fixture);
    if (fixture.checkedWindow) active = await createAmqpWindowWorkload(service, fixture);
    return result;
  },
  workload: (service, fixture) =>
    fixture.checkedWindow ? active.workload : amqpWorkload(service, fixture),
  complete: (service, state) =>
    state.fixture.checkedWindow
      ? active.complete(state.records)
      : completeAmqpWorkload(service, state),
  async close(service) {
    try {
      await active?.close();
    } finally {
      await service?.close();
    }
  },
});
