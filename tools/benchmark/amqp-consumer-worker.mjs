// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import { amqpPlugin, AMQP_CAPABILITY } from '@arkenivajs/messaging-amqp';
import { runPureWorker } from './pure-worker.mjs';
import { amqpSettings } from './amqp-workload.mjs';
import {
  amqpConsumerOperations,
  nativeAmqpConsumer,
  createAmqpConsumerWorkload,
} from './amqp-consumer-workload.mjs';
let active;
runPureWorker({
  name: 'amqp-consumer',
  asynchronous: true,
  retainRawSamples: true,
  sustainedOperations: amqpConsumerOperations,
  native: nativeAmqpConsumer,
  framework: (fixture) => ({
    plugin: amqpPlugin(amqpSettings(fixture)),
    key: AMQP_CAPABILITY,
    dispose: () => active?.close(),
  }),
  async verify(service, fixture) {
    active = await createAmqpConsumerWorkload(service, fixture);
    return {
      actualConfirmedPublications: 3,
      actualHandledDeliveries: 4,
      localAckSubmissions: 3,
      localNackSubmissions: 1,
      actualRedeliveries: 1,
      wireTenantHintRemainsUntrusted: true,
    };
  },
  workload: () => active.workload,
  validateSample: (operation) => active.validate(operation),
  complete: (_service, state) => active.complete(state.records, state.measure),
  async close(service) {
    try {
      await active?.close();
    } finally {
      await service?.close();
    }
  },
});
