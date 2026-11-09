// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import { kafkaPlugin, KAFKA_CAPABILITY } from '@arkenivajs/messaging-kafka';
import { runPureWorker } from './pure-worker.mjs';
import { kafkaSettings } from './kafka-workload.mjs';
import {
  nativeKafkaConsumer,
  createKafkaConsumerWorkload,
  kafkaConsumerOperations,
} from './kafka-consumer-workload.mjs';

let active;
runPureWorker({
  name: 'kafka-consumer',
  asynchronous: true,
  retainRawSamples: true,
  sustainedOperations: kafkaConsumerOperations,
  native: nativeKafkaConsumer,
  framework(fixture, mode) {
    const index = ['BASELINE', 'FRAMEWORK', 'STANDARD', 'DETAILED'].indexOf(mode);
    fixture.topic = fixture.topics[index];
    fixture.marker = fixture.markers[index];
    fixture.groupId = fixture.groupIds[index];
    return {
      plugin: kafkaPlugin(kafkaSettings(fixture)),
      key: KAFKA_CAPABILITY,
      dispose: () => active?.close(),
    };
  },
  async verify(service, fixture) {
    active = await createKafkaConsumerWorkload(service, fixture);
    return {
      actualHandledRecords: 3,
      independentlyConfirmedCommits: 3,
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
