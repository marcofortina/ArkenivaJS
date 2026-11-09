// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import { kafkaPlugin, KAFKA_CAPABILITY } from '@arkenivajs/messaging-kafka';
import { runPureWorker } from './pure-worker.mjs';
import {
  kafkaSettings,
  nativeKafka,
  verifyKafka,
  kafkaIterations,
  kafkaWarmupIterations,
  kafkaWorkload,
  completeKafkaWorkload,
  kafkaWindowOperations,
  kafkaWindowWorkload,
} from './kafka-workload.mjs';

let active;
runPureWorker({
  name: 'kafka',
  sustainedOperations: kafkaWindowOperations,
  asynchronousValidation: true,
  validateSample: (operation) => active.validate(operation),
  native: nativeKafka,
  framework(fixture, mode) {
    fixture.marker =
      fixture.markers[['BASELINE', 'FRAMEWORK', 'STANDARD', 'DETAILED'].indexOf(mode)];
    return { plugin: kafkaPlugin(kafkaSettings(fixture)), key: KAFKA_CAPABILITY };
  },
  verify: verifyKafka,
  asynchronous: true,
  iterations: kafkaIterations,
  warmupIterations: kafkaWarmupIterations,
  retainRawSamples: true,
  workload(service, fixture) {
    if (fixture.checkedWindow) {
      active = kafkaWindowWorkload(service, fixture);
      return active.workload;
    }
    return kafkaWorkload(service, fixture);
  },
  complete: (service, state) =>
    state.fixture.checkedWindow
      ? active.complete(state.records)
      : completeKafkaWorkload(service, state),
  close: (service) => service?.close(),
});
