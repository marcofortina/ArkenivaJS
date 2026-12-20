// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { writeFile } from 'node:fs/promises';
import { isAbsolute, resolve } from 'node:path';
import { runPureComparison } from './pure-comparison.mjs';
import { pureSustainedPlan } from './pure-sustained-policy.mjs';
import { kafkaConsumerOperations } from './kafka-consumer-workload.mjs';
import { startKafkaConsumerFixture } from './kafka-consumer-fixture.mjs';

const args = process.argv.slice(2);
const checkedWindow = ['--sustained-smoke', '--sustained-measure'].includes(args[0]);
const plan = checkedWindow ? pureSustainedPlan(args, kafkaConsumerOperations) : undefined;
if (plan)
  assert.equal(plan.batchSize, 1, 'Kafka consumer offers require one broker-visible commit');
else
  assert.ok(
    args.length === 2 &&
      args[0] === '--verify' &&
      isAbsolute(args[1]) &&
      resolve(args[1]) === args[1],
    'Use a declared Kafka consumer mode and a fresh absolute external report directory',
  );
assert.equal(
  process.env.ARKENIVA_KAFKA_BENCHMARK_DISPOSABLE,
  '1',
  'Kafka consumer comparisons require an explicitly disposable runner',
);
const expected = 3 + (plan ? plan.rate * (plan.warmupSeconds + plan.steadySeconds) : 0);
const observer = await startKafkaConsumerFixture(expected, checkedWindow);
try {
  const report = await runPureComparison(
    {
      observeCoordinatorResources: checkedWindow,
      scenarioId: 'kafka-native-injection-consumer-handler-and-observed-commit',
      sustainedOperations: kafkaConsumerOperations,
      ...(checkedWindow
        ? {
            superviseProcessTree: true,
            resourceProfile: 'sustained',
            profileTimeoutMs: plan.measured ? 300000 : 30000,
          }
        : {}),
      fixture: observer.fixture,
      privacyValues: observer.privacyValues,
      privacyField: 'inputOccurrences',
      worker: new URL('./kafka-consumer-worker.mjs', import.meta.url),
      inputs: {
        nativeBackend: '@confluentinc/kafka-javascript@1.11.0 with the same reviewed corrections',
        recordsPerProfile: expected,
        producerAcks: 'all',
        idempotentProducer: true,
        consumerAutoCommit: false,
      },
      observationCoverage:
        'One independently injected binary, empty or tombstone record per offer. The actual compared consumer validates its wire value and repeated nullable headers. The independent native administrator observes that the group commit covers the exact injected offset before admission is released.',
      limitations:
        'Timing includes authenticated loopback control requests, independent native publication, consumer delivery and handling, and read-only broker commit probes. Commit visibility includes bridge and probe latency and is not isolated native commit-call latency. The native baseline omits public capture, admission, cancellation and lifecycle policy. Native consumer threads and process RSS belong to the worker; individual parent producer/admin and broker costs remain unknown. Separate coordinator observations retain aggregate parent native producer/admin, control bridge, collector, orchestration and observer overhead, including parent librdkafka threads; native fixture startup/retirement, final checks and broker processes are excluded. Keep resource scopes separate. Committed offsets may cover later foreign records in the same partition; no business transaction or end-to-end exactly-once claim. No calibrated overhead, five repetitions, one-hour soak or release acceptance.',
    },
    args,
  );
  const protocol = observer.verify();
  assert.equal(report.records.length, 4);
  for (const profile of report.records)
    assert.equal(profile.completion.actualHandledRecords, expected);
  const encoded = JSON.stringify(protocol, null, 2) + '\n';
  for (const value of observer.privacyValues) assert.equal(encoded.includes(value), false);
  await writeFile(resolve(plan?.output ?? args[1], 'protocol-observation.json'), encoded, {
    flag: 'wx',
    mode: 0o600,
  });
} finally {
  await observer.close();
}
