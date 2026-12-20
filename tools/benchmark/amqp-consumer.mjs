// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { readFile, writeFile } from 'node:fs/promises';
import { randomBytes } from 'node:crypto';
import { isAbsolute, resolve } from 'node:path';
import { runPureComparison } from './pure-comparison.mjs';
import { connectAmqp, amqpConnection } from './amqp-workload.mjs';
import { pureSustainedPlan } from './pure-sustained-policy.mjs';
import { amqpConsumerOperations } from './amqp-consumer-workload.mjs';

const args = process.argv.slice(2),
  checkedWindow = ['--sustained-smoke', '--sustained-measure'].includes(args[0]);
const plan = checkedWindow ? pureSustainedPlan(args, amqpConsumerOperations) : undefined;
if (plan) assert.equal(plan.batchSize, 1, 'AMQP consumer offers require one settled local result');
else
  assert.ok(
    args.length === 2 &&
      args[0] === '--verify' &&
      isAbsolute(args[1]) &&
      resolve(args[1]) === args[1],
    'Use a declared AMQP consumer mode and a fresh absolute external directory',
  );
assert.equal(
  process.env.ARKENIVA_AMQP_BENCHMARK_DISPOSABLE,
  '1',
  'AMQP consumer comparisons require an explicitly disposable runner',
);
assert.ok(process.env.ARKENIVA_AMQP_FIXTURE);
const metadata = JSON.parse(await readFile(process.env.ARKENIVA_AMQP_FIXTURE, 'utf8'));
assert.match(metadata.container, /^arkenivajs-amqp-[a-z0-9_-]+$/);
const suffix = randomBytes(16).toString('hex');
const fixture = {
  url: metadata.uris.service,
  caFile: metadata.caFile,
  exchange: 'fixture.comparison.consumer.exchange.' + suffix,
  serviceQueue: 'fixture.comparison.consumer.service.' + suffix,
  nativeQueue: 'fixture.comparison.consumer.native.' + suffix,
  marker: 'owned-amqp-consumer-private-body',
  consumerMessagePrefix: 'owned-amqp-consumer-' + suffix,
  tenantHint: 'untrusted-amqp-consumer-' + suffix,
};
const url = amqpConnection(fixture),
  admin = await connectAmqp({ ...fixture, url: metadata.uris.admin });
let channel;
const queues = [],
  exchanges = [];
const empty = async () => {
  for (const queue of queues) {
    const state = await channel.checkQueue(queue);
    assert.equal(state.messageCount, 0);
    assert.equal(state.consumerCount, 0);
  }
  return true;
};
try {
  channel = await admin.createChannel();
  channel.on('error', () => undefined);
  exchanges.push(fixture.exchange);
  await channel.assertExchange(fixture.exchange, 'direct', { durable: false });
  for (const [queue, routingKey] of [
    [fixture.serviceQueue, 'service'],
    [fixture.nativeQueue, 'native'],
  ]) {
    queues.push(queue);
    await channel.assertQueue(queue, {
      durable: false,
      autoDelete: false,
      arguments: {
        'x-max-length': 128,
        'x-max-length-bytes': 131072,
        'x-overflow': 'reject-publish',
      },
    });
    await channel.bindQueue(queue, fixture.exchange, routingKey);
  }
  const report = await runPureComparison(
    {
      observeCoordinatorResources: checkedWindow,
      scenarioId: 'amqp-native-injection-manual-consumer-ack-and-nack-redelivery',
      sustainedOperations: amqpConsumerOperations,
      ...(checkedWindow
        ? {
            superviseProcessTree: true,
            resourceProfile: 'sustained',
            profileTimeoutMs: plan.measured ? 300000 : 30000,
          }
        : {}),
      fixture,
      privacyValues: [
        ...Object.values(fixture).filter((value) => typeof value === 'string'),
        decodeURIComponent(url.username),
        decodeURIComponent(url.password),
        metadata.uris.admin,
        metadata.uris.denied,
        '127.0.0.1',
        'localhost',
      ],
      privacyField: 'inputOccurrences',
      worker: new URL('./amqp-consumer-worker.mjs', import.meta.url),
      inputs: {
        nativeBackend: 'amqplib@2.2.0 with the same reviewed upstream codec patch',
        verificationMix: ['consumeAck', 'consumeNackRequeue', 'consumeAck'],
        bodyBytes: 1024,
        prefetch: 1,
        ownedQueueMessageLimit: 128,
        ownedQueueBodyByteLimit: 131072,
        topologyProvisioningInComparedClients: false,
      },
      observationCoverage:
        'An independent native connection confirms one nonpersistent publication per offer. The compared consumer validates its exact binary body, headers and untrusted tenant hint, then locally submits an ack or a nack followed by an observed redelivery and local ack. Each profile retires its service connection before independent native queue checks. Real SDK exporter privacy and physical process cleanup remain checked.',
      limitations:
        'Timing includes independent native publication, publisher confirm, actual delivery and wire validation, and local settlement submission. The requeue case also waits for actual matching redelivery. Local ack and nack submission are not broker acknowledgment receipts or business commitment. Final empty-queue and zero-consumer observations after service retirement are separate protocol evidence. Worker resources include the independent native injection/observation connection; broker and separately isolated administrator costs remain unknown. Aggregate coordinator observations include parent collector/orchestration, connection callbacks and observer overhead while excluding broker processes, topology setup/retirement and final queue checks. Native reference omits complete public capture, admission, cancellation, recovery and single-use handle policies. No exact-once, durable delivery, unknown-outcome retry, calibrated capacity or overhead, repeated campaign, one-hour soak or release acceptance.',
      verifyCompletion: empty,
    },
    args,
  );
  for (const profile of report.records)
    assert.equal(profile.completion.brokerAckReceiptOrBusinessCommitmentClaim, false);
  await empty();
} finally {
  try {
    const failures = [];
    for (const [kind, name] of [
      ...[...queues].reverse().map((queue) => ['queue', queue]),
      ...exchanges.map((exchange) => ['exchange', exchange]),
    ]) {
      let cleanup;
      try {
        cleanup = await admin.createChannel();
        cleanup.on('error', () => undefined);
        if (kind === 'queue') await cleanup.deleteQueue(name);
        else await cleanup.deleteExchange(name);
      } catch (error) {
        if (error.code !== 404) failures.push(error);
      } finally {
        if (cleanup)
          try {
            await cleanup.close();
          } catch (error) {
            if (error.name !== 'IllegalOperationError') failures.push(error);
          }
      }
    }
    if (channel)
      try {
        await channel.close();
      } catch (error) {
        if (error.name !== 'IllegalOperationError') failures.push(error);
      }
    assert.equal(failures.length, 0, 'The owned AMQP consumer topology cleanup failed');
  } finally {
    await admin.close();
  }
}
await writeFile(
  resolve(plan?.output ?? args[1], 'protocol-observation.json'),
  JSON.stringify(
    {
      ownedMessagesRemaining: 0,
      ownedConsumersRemaining: 0,
      ownedResourcesRemoved: true,
      acknowledgmentScope: 'local-submission-and-final-queue-observation',
      brokerAckReceiptOrBusinessCommitmentClaim: false,
      releaseGate: false,
    },
    null,
    2,
  ) + '\n',
  { flag: 'wx', mode: 0o600 },
);
