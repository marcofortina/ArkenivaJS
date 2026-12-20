// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { readFile, writeFile } from 'node:fs/promises';
import { randomBytes } from 'node:crypto';
import { resolve } from 'node:path';
import { runPureComparison } from './pure-comparison.mjs';
import { connectAmqp, amqpConnection } from './amqp-workload.mjs';
import { amqpWindowOperations } from './amqp-window-workload.mjs';
import { pureSustainedPlan } from './pure-sustained-policy.mjs';

const args = process.argv.slice(2);
const checkedWindow = ['--sustained-smoke', '--sustained-measure'].includes(args[0]);
const plan = checkedWindow ? pureSustainedPlan(args, amqpWindowOperations) : undefined;
if (plan) assert.equal(plan.batchSize, 1, 'AMQP offers require one independently checked message');
assert.ok(
  checkedWindow || (args.length === 2 && ['--verify', '--smoke'].includes(args[0])),
  'Use --verify or --smoke with a fresh absolute external report directory; full AMQP campaigns remain separate',
);
if (checkedWindow || args[0] === '--smoke')
  assert.equal(
    process.env.ARKENIVA_AMQP_BENCHMARK_DISPOSABLE,
    '1',
    'Short AMQP measurements require an explicitly disposable VM or CI runner',
  );
assert.ok(
  process.env.ARKENIVA_AMQP_FIXTURE,
  'The owned disposable AMQP fixture metadata is required',
);
const metadata = JSON.parse(await readFile(process.env.ARKENIVA_AMQP_FIXTURE, 'utf8'));
assert.match(metadata.container, /^arkenivajs-amqp-[a-z0-9_-]+$/);
const suffix = randomBytes(16).toString('hex');
const fixture = {
  ...(checkedWindow ? { checkedWindow: true } : {}),
  url: metadata.uris.service,
  caFile: metadata.caFile,
  exchange: 'fixture.comparison.exchange.' + suffix,
  serviceQueue: 'fixture.comparison.service.' + suffix,
  nativeQueue: 'fixture.comparison.native.' + suffix,
  marker: 'owned-amqp-private-body',
  smokeMessagePrefix: 'owned-amqp-private-confirm-' + suffix,
};
const url = amqpConnection(fixture);
const admin = await connectAmqp({ ...fixture, url: metadata.uris.admin });
let channel;
const queues = [],
  exchanges = [];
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
  await runPureComparison(
    {
      observeCoordinatorResources: checkedWindow || args[0] === '--smoke',
      scenarioId: 'amqp-native-confirm-and-return-verification',
      sustainedOperations: amqpWindowOperations,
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
      worker: new URL('./amqp-worker.mjs', import.meta.url),
      inputs: {
        nativeBackend: 'amqplib@2.2.0 with the same reviewed upstream codec patch',
        messagesPerProfile: plan
          ? plan.rate * (plan.warmupSeconds + plan.steadySeconds) + 3
          : args[0] === '--smoke'
            ? 123
            : 3,
        verificationPublicationsPerProfile: 3,
        prefetch: 1,
        maxInFlightPublishes: 2,
        samplingSupported: true,
        ...(checkedWindow ? { checkedScenarios: 1 } : { smokeScenarios: 1 }),
        measuredIterationsPerScenario: plan ? plan.rate * plan.steadySeconds : 100,
        warmupIterationsPerScenario: plan ? plan.rate * plan.warmupSeconds : 20,
        smokeBodyBytes: 1024,
        smokePersistentMessages: false,
        ownedQueueMessageLimit: 128,
        ownedQueueBodyByteLimit: 131072,
        concurrency: 1,
        ...(checkedWindow
          ? { samplingRatioStandard: 0.1, samplingRatioDetailed: 1 }
          : { traceSamplingRatio: 1 }),
      },
      observationCoverage: checkedWindow
        ? 'Four real AMQPS profiles retain publisher-confirm timings and independently read every exact message outside its inner timer before admitting another offer. Fixed byte/header/identity checks, native queue observations and physical process retirement remain mandatory. Whole-worker resources include the independent observer; broker and parent collector resources remain separate.'
        : 'Four real AMQPS profiles use restricted service credentials and pre-existing trusted topology. An independent native observer verifies byte/header interoperability, actual publisher confirms, mandatory returns, manual acknowledgments and drained queues. Optional sequential smoke awaits each publisher confirm, then independently drains exactly120 owned messages per profile after timing. Actual SDK exports exclude topology and message data; samplingRatio1 is diagnostic sampling.',
      limitations:
        'Bounded valid binary and scalar-header corpus. Parent administrator provisions and removes only random owned test resources; child profiles cannot provision topology. Fixed nonpersistent1024byte publications use nondurable owned queues, one publish outstanding. Inner latency includes construction, validation, AMQPS network, broker confirm and receipt assertions; independent readback is outside that timer. Complete offered-call latency and worker CPU include window readback/checking work. Broker and parent/collector resources remain separate from workers. Separate coordinator observations include aggregate parent collector/orchestration and observer overhead while excluding broker processes, topology setup/retirement and final queue readback; administrator costs are not isolated. Native baseline omits framework hostile-field validation, single-use acknowledgment guards, admission, recovery and lifecycle policy. A broker confirm is not consumer/business commitment; local ack submission is not an acknowledgment receipt. No policy-equivalent overhead, capacity, durable delivery, unknown-outcome retry, broker restart, multi-pod, representative backpressure, calibrated production budget, five repetitions or one-hour soak acceptance.',
    },
    args,
  );
  for (const queue of queues) {
    const state = await channel.checkQueue(queue);
    assert.equal(state.messageCount, 0);
    assert.equal(state.consumerCount, 0);
  }
} finally {
  try {
    const failures = [];
    for (const [kind, name] of [
      ...[...queues].reverse().map((name) => ['queue', name]),
      ...exchanges.map((name) => ['exchange', name]),
    ]) {
      let cleanup;
      try {
        cleanup = await admin.createChannel();
        cleanup.on('error', () => undefined);
        if (kind === 'queue') await cleanup.deleteQueue(name);
        else await cleanup.deleteExchange(name);
      } catch (cause) {
        if (cause.code !== 404) failures.push(cause);
      } finally {
        if (cleanup)
          try {
            await cleanup.close();
          } catch (cause) {
            if (cause.name !== 'IllegalOperationError') failures.push(cause);
          }
      }
    }
    if (channel)
      try {
        await channel.close();
      } catch (cause) {
        if (cause.name !== 'IllegalOperationError') failures.push(cause);
      }
    assert.equal(failures.length, 0, 'The owned AMQP topology cleanup failed');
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
      releaseGate: false,
    },
    null,
    2,
  ) + '\n',
  { mode: 0o600, flag: 'wx' },
);
