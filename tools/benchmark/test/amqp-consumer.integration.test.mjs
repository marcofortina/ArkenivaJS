// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { checkCoordinatorResource } from './fixtures/coordinator-resource-check.mjs';
import { test } from 'node:test';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { qualifyPureBatchOffers } from '../pure-sustained-policy.mjs';
const script = fileURLToPath(new URL('../amqp-consumer.mjs', import.meta.url));

test(
  'Actual AMQPS consumers compare local ack and nack with verified matching redelivery and empty retired queues',
  { timeout: 180000, skip: process.env.ARKENIVA_AMQP_BENCHMARK_DISPOSABLE !== '1' },
  async () => {
    const requested = process.env.ARKENIVA_AMQP_CONSUMER_TEST_DIRECTORY;
    const temporary =
      requested === undefined ? await mkdtemp(join(tmpdir(), 'ak-amqp-consumer-')) : undefined;
    try {
      for (const operation of ['verify', 'consumeAck', 'consumeNackRequeue']) {
        const output = join(requested ?? temporary, operation);
        const args =
          operation === 'verify'
            ? ['--verify', output]
            : [
                '--sustained-smoke',
                '--operation',
                operation,
                '--rate',
                '5',
                '--batch',
                '1',
                '--output',
                output,
              ];
        await promisify(execFile)(process.execPath, [script, ...args], {
          timeout: 150000,
          maxBuffer: 65536,
        });
        const encoded = await readFile(join(output, 'report.json'), 'utf8'),
          report = JSON.parse(encoded);
        assert.equal(report.classification, 'FUNCTIONAL_PROBE');
        assert.equal(report.measured, false);
        assert.equal(report.releaseGate, false);
        assert.equal(report.records.length, 4);
        assert.equal(report.collector.inputOccurrences, 0);
        assert.ok(report.collector.receivedBodies >= 2);
        assert.doesNotMatch(
          encoded,
          /owned-amqp-consumer-|untrusted-amqp-consumer-|fixture\.comparison\.consumer\.|127\.0\.0\.1|amqps:\/\//,
        );
        const sampled = operation === 'verify' ? 0 : 10,
          warmup = operation === 'verify' ? 0 : 5;
        const publications = 3 + sampled + warmup,
          nacks = 1 + (operation === 'consumeNackRequeue' ? sampled + warmup : 0);
        for (const profile of report.records) {
          const result = profile.completion;
          assert.equal(result.nativeConfirmedPublications, publications);
          assert.equal(result.actualHandledDeliveries, publications + nacks);
          assert.equal(result.localAckSubmissions, publications);
          assert.equal(result.localNackSubmissions, nacks);
          assert.equal(result.actualRedeliveries, nacks);
          assert.equal(result.observedHandlerBodyBytes, (publications + nacks) * 1024);
          assert.equal(result.ownedQueuesObservedEmptyAfterConsumerRetirement, true);
          assert.equal(result.retainedPendingRowsAfterCompletion, 0);
          assert.equal(result.acknowledgmentScope, 'local-submission-and-final-queue-observation');
          assert.equal(result.brokerAckReceiptOrBusinessCommitmentClaim, false);
          if (profile.quality)
            for (const key of ['droppedSpans', 'droppedMetrics', 'exportFailures'])
              assert.equal(profile.quality[key], 0);
          if (operation !== 'verify') {
            checkCoordinatorResource(profile.coordinatorResource);
            qualifyPureBatchOffers(profile.records[0].loadProfile, {
              rate: 5,
              batchSize: 1,
              seconds: 2,
            });
            for (const [phase, seconds] of [
              ['warmup', 1],
              ['steady', 2],
            ]) {
              const checkpoint = JSON.parse(
                await readFile(
                  join(output, profile.mode.toLowerCase(), phase + '-observations.json'),
                  'utf8',
                ),
              );
              assert.equal(checkpoint.validation, 'UNVERIFIED');
              assert.equal(checkpoint.releaseGate, false);
              qualifyPureBatchOffers(checkpoint.load, { rate: 5, batchSize: 1, seconds });
            }
            const resource = profile.processTreeResource;
            assert.equal(resource.allChildrenWaited, true);
            assert.equal(resource.remainingOwnedProcesses, 0);
            assert.equal(resource.descendantDiscoveryQuality.inaccessibleReads, 0);
            assert.equal(resource.rssReadQuality.inaccessibleReads, 0);
          } else {
            assert.equal(Object.hasOwn(report, 'coordinatorResourceCoverage'), false);
            assert.equal(Object.hasOwn(profile, 'coordinatorResource'), false);
          }
        }
        assert.deepEqual(
          JSON.parse(await readFile(join(output, 'protocol-observation.json'), 'utf8')),
          {
            ownedMessagesRemaining: 0,
            ownedConsumersRemaining: 0,
            ownedResourcesRemoved: true,
            acknowledgmentScope: 'local-submission-and-final-queue-observation',
            brokerAckReceiptOrBusinessCommitmentClaim: false,
            releaseGate: false,
          },
        );
      }
    } finally {
      if (temporary) await rm(temporary, { recursive: true, force: true });
    }
  },
);

test('AMQP consumer plans reject unowned or malformed requests before reading fixture metadata', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'ak-amqp-consumer-policy-'));
  try {
    const env = {
      ...process.env,
      ARKENIVA_AMQP_BENCHMARK_DISPOSABLE: '1',
      ARKENIVA_AMQP_FIXTURE: join(directory, 'missing'),
    };
    for (const args of [
      ['--full', directory],
      ['--smoke', directory],
      ['--verify', 'relative'],
      [
        '--sustained-smoke',
        '--operation',
        'unknown',
        '--rate',
        '5',
        '--batch',
        '1',
        '--output',
        directory,
      ],
      [
        '--sustained-smoke',
        '--operation',
        'consumeAck',
        '--rate',
        '5',
        '--batch',
        '2',
        '--output',
        directory,
      ],
    ]) {
      const error = await promisify(execFile)(process.execPath, [script, ...args], {
        env,
        timeout: 5000,
      }).then(
        () => assert.fail('An invalid AMQP consumer plan was accepted'),
        (cause) => cause,
      );
      assert.doesNotMatch(error.stderr, /ENOENT/);
    }
    const error = await promisify(execFile)(
      process.execPath,
      [script, '--verify', join(directory, 'output')],
      { env: { ...env, ARKENIVA_AMQP_BENCHMARK_DISPOSABLE: '0' }, timeout: 5000 },
    ).then(
      () => assert.fail('An unowned AMQP consumer fixture was accepted'),
      (cause) => cause,
    );
    assert.match(error.stderr, /explicitly disposable/);
    assert.doesNotMatch(error.stderr, /ENOENT/);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});
