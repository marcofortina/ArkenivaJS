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
import { startKafkaConsumerFixture } from '../kafka-consumer-fixture.mjs';
import { qualifyPureBatchOffers } from '../pure-sustained-policy.mjs';

const script = fileURLToPath(new URL('../kafka-consumer.mjs', import.meta.url));
const enabled = process.env.ARKENIVA_KAFKA_BENCHMARK_DISPOSABLE === '1';

test(
  'Actual Kafka consumers verify wire values and independently observed commits in all four profiles',
  { timeout: 180000, skip: !enabled },
  async () => {
    const requested = process.env.ARKENIVA_KAFKA_CONSUMER_TEST_DIRECTORY;
    const temporary =
      requested === undefined ? await mkdtemp(join(tmpdir(), 'ak-kafka-consumer-')) : undefined;
    try {
      for (const mode of ['--verify', '--sustained-smoke']) {
        const output = join(requested ?? temporary, mode.slice(2));
        const args =
          mode === '--sustained-smoke'
            ? [
                mode,
                '--operation',
                'deliverAndCommit',
                '--rate',
                '5',
                '--batch',
                '1',
                '--output',
                output,
              ]
            : [mode, output];
        await promisify(execFile)(process.execPath, [script, ...args], {
          timeout: 150000,
          maxBuffer: 65536,
        });
        const encoded = await readFile(join(output, 'report.json'), 'utf8');
        const report = JSON.parse(encoded);
        assert.equal(report.classification, 'FUNCTIONAL_PROBE');
        assert.equal(report.measured, false);
        assert.equal(report.releaseGate, false);
        assert.equal(report.records.length, 4);
        assert.equal(report.collector.inputOccurrences, 0);
        assert.ok(report.collector.receivedBodies >= 2);
        assert.doesNotMatch(
          encoded,
          /owned-kafka-consumer-|owned-secure-consumer-|private-payload|fixture-allowed|127\.0\.0\.1|900719925474/,
        );
        const sampled = mode === '--verify' ? 0 : 10;
        const warmup = mode === '--verify' ? 0 : 5;
        for (const profile of report.records) {
          const completion = profile.completion;
          assert.equal(completion.verificationRecords, 3);
          assert.equal(completion.sampledRecords, sampled);
          assert.equal(completion.warmupRecords, warmup);
          assert.equal(completion.actualHandledRecords, 3 + sampled + warmup);
          assert.equal(completion.independentlyConfirmedCommits, completion.actualHandledRecords);
          assert.equal(completion.retainedPendingRowsAfterCompletion, 0);
          assert.equal(completion.commitVisibility.includesBridgeAndReadOnlyProbeLatency, true);
          assert.equal(
            completion.commitVisibility.rawLatencyMs.length,
            completion.actualHandledRecords,
          );
          assert.ok(
            completion.commitVisibility.rawLatencyMs.every(
              (value) => Number.isFinite(value) && value >= 0,
            ),
          );
          if (profile.quality)
            for (const key of ['droppedSpans', 'droppedMetrics', 'exportFailures'])
              assert.equal(profile.quality[key], 0);
          if (mode === '--sustained-smoke') {
            checkCoordinatorResource(profile.coordinatorResource);
            const record = profile.records[0];
            assert.equal(record.operation, 'deliverAndCommit');
            qualifyPureBatchOffers(record.loadProfile, { rate: 5, batchSize: 1, seconds: 2 });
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
            actualNativePublications: 4 * (3 + sampled + warmup),
            independentlyObservedGroupCommits: 4 * (3 + sampled + warmup),
            everCommittedConsumerGroups: 4,
            retainedPendingRows: 0,
            releaseGate: false,
          },
        );
      }
    } finally {
      if (temporary) await rm(temporary, { recursive: true, force: true });
    }
  },
);

test(
  'Actual Kafka consumer control refuses unauthenticated injection and unowned commit claims',
  { timeout: 30000, skip: !enabled },
  async () => {
    const owner = await startKafkaConsumerFixture(3);
    try {
      for (const [path, authorization, body] of [
        ['/publish', 'Bearer invalid', { marker: owner.fixture.markers[0], index: 0 }],
        [
          '/commit',
          'Bearer ' + owner.fixture.controlKey,
          { marker: owner.fixture.markers[0], index: 0, receipt: { partition: 0, offset: '0' } },
        ],
        ['/publish', 'Bearer ' + owner.fixture.controlKey, { marker: 'foreign', index: 0 }],
      ]) {
        const response = await globalThis.fetch(owner.fixture.controlUrl + path, {
          method: 'POST',
          headers: { authorization, 'content-type': 'application/json' },
          body: JSON.stringify(body),
          signal: AbortSignal.timeout(3000),
        });
        assert.equal(response.status, 400);
        await response.arrayBuffer();
      }
      assert.throws(() => owner.verify());
    } finally {
      await owner.close();
    }
  },
);

test('Kafka consumer comparisons refuse invalid plans and missing disposable authority before fixture access', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'ak-kafka-consumer-policy-'));
  try {
    for (const args of [
      ['--full', directory],
      ['--smoke', directory],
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
        'deliverAndCommit',
        '--rate',
        '5',
        '--batch',
        '2',
        '--output',
        directory,
      ],
      ['--verify', 'relative'],
    ]) {
      const failure = await promisify(execFile)(process.execPath, [script, ...args], {
        env: {
          ...process.env,
          ARKENIVA_KAFKA_BENCHMARK_DISPOSABLE: '1',
          ARKENIVA_KAFKA_SECRETS: join(directory, 'missing'),
        },
        timeout: 5000,
      }).then(
        () => assert.fail('Invalid consumer plan accepted'),
        (error) => error,
      );
      assert.doesNotMatch(failure.stderr, /ENOENT/);
    }
    const failure = await promisify(execFile)(
      process.execPath,
      [script, '--verify', join(directory, 'output')],
      {
        env: {
          ...process.env,
          ARKENIVA_KAFKA_BENCHMARK_DISPOSABLE: '0',
          ARKENIVA_KAFKA_SECRETS: join(directory, 'missing'),
        },
        timeout: 5000,
      },
    ).then(
      () => assert.fail('Unowned consumer fixture accepted'),
      (error) => error,
    );
    assert.match(failure.stderr, /explicitly disposable/);
    assert.doesNotMatch(failure.stderr, /ENOENT/);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});
