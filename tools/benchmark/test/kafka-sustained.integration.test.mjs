// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { checkCoordinatorResource } from './fixtures/coordinator-resource-check.mjs';
import { test } from 'node:test';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { mkdtemp, readFile, rm, access } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { qualifyPureBatchOffers } from '../pure-sustained-policy.mjs';
import { startKafkaFixture } from '../kafka-fixture.mjs';
import { nativeKafka, verifyKafka, kafkaWindowWorkload } from '../kafka-workload.mjs';

test(
  'Actual Kafka windows independently match all confirmed offsets and retire native processes',
  {
    timeout: 120000,
    skip: process.env.ARKENIVA_KAFKA_BENCHMARK_DISPOSABLE !== '1',
  },
  async () => {
    const requested = process.env.ARKENIVA_KAFKA_WINDOW_TEST_DIRECTORY;
    const temporary =
      requested === undefined ? await mkdtemp(join(tmpdir(), 'ak-kafka-window-')) : undefined;
    const output = join(requested ?? temporary, 'publish-receipt');
    try {
      await promisify(execFile)(
        process.execPath,
        [
          fileURLToPath(new URL('../kafka.mjs', import.meta.url)),
          '--sustained-smoke',
          '--operation',
          'publishReceipt',
          '--rate',
          '5',
          '--batch',
          '1',
          '--output',
          output,
        ],
        { timeout: 110000, maxBuffer: 65536 },
      );
      const encoded = await readFile(join(output, 'report.json'), 'utf8');
      const report = JSON.parse(encoded);
      assert.equal(report.classification, 'FUNCTIONAL_PROBE');
      assert.equal(report.measured, false);
      assert.equal(report.releaseGate, false);
      assert.equal(report.resourceProfile, 'sustained');
      assert.equal(report.profileTimeoutMs, 30000);
      assert.equal(report.records.length, 4);
      assert.equal(report.collector.inputOccurrences, 0);
      assert.ok(report.collector.receivedBodies >= 2);
      assert.doesNotMatch(
        encoded,
        /owned-kafka-private-payload|untrusted-kafka-|owned-kafka-[0-9a-f]{32}|127\.0\.0\.1|fixture-allowed/,
      );
      for (const profile of report.records) {
        checkCoordinatorResource(profile.coordinatorResource);
        const result = profile.completion;
        assert.equal(result.sampledBrokerAcknowledgments, 10);
        assert.equal(result.warmupBrokerAcknowledgments, 5);
        assert.equal(result.independentConsumerReceiptMatches, 15);
        assert.equal(result.retainedReceiptsAfterCompletion, 0);
        assert.equal(profile.records.length, 1);
        const record = profile.records[0];
        assert.equal(record.operation, 'publishReceipt');
        assert.equal(record.helperCalls, 10);
        assert.equal(record.warmupHelperCalls, 5);
        assert.equal(record.loadProfile.asynchronousValidation, true);
        qualifyPureBatchOffers(record.loadProfile, { rate: 5, batchSize: 1, seconds: 2 });
        for (const [phase, seconds] of [
          ['warmup', 1],
          ['steady', 2],
        ]) {
          const saved = JSON.parse(
            await readFile(
              join(output, profile.mode.toLowerCase(), phase + '-observations.json'),
              'utf8',
            ),
          );
          assert.equal(saved.validation, 'UNVERIFIED');
          assert.equal(saved.releaseGate, false);
          qualifyPureBatchOffers(saved.load, { rate: 5, batchSize: 1, seconds });
        }
        const resource = profile.processTreeResource;
        assert.equal(resource.allChildrenWaited, true);
        assert.equal(resource.remainingOwnedProcesses, 0);
        assert.equal(resource.scope, 'whole-supervised-lifecycle');
        assert.equal(resource.descendantDiscoveryQuality.inaccessibleReads, 0);
        assert.equal(resource.rssReadQuality.inaccessibleReads, 0);
        if (profile.quality)
          for (const key of ['droppedSpans', 'droppedMetrics', 'exportFailures'])
            assert.equal(profile.quality[key], 0);
      }
      const protocol = JSON.parse(
        await readFile(join(output, 'protocol-observation.json'), 'utf8'),
      );
      assert.equal(protocol.actualObservedRecords, 72);
      assert.equal(protocol.matchedProfileReceipts, 4);
      assert.equal(protocol.matchedSamplingProfiles, 4);
      assert.equal(protocol.retainedReceiptRowsAfterCompletion, 0);
      assert.ok(protocol.maximumRetainedReceiptRows <= 12);
      assert.deepEqual(protocol.observedKinds, { binary: 24, empty: 24, tombstone: 24 });
      assert.equal(protocol.releaseGate, false);
      const measurements = protocol.observerMeasurements;
      assert.equal(measurements.publicConsumerPerformanceClaim, false);
      assert.equal(measurements.releaseGate, false);
      assert.equal(
        measurements.commitCalls.scope,
        'independent-native-observer-manual-commit-call',
      );
      assert.equal(measurements.commitCalls.includesInitialVerificationAndWarmup, true);
      assert.equal(measurements.commitCalls.profiles.length, 4);
      for (const profile of measurements.commitCalls.profiles) {
        assert.equal(profile.completedCommitCalls, 18);
        assert.equal(profile.rawLatencyMs.length, 18);
        assert.ok(profile.rawLatencyMs.every((value) => Number.isFinite(value) && value >= 0));
        assert.ok(profile.latencyMs.p50 <= profile.latencyMs.p95);
        assert.ok(profile.latencyMs.p95 <= profile.latencyMs.p99);
      }
      assert.equal(measurements.lag.unit, 'records');
      assert.equal(measurements.lag.atomicSnapshot, false);
      assert.equal(
        measurements.lag.observedPartitions.length + measurements.lag.unobservedPartitionCount,
        2,
      );
      assert.ok(measurements.lag.observedPartitions.length >= 1);
      for (const partition of measurements.lag.observedPartitions) {
        assert.ok([0, 1].includes(partition.partition));
        assert.equal(partition.records, 0);
      }
      assert.doesNotMatch(JSON.stringify(measurements), /owned-kafka-|owned-secure-|groupId/i);
    } finally {
      if (temporary) await rm(temporary, { recursive: true, force: true });
    }
  },
);

test(
  'Actual Kafka window observation refuses forged, replayed and malformed confirmations',
  {
    timeout: 30000,
    skip: process.env.ARKENIVA_KAFKA_BENCHMARK_DISPOSABLE !== '1',
  },
  async () => {
    const observer = await startKafkaFixture(true, {
      operation: 'publishReceipt',
      rate: 1,
      batchSize: 1,
      warmupSeconds: 1,
      steadySeconds: 2,
    });
    let service;
    try {
      service = await nativeKafka(observer.fixture);
      await verifyKafka(service, observer.fixture);
      const active = kafkaWindowWorkload(service, observer.fixture);
      const receipt = await active.workload.publishReceipt();
      await active.validate('publishReceipt')(receipt);
      const base = {
        marker: observer.fixture.marker,
        phase: 'window',
        receipts: [{ partition: receipt.partition, offset: receipt.offset }],
      };
      for (const [authorization, body] of [
        ['Bearer invalid', base],
        ['Bearer ' + observer.fixture.observerKey, base],
        [
          'Bearer ' + observer.fixture.observerKey,
          { ...base, receipts: [{ partition: receipt.partition, offset: '1.5' }] },
        ],
        [
          'Bearer ' + observer.fixture.observerKey,
          {
            ...base,
            receipts: [
              { partition: receipt.partition ^ 1, offset: String(BigInt(receipt.offset) + 1n) },
            ],
          },
        ],
        ['Bearer ' + observer.fixture.observerKey, { ...base, phase: 'sampling' }],
      ]) {
        const response = await globalThis.fetch(observer.fixture.observerUrl + '/receipts', {
          method: 'POST',
          headers: { authorization, 'content-type': 'application/json' },
          body: JSON.stringify(body),
          signal: AbortSignal.timeout(3000),
        });
        assert.equal(response.status, 400);
        await response.arrayBuffer();
      }
    } finally {
      try {
        await service?.close();
      } finally {
        await observer.close();
      }
    }
  },
);

test('Kafka window plans reject invalid operations, rates and batch sizes before fixture access', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'ak-kafka-window-policy-'));
  const script = fileURLToPath(new URL('../kafka.mjs', import.meta.url));
  try {
    const output = join(directory, 'reports');
    const base = [
      '--sustained-smoke',
      '--operation',
      'publishReceipt',
      '--rate',
      '5',
      '--batch',
      '1',
      '--output',
      output,
    ];
    const env = {
      ...process.env,
      ARKENIVA_KAFKA_DISPOSABLE: '1',
      ARKENIVA_KAFKA_SECRETS: join(directory, 'missing-fixture'),
      ARKENIVA_KAFKA_BENCHMARK_DISPOSABLE: '1',
    };
    for (const [index, value] of [
      [2, 'unknown'],
      [4, '05'],
      [6, '2'],
      [8, 'relative'],
    ]) {
      const args = [...base];
      args[index] = value;
      const error = await promisify(execFile)(process.execPath, [script, ...args], {
        env,
        timeout: 5000,
        maxBuffer: 65536,
      }).then(
        () => assert.fail('An invalid Kafka window was accepted'),
        (cause) => cause,
      );
      assert.doesNotMatch(error.stderr, /ENOENT/);
      await assert.rejects(access(output));
    }
    const denied = { ...env, ARKENIVA_KAFKA_BENCHMARK_DISPOSABLE: '0' };
    for (const mode of ['--sustained-smoke', '--sustained-measure']) {
      const args = [...base];
      args[0] = mode;
      const error = await promisify(execFile)(process.execPath, [script, ...args], {
        env: denied,
        timeout: 5000,
        maxBuffer: 65536,
      }).then(
        () => assert.fail('An unowned Kafka window was accepted'),
        (cause) => cause,
      );
      assert.match(error.stderr, /explicitly disposable/);
      assert.doesNotMatch(error.stderr, /ENOENT/);
      await assert.rejects(access(output));
    }
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});
