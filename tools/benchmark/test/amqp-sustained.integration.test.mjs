// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { checkCoordinatorResource } from './fixtures/coordinator-resource-check.mjs';
import { test } from 'node:test';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { mkdtemp, readFile, rm, stat } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { qualifyPureBatchOffers } from '../pure-sustained-policy.mjs';

test(
  'Actual AMQPS windows independently validate every confirmed message and retire native observers',
  {
    timeout: 90000,
    skip: process.env.ARKENIVA_AMQP_BENCHMARK_DISPOSABLE !== '1',
  },
  async () => {
    const requested = process.env.ARKENIVA_AMQP_WINDOW_TEST_DIRECTORY;
    const temporary =
      requested === undefined ? await mkdtemp(join(tmpdir(), 'ak-amqp-window-')) : undefined;
    const output = join(requested ?? temporary, 'publish-confirmed');
    try {
      await promisify(execFile)(
        process.execPath,
        [
          fileURLToPath(new URL('../amqp.mjs', import.meta.url)),
          '--sustained-smoke',
          '--operation',
          'publishConfirmed',
          '--rate',
          '5',
          '--batch',
          '1',
          '--output',
          output,
        ],
        { timeout: 80000, maxBuffer: 65536 },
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
      assert.doesNotMatch(encoded, /owned-amqp-private-body|fixture\.comparison\.|127\.0\.0\.1/);
      for (const profile of report.records) {
        checkCoordinatorResource(profile.coordinatorResource);
        const result = profile.completion;
        assert.equal(result.workloadPublications, 15);
        assert.equal(result.confirmedPublications, 15);
        assert.equal(result.independentlyReadMessages, 15);
        assert.equal(result.independentlyReadBytes, 15 * 1024);
        assert.equal(result.retainedMessagesAfterCompletion, 0);
        assert.equal(result.ownedQueuesDrained, true);
        assert.equal(result.acknowledgmentScope, 'local-submission-and-final-queue-observation');
        assert.equal(profile.records.length, 1);
        const record = profile.records[0];
        assert.equal(record.operation, 'publishConfirmed');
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
      assert.deepEqual(
        JSON.parse(await readFile(join(output, 'protocol-observation.json'), 'utf8')),
        {
          ownedMessagesRemaining: 0,
          ownedConsumersRemaining: 0,
          ownedResourcesRemoved: true,
          releaseGate: false,
        },
      );
      assert.ok((await stat(output)).isDirectory());
    } finally {
      if (temporary) await rm(temporary, { recursive: true, force: true });
    }
  },
);
