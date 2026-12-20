// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { access, mkdtemp, readFile, rm, symlink } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { runPureComparison } from '../pure-comparison.mjs';
import { qualifyPureBatchOffers } from '../pure-sustained-policy.mjs';

function runAsyncControl(output, verifyCompletion) {
  return runPureComparison(
    {
      verifyCompletion,
      scenarioId: 'core-asynchronous-result-check-control',
      sustainedOperations: ['resolve-256'],
      fixture: { marker: 'owned-async-core-private-value' },
      privacyValues: ['owned-async-core-private-value'],
      privacyField: 'inputOccurrences',
      worker: new URL('./fixtures/async-core-window-worker.mjs', import.meta.url),
      inputs: { validationControlOnly: true, lookupsPerCall: 256 },
    },
    [
      '--sustained-smoke',
      '--operation',
      'resolve-256',
      '--rate',
      '5',
      '--batch',
      '1',
      '--output',
      output,
    ],
  );
}

test(
  'Actual core workers preserve async validation through IPC and each checked phase',
  {
    timeout: 30000,
    skip: process.env.ARKENIVA_PURE_SUSTAINED_DISPOSABLE !== '1',
  },
  async () => {
    const requested = process.env.ARKENIVA_PURE_ASYNC_TEST_DIRECTORY,
      temporary =
        requested === undefined ? await mkdtemp(join(tmpdir(), 'ak-async-check-')) : undefined,
      output = requested ?? join(temporary, 'reports');
    try {
      const report = await runAsyncControl(output);
      assert.equal(report.records.length, 4);
      assert.equal(report.collector.inputOccurrences, 0);
      assert.equal(report.collector.receivedBodies, 0);
      for (const profile of report.records) {
        assert.equal(profile.verification.identityPreserved, true);
        const record = profile.records[0];
        assert.equal(record.helperCalls, 10);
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
          assert.equal(saved.load.asynchronousValidation, true);
          qualifyPureBatchOffers(saved.load, { rate: 5, batchSize: 1, seconds });
        }
      }
    } finally {
      if (temporary) await rm(temporary, { recursive: true, force: true });
    }
  },
);

test(
  'An existing CSV link prevents completion without redirecting the export',
  {
    timeout: 30000,
    skip: process.env.ARKENIVA_PURE_SUSTAINED_DISPOSABLE !== '1',
  },
  async () => {
    const directory = await mkdtemp(join(tmpdir(), 'ak-csv-private-'));
    const output = join(directory, 'report'),
      target = join(directory, 'unexpected.csv');
    try {
      await assert.rejects(
        runAsyncControl(output, async () => {
          await symlink(target, join(output, 'batches.csv'));
        }),
        { code: 'EEXIST' },
      );
      for (const path of [target, join(output, 'report.json')])
        await assert.rejects(access(path), { code: 'ENOENT' });
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  },
);
