// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { mkdir, mkdtemp, readFile, rm } from 'node:fs/promises';
import { isAbsolute, join, resolve, sep } from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { createLogger } from '@arkenivajs/logging';
import { assertRawLatencySamples } from './raw-latency.mjs';
import { checkCoordinatorResource } from './fixtures/coordinator-resource-check.mjs';
import { createLoggingAdapter, loggingFixture } from '../logging-workload.mjs';

test('Native Pino and public logging redact actual written rows and retain child and level semantics', async () => {
  for (const mode of ['native', 'framework']) {
    const adapter = createLoggingAdapter();
    const logger =
      mode === 'native'
        ? adapter.native(loggingFixture)
        : createLogger({
            service: { name: 'logging-comparison', version: '1.0.0', environment: 'test' },
            ...(await adapter.framework(loggingFixture)).loggingOptions,
          });
    try {
      assert.equal((await adapter.verify(logger, loggingFixture)).actualRedactionVerified, true);
      const work = adapter.workload(logger, loggingFixture);
      work.info();
      work.childInfo();
      const completion = await adapter.complete(logger, { records: [] });
      assert.equal(completion.rowsWritten, 4);
      assert.equal(completion.privateOccurrences, 0);
      assert.ok(completion.bytesWritten > 0);
    } finally {
      await logger.close();
    }
  }
});

test(
  'Four logging modes prove completed acknowledged rows instead of filtered timing loops',
  { timeout: 30000 },
  async () => {
    const requested = process.env.ARKENIVA_CONFIG_LOGGING_SMOKE_TEST_DIRECTORY,
      temporary =
        requested === undefined
          ? await mkdtemp(join(tmpdir(), 'arkenivajs-logging-harness-'))
          : undefined,
      directory = requested === undefined ? temporary : join(requested, 'logging'),
      script = fileURLToPath(new URL('../logging.mjs', import.meta.url));
    try {
      if (requested !== undefined) {
        assert.ok(isAbsolute(requested));
        const root = resolve(fileURLToPath(new URL('../../../', import.meta.url))),
          retained = resolve(directory);
        assert.ok(retained !== root && !retained.startsWith(root + sep));
        await mkdir(directory, { mode: 0o700 });
      }
      for (const mode of ['--verify', '--smoke']) {
        const output = join(directory, mode.slice(2));
        await promisify(execFile)(process.execPath, [script, mode, output], {
          timeout: 25000,
          maxBuffer: 1048576,
        });
        const encoded = await readFile(join(output, 'report.json'), 'utf8'),
          report = JSON.parse(encoded);
        assert.equal(report.measured, false);
        assert.equal(report.timed, mode === '--smoke');
        assert.equal(report.classification, 'FUNCTIONAL_PROBE');
        assert.equal(report.releaseGate, false);
        assert.equal(report.records.length, 4);
        assert.equal(encoded.includes(loggingFixture.privateValue), false);
        assert.equal(report.collector.privateOccurrences, 0);
        if (mode === '--verify')
          assert.equal(Object.hasOwn(report, 'coordinatorResourceCoverage'), false);
        else
          assert.match(
            report.coordinatorResourceCoverage,
            /Separate coordinator-process aggregate/,
          );
        for (const row of report.records) {
          assert.equal(row.verification.checkedWrittenRecords, 2);
          assert.equal(row.verification.levelFilterVerified, true);
          assert.equal(row.verification.actualRedactionVerified, true);
          assert.equal(row.records.length, mode === '--smoke' ? 2 : 0);
          assert.equal(row.quality !== null, ['STANDARD', 'DETAILED'].includes(row.mode));
          assert.ok(row.completion.rowsWritten >= (mode === '--smoke' ? 2202 : 2));
          assert.ok(row.completion.bytesWritten > 0);
          assert.equal(row.completion.privateOccurrences, 0);
          if (mode === '--verify') {
            assert.equal(row.resource, null);
            assert.equal(Object.hasOwn(row, 'coordinatorResource'), false);
          } else checkCoordinatorResource(row.coordinatorResource);
          for (const operation of row.records) {
            assert.ok(operation.sampleCount >= 1000);
            assertRawLatencySamples(operation);
          }
          if (row.mode !== 'BASELINE')
            for (const key of ['dropped', 'failedWrites', 'flushFailures', 'pendingBytes'])
              assert.equal(row.completion.frameworkStats[key], 0);
        }
      }
    } finally {
      if (temporary) await rm(temporary, { recursive: true, force: true });
    }
  },
);

test('Checked offers require actual destination writes and redact each observed row', async () => {
  for (const mode of ['native', 'framework']) {
    const adapter = createLoggingAdapter(),
      logger =
        mode === 'native'
          ? adapter.native(loggingFixture)
          : createLogger({
              service: { name: 'logging-comparison', version: '1.0.0', environment: 'test' },
              ...(await adapter.framework(loggingFixture)).loggingOptions,
            });
    try {
      await adapter.verify(logger, loggingFixture);
      const work = adapter.workload(logger, loggingFixture);
      for (const operation of ['info', 'childInfo']) {
        const check = adapter.validateSample(operation, loggingFixture);
        for (let index = 0; index < 3; index++) check(work[operation]());
        assert.throws(() => check(undefined));
      }
      const check = adapter.validateSample('info', loggingFixture);
      logger.setLevel('warn');
      assert.throws(() => check(work.info()));
      logger.setLevel('info');
      assert.throws(() => adapter.validateSample('unknown', loggingFixture));
      const wrongBinding = adapter.validateSample('info', loggingFixture);
      assert.throws(() => wrongBinding(work.childInfo()));
      const records = [{ helperCalls: 7, warmupHelperCalls: 0, loadProfile: {} }];
      assert.equal((await adapter.complete(logger, { records })).rowsWritten, 9);
      await assert.rejects(
        adapter.complete(logger, {
          records: [{ helperCalls: 6, warmupHelperCalls: 0, loadProfile: {} }],
        }),
      );
    } finally {
      await logger.close();
    }
  }
});
