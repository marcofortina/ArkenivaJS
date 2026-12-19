// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { mkdtemp, readFile, rm, stat } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { qualifyPureBatchOffers } from '../pure-sustained-policy.mjs';
import { configFixture } from '../config-workload.mjs';
import { loggingFixture } from '../logging-workload.mjs';
import { checkCoordinatorResource } from './fixtures/coordinator-resource-check.mjs';

for (const [adapter, operation] of [
  ['config', 'reload'],
  ['logging', 'info'],
])
  test(`Malformed ${adapter} offers fail before report allocation`, async () => {
    const directory = await mkdtemp(join(tmpdir(), 'ak-config-log-window-invalid-')),
      output = join(directory, 'reports'),
      base = [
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
    try {
      for (const [index, value] of [
        [2, 'unknown'],
        [4, '05'],
        [6, '2'],
        [8, 'relative'],
      ]) {
        const args = [...base];
        args[index] = value;
        await assert.rejects(
          promisify(execFile)(
            process.execPath,
            [fileURLToPath(new URL('../' + adapter + '.mjs', import.meta.url)), ...args],
            { timeout: 5000, maxBuffer: 65536 },
          ),
        );
        await assert.rejects(stat(output), { code: 'ENOENT' });
      }
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  });

for (const [adapter, operation, batchSize, fixture] of [
  ['config', 'snapshot', 8, configFixture],
  ['config', 'reload', 1, configFixture],
  ['logging', 'info', 1, loggingFixture],
  ['logging', 'childInfo', 1, loggingFixture],
])
  test(
    `The ${adapter} adapter checks actual batch results in all four profiles`,
    {
      timeout: 90000,
      skip: process.env.ARKENIVA_CONFIG_LOGGING_SUSTAINED_DISPOSABLE !== '1',
    },
    async (t) => {
      const requested = process.env.ARKENIVA_CONFIG_LOGGING_TEST_DIRECTORY,
        temporary =
          requested === undefined ? await mkdtemp(join(tmpdir(), 'ak-pure-adapter-')) : undefined,
        output = join(requested ?? temporary, adapter + '-' + operation);
      try {
        await promisify(execFile)(
          process.execPath,
          [
            fileURLToPath(new URL('../' + adapter + '.mjs', import.meta.url)),
            '--sustained-smoke',
            '--operation',
            operation,
            '--rate',
            '5',
            '--batch',
            String(batchSize),
            '--output',
            output,
          ],
          { timeout: 80000, maxBuffer: 65536 },
        );
        const encoded = await readFile(join(output, 'report.json'), 'utf8'),
          report = JSON.parse(encoded);
        assert.equal(report.measured, false);
        assert.equal(report.classification, 'FUNCTIONAL_PROBE');
        assert.equal(report.timed, true);
        assert.equal(report.releaseGate, false);
        assert.equal(report.sustained.operation, operation);
        assert.equal(report.sustained.samplingRatioStandard, 0.1);
        assert.equal(
          report.collector[adapter === 'config' ? 'inputOccurrences' : 'privateOccurrences'],
          0,
        );
        assert.equal(report.records.length, 4);
        assert.match(report.coordinatorResourceCoverage, /Separate coordinator-process aggregate/);
        assert.deepEqual(report.records.map((row) => row.mode).sort(), [
          'BASELINE',
          'DETAILED',
          'FRAMEWORK',
          'STANDARD',
        ]);
        for (const value of Object.values(
          adapter === 'config'
            ? { marker: fixture.marker }
            : { privateValue: fixture.privateValue },
        ))
          if (typeof value === 'string') assert.equal(encoded.includes(value), false);
        for (const profile of report.records) {
          checkCoordinatorResource(profile.coordinatorResource);
          if (adapter === 'config') {
            assert.equal(profile.verification.checkedCases, 8);
            assert.equal(profile.verification.failedReloadPreservedState, true);
          } else {
            assert.equal(profile.verification.actualRedactionVerified, true);
            assert.equal(profile.completion.rowsWritten, 17);
            assert.equal(profile.completion.privateOccurrences, 0);
            if (profile.completion.frameworkStats)
              for (const field of ['dropped', 'failedWrites', 'flushFailures', 'pendingBytes'])
                assert.equal(profile.completion.frameworkStats[field], 0);
          }
          if (['STANDARD', 'DETAILED'].includes(profile.mode)) {
            for (const key of ['droppedSpans', 'droppedMetrics', 'exportFailures'])
              assert.equal(profile.quality[key], 0);
          } else assert.equal(profile.quality, null);
          assert.equal(profile.records.length, 1);
          const record = profile.records[0];
          assert.equal(record.operation, operation);
          assert.equal(record.helperCalls, 10 * batchSize);
          assert.equal(record.warmupHelperCalls, 5 * batchSize);
          assert.equal(record.sampleCount, 10);
          assert.equal(record.individualOperationTailLatencyObserved, false);
          qualifyPureBatchOffers(record.loadProfile, { rate: 5, batchSize, seconds: 2 });
          for (const [phase, seconds] of [
            ['warmup', 1],
            ['steady', 2],
          ]) {
            const raw = await readFile(
                join(output, profile.mode.toLowerCase(), phase + '-observations.json'),
                'utf8',
              ),
              observation = JSON.parse(raw);
            for (const value of Object.values(
              adapter === 'config'
                ? { marker: fixture.marker }
                : { privateValue: fixture.privateValue },
            ))
              if (typeof value === 'string') assert.equal(raw.includes(value), false);
            assert.equal(observation.validation, 'UNVERIFIED');
            assert.equal(observation.releaseGate, false);
            qualifyPureBatchOffers(observation.load, { rate: 5, batchSize, seconds });
            if (phase === 'steady') assert.deepEqual(observation.load, record.loadProfile);
          }
        }
        t.diagnostic(
          JSON.stringify({
            adapter,
            operation,
            profiles: 4,
            steadyHelperCalls: 40 * batchSize,
            warmupHelperCalls: 20 * batchSize,
            errors: 0,
            drops: 0,
          }),
        );
      } finally {
        if (temporary) await rm(temporary, { recursive: true, force: true });
      }
    },
  );
