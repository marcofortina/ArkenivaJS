// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { qualifyPureBatchOffers } from '../pure-sustained-policy.mjs';
import { timeFixture } from '../time-workload.mjs';
import { validationFixture } from '../validation-workload.mjs';
import { checkCoordinatorResource } from './fixtures/coordinator-resource-check.mjs';

for (const [adapter, operation, fixture, checkedCases] of [
  ['time', 'toZoned', timeFixture, 8],
  ['validation', 'schema', validationFixture, 18],
])
  test(
    `The ${adapter} adapter checks actual batch results in all four profiles`,
    {
      timeout: 90000,
      skip: process.env.ARKENIVA_PURE_SUSTAINED_DISPOSABLE !== '1',
    },
    async (t) => {
      const requested = process.env.ARKENIVA_PURE_ADAPTERS_TEST_DIRECTORY,
        temporary =
          requested === undefined ? await mkdtemp(join(tmpdir(), 'ak-pure-adapter-')) : undefined,
        output = join(requested ?? temporary, adapter);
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
            '8',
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
        assert.equal(report.collector.inputOccurrences, 0);
        assert.match(report.coordinatorResourceCoverage, /Separate coordinator-process aggregate/);
        assert.ok(report.sourceFilesSha256['tools/benchmark/coordinator-resources.mjs']);
        assert.equal(report.records.length, 4);
        assert.deepEqual(report.records.map((row) => row.mode).sort(), [
          'BASELINE',
          'DETAILED',
          'FRAMEWORK',
          'STANDARD',
        ]);
        for (const value of Object.values(fixture))
          if (typeof value === 'string') assert.equal(encoded.includes(value), false);
        for (const profile of report.records) {
          checkCoordinatorResource(profile.coordinatorResource);
          assert.equal(profile.verification.checkedCases, checkedCases);
          if (adapter === 'time') assert.equal(profile.verification.processZoneUnchanged, true);
          if (['STANDARD', 'DETAILED'].includes(profile.mode)) {
            for (const key of ['droppedSpans', 'droppedMetrics', 'exportFailures'])
              assert.equal(profile.quality[key], 0);
          } else assert.equal(profile.quality, null);
          assert.equal(profile.records.length, 1);
          const record = profile.records[0];
          assert.equal(record.operation, operation);
          assert.equal(record.helperCalls, 80);
          assert.equal(record.warmupHelperCalls, 40);
          assert.equal(record.sampleCount, 10);
          assert.equal(record.batchLatencyMs.max, Math.max(...record.rawLatency.values));
          assert.equal(
            record.endToEndBatchLatencyMs.max,
            Math.max(...record.loadProfile.rawLatencyMs),
          );
          const { user, system } = record.resource.cpuDeltaMicros;
          assert.equal(
            record.cpuSecondsPer1000HelperCalls,
            (user + system) / (1000 * record.helperCalls),
          );
          assert.equal(record.batchErrorRate, 0);

          assert.equal(record.individualOperationTailLatencyObserved, false);
          qualifyPureBatchOffers(record.loadProfile, { rate: 5, batchSize: 8, seconds: 2 });
          for (const [phase, seconds] of [
            ['warmup', 1],
            ['steady', 2],
          ]) {
            const raw = await readFile(
                join(output, profile.mode.toLowerCase(), phase + '-observations.json'),
                'utf8',
              ),
              observation = JSON.parse(raw);
            for (const value of Object.values(fixture))
              if (typeof value === 'string') assert.equal(raw.includes(value), false);
            assert.equal(observation.validation, 'UNVERIFIED');
            assert.equal(observation.releaseGate, false);
            qualifyPureBatchOffers(observation.load, { rate: 5, batchSize: 8, seconds });
            if (phase === 'steady') assert.deepEqual(observation.load, record.loadProfile);
          }
        }
        t.diagnostic(
          JSON.stringify({
            adapter,
            profiles: 4,
            steadyHelperCalls: 320,
            warmupHelperCalls: 160,
            errors: 0,
            drops: 0,
          }),
        );
      } finally {
        if (temporary) await rm(temporary, { recursive: true, force: true });
      }
    },
  );
