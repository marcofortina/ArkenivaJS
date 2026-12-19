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
import { checkCoordinatorResource } from './fixtures/coordinator-resource-check.mjs';
import { xlsxFixtureSha256 } from '../xlsx-fixture.mjs';
const fixture = {
  firstSheet: 'Owned comparison data',
  secondSheet: 'Owned comparison other',
  marker: 'owned-xlsx-private-content',
};

for (const [component, operation] of [['xlsx', 'readFiveRows']]) {
  if (operation === 'readFiveRows')
    test(`Malformed ${component} windows fail before output allocation`, async () => {
      const directory = await mkdtemp(join(tmpdir(), 'ak-foundation-window-invalid-')),
        output = join(directory, 'reports'),
        base = [
          '--sustained-smoke',
          '--operation',
          operation,
          '--rate',
          '1',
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
              [fileURLToPath(new URL(`../${component}.mjs`, import.meta.url)), ...args],
              {
                timeout: 5000,
                maxBuffer: 65536,
                env: { ...process.env, ARKENIVA_XLSX_BENCHMARK_DISPOSABLE: '1' },
              },
            ),
          );
          await assert.rejects(stat(output), { code: 'ENOENT' });
        }
        await assert.rejects(
          promisify(execFile)(
            process.execPath,
            [fileURLToPath(new URL('../xlsx.mjs', import.meta.url)), ...base],
            {
              timeout: 5000,
              maxBuffer: 65536,
              env: { ...process.env, ARKENIVA_XLSX_BENCHMARK_DISPOSABLE: '0' },
            },
          ),
        );
        await assert.rejects(stat(output), { code: 'ENOENT' });
      } finally {
        await rm(directory, { recursive: true, force: true });
      }
    });

  test(
    `Actual ${component} ${operation} windows validate every offered result`,
    {
      timeout: 90000,
      skip: process.env.ARKENIVA_XLSX_BENCHMARK_DISPOSABLE !== '1',
    },
    async (t) => {
      const requested = process.env.ARKENIVA_XLSX_WINDOW_TEST_DIRECTORY,
        temporary =
          requested === undefined
            ? await mkdtemp(join(tmpdir(), 'ak-foundation-window-'))
            : undefined,
        output = join(requested ?? temporary, operation);
      try {
        await promisify(execFile)(
          process.execPath,
          [
            fileURLToPath(new URL(`../${component}.mjs`, import.meta.url)),
            '--sustained-smoke',
            '--operation',
            operation,
            '--rate',
            '1',
            '--batch',
            '1',
            '--output',
            output,
          ],
          { timeout: 80000, maxBuffer: 65536 },
        );
        const encoded = await readFile(join(output, 'report.json'), 'utf8'),
          report = JSON.parse(encoded);
        assert.equal(report.classification, 'FUNCTIONAL_PROBE');
        assert.equal(report.measured, false);
        assert.equal(report.releaseGate, false);
        assert.equal(report.collector.inputOccurrences, 0);
        assert.equal(report.records.length, 4);
        assert.match(report.coordinatorResourceCoverage, /Separate coordinator-process aggregate/);
        for (const value of Object.values(fixture)) assert.equal(encoded.includes(value), false);
        assert.ok(report.collector.receivedBodies >= 2);
        assert.equal(report.resourceProfile, 'sustained');
        assert.equal(report.profileTimeoutMs, 30000);
        for (const profile of report.records) {
          checkCoordinatorResource(profile.coordinatorResource);
          assert.equal(profile.verification.styleAndDateVerified, true);
          assert.equal(profile.verification.formulasUnexecuted, true);
          const result = profile.completion;
          assert.equal(result.actualCheckedReads, 3);
          assert.equal(result.actualCheckedRows, 15);
          assert.equal(result.actualCheckedSheets, 6);
          assert.equal(result.everySourceRetired, true);
          assert.equal(result.everyReaderClosed, true);
          assert.equal(result.inputUnchanged, true);
          assert.equal(result.fixedInputSha256, xlsxFixtureSha256);
          assert.equal(result.retainedWorkbookResultsAfterCompletion, 0);
          for (const key of ['firstRowMs', 'elapsedReaderMs']) {
            assert.equal(result[key].warmup.length, 1);
            assert.equal(result[key].steady.length, 2);
          }
          for (let index = 0; index < 2; index++)
            assert.ok(
              result.firstRowMs.steady[index] >= 0 &&
                result.firstRowMs.steady[index] <= result.elapsedReaderMs.steady[index],
            );
          const resource = profile.processTreeResource;
          assert.equal(resource.allChildrenWaited, true);
          assert.equal(resource.remainingOwnedProcesses, 0);
          assert.equal(resource.scope, 'whole-supervised-lifecycle');
          assert.equal(resource.descendantDiscoveryQuality.inaccessibleReads, 0);
          assert.equal(resource.descendantDiscoveryQuality.traversalLimitExceeded, false);
          assert.equal(resource.rssReadQuality.inaccessibleReads, 0);
          assert.ok(resource.observedProcessCount >= 2);
          assert.ok(resource.userCpuSeconds + resource.systemCpuSeconds > 0);
          const lifecycle = JSON.parse(
            await readFile(
              join(output, profile.mode.toLowerCase(), 'lifecycle-observations.json'),
              'utf8',
            ),
          );
          assert.equal(lifecycle.validation, 'UNVERIFIED');
          assert.equal(lifecycle.workerReportedOk, true);
          assert.equal(lifecycle.releaseGate, false);
          assert.deepEqual(lifecycle.resource, resource);
          assert.equal(profile.records.length, 1);
          const record = profile.records[0];
          assert.equal(record.operation, operation);
          assert.equal(record.helperCalls, 2);
          assert.equal(record.warmupHelperCalls, 1);
          qualifyPureBatchOffers(record.loadProfile, { rate: 1, batchSize: 1, seconds: 2 });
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
            qualifyPureBatchOffers(saved.load, { rate: 1, batchSize: 1, seconds });
          }
        }
        t.diagnostic(
          JSON.stringify({
            component,
            operation,
            profiles: 4,
            steadyCalls: 8,
            warmupCalls: 4,
            actualCheckedReads: 12,
            errors: 0,
            drops: 0,
          }),
        );
      } finally {
        if (temporary) await rm(temporary, { recursive: true, force: true });
      }
    },
  );
}
