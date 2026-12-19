// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { mkdtemp, readFile, rm, mkdir, realpath, copyFile } from 'node:fs/promises';
import { constants } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve, dirname, basename, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { assertRawLatencySamples } from './raw-latency.mjs';
import { checkCoordinatorResource } from './fixtures/coordinator-resource-check.mjs';

test(
  'Four actual XML profiles validate every retained ordered parse and serialized document',
  { timeout: 510000, skip: process.env.ARKENIVA_XML_DISPOSABLE !== '1' },
  async () => {
    const directory = await mkdtemp(join(tmpdir(), 'arkenivajs-xml-document-'));
    try {
      let retained;
      const requested = process.env.ARKENIVA_XML_TEST_EVIDENCE_DIRECTORY;
      if (requested !== undefined) {
        assert.equal(resolve(requested), requested);
        retained = resolve(await realpath(dirname(requested)), basename(requested));
        const root = await realpath(fileURLToPath(new URL('../../../', import.meta.url)));
        assert.ok(retained !== root && !retained.startsWith(root + sep));
        await mkdir(retained, { mode: 0o700 });
      }
      const output = retained ? join(retained, 'observations') : join(directory, 'out');
      await promisify(execFile)(
        process.execPath,
        [fileURLToPath(new URL('../xml-document.mjs', import.meta.url)), '--smoke', output],
        { timeout: 500000, maxBuffer: 1048576 },
      );
      const report = JSON.parse(await readFile(join(output, 'report.json'), 'utf8'));
      assert.equal(report.records.length, 4);
      assert.equal(report.collector.inputOccurrences, 0);
      assert.equal(report.measured, false);
      assert.equal(report.releaseGate, false);
      assert.equal(report.profileTimeoutMs, 120000);
      assert.deepEqual(report.inputs.traceSamplingRatio, {
        BASELINE: 0,
        FRAMEWORK: 0,
        STANDARD: 0.1,
        DETAILED: 1,
      });
      for (const row of report.records) {
        checkCoordinatorResource(row.coordinatorResource);
        assert.equal(row.records.length, 2);
        assert.equal(row.completion.completeDocumentVerified, true);
        assert.equal(row.completion.unchangedSerializationInput, true);
        assert.equal(row.completion.resultsRetiredAfterCompletion, true);
        assert.equal(row.completion.filesWritten, 0);
        assert.equal(row.completion.inputSha256, report.inputs.inputSha256);
        assert.ok(
          row.completion.retainedResultBytes > 0 && row.completion.retainedResultBytes <= 131072,
        );
        for (const record of row.records) {
          assertRawLatencySamples(record);
          assert.equal(record.sampleCount, 100);
          assert.equal(record.warmupIterations, 20);
          const observed = row.completion.operations[record.operation];
          assert.equal(observed.actualCallbacks, 120);
          assert.equal(observed.independentlyCheckedResults, 120);
          assert.match(observed.resultSequenceSha256, /^[a-f0-9]{64}$/);
        }
        assert.equal(row.processTreeResource.allChildrenWaited, true);
        assert.equal(row.processTreeResource.remainingOwnedProcesses, 0);
        if (row.quality)
          for (const key of ['droppedSpans', 'droppedMetrics', 'exportFailures'])
            assert.equal(row.quality[key], 0);
      }
      const integrity = JSON.parse(await readFile(join(output, 'source-integrity.json'), 'utf8'));
      assert.equal(integrity.unchangedAfterExecution, true);
      if (retained)
        for (const name of ['report.json', 'source-integrity.json'])
          await copyFile(join(output, name), join(retained, name), constants.COPYFILE_EXCL);
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  },
);
