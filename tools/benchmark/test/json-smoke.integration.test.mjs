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
import { checkCoordinatorResource } from './fixtures/coordinator-resource-check.mjs';
import { assertRawLatencySamples } from './raw-latency.mjs';

test(
  'Four supervised JSON profiles measure actual operations and verify every bounded result',
  {
    timeout: 150000,
  },
  async () => {
    assert.equal(process.env.ARKENIVA_BENCHMARK_DISPOSABLE, '1');
    const requested = process.env.ARKENIVA_JSON_SMOKE_TEST_DIRECTORY,
      temporary =
        requested === undefined
          ? await mkdtemp(join(tmpdir(), 'arkenivajs-json-smoke-'))
          : undefined,
      directory = requested ?? temporary;
    try {
      if (requested !== undefined) {
        assert.ok(isAbsolute(requested));
        const root = resolve(fileURLToPath(new URL('../../../', import.meta.url))),
          retained = resolve(directory);
        assert.ok(retained !== root && !retained.startsWith(root + sep));
        await mkdir(directory, { mode: 0o700 });
      }
      const output = join(directory, 'smoke');
      await promisify(execFile)(
        process.execPath,
        [fileURLToPath(new URL('../json.mjs', import.meta.url)), '--smoke', output],
        { timeout: 140000, maxBuffer: 1048576 },
      );
      const encoded = await readFile(join(output, 'report.json'), 'utf8'),
        report = JSON.parse(encoded);
      assert.equal(report.measured, false);
      assert.equal(report.timed, true);
      assert.equal(report.classification, 'FUNCTIONAL_PROBE');
      assert.equal(report.releaseGate, false);
      assert.equal(report.records.length, 4);
      assert.equal(report.collector.inputOccurrences, 0);
      assert.ok(report.collector.receivedBodies >= 2);
      assert.doesNotMatch(encoded, /owned-json-private-value/);
      for (const row of report.records) {
        checkCoordinatorResource(row.coordinatorResource);
        assert.equal(row.measured, false);
        assert.equal(row.timed, true);
        assert.equal(row.classification, 'FUNCTIONAL_PROBE');
        assert.deepEqual(row.completion, {
          sampledOperations: 400,
          warmupOperations: 80,
          checkedResults: 480,
          inputUnchanged: true,
          exactProjectionVerified: true,
          boundedRetainedResults: true,
        });
        assert.deepEqual(
          row.records.map((record) => record.operation),
          ['parse', 'stringify', 'validate', 'transform'],
        );
        for (const record of row.records) {
          assert.equal(record.sampleCount, 100);
          assert.equal(record.warmupIterations, 20);
          assertRawLatencySamples(record);
          assert.ok(record.throughputOpsPerSecond > 0);
        }
        assert.ok(row.resource.elapsedMs > 0);
        const resource = row.processTreeResource;
        assert.equal(resource.scope, 'whole-supervised-lifecycle');
        assert.equal(resource.allChildrenWaited, true);
        assert.equal(resource.remainingOwnedProcesses, 0);
        assert.equal(resource.pythonObserverIncluded, false);
        assert.equal(resource.externalServerResourcesIncluded, false);
        assert.equal(resource.rssReadQuality.allObservedReadsAccessible, true);
        assert.equal(resource.rssReadQuality.inaccessibleReads, 0);
        assert.equal(resource.descendantDiscoveryQuality.inaccessibleReads, 0);
        assert.equal(resource.descendantDiscoveryQuality.traversalLimitExceeded, false);
        assert.ok(resource.samplingRounds > 0);
        for (const key of ['userCpuSeconds', 'systemCpuSeconds', 'sampledSummedRssPeakBytes'])
          assert.ok(Number.isFinite(resource[key]) && resource[key] >= 0);
        if (row.quality)
          for (const key of ['droppedSpans', 'droppedMetrics', 'exportFailures'])
            assert.equal(row.quality[key], 0);
      }
    } finally {
      if (temporary) await rm(temporary, { recursive: true, force: true });
    }
  },
);
