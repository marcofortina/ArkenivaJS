// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { mkdir, mkdtemp, readFile, rm } from 'node:fs/promises';
import { join, resolve, sep } from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { checkCoordinatorResource } from './fixtures/coordinator-resource-check.mjs';
import { assertRawLatencySamples } from './raw-latency.mjs';

test(
  'Routing smoke reconciles tenant-derived HTTPS dispatch, bounded discovery and separate coordinator resources',
  { timeout: 145000, skip: process.env.ARKENIVA_ROUTING_BENCHMARK_DISPOSABLE !== '1' },
  async () => {
    const requested = process.env.ARKENIVA_ROUTING_SMOKE_TEST_DIRECTORY,
      temporary =
        requested === undefined
          ? await mkdtemp(join(tmpdir(), 'arkenivajs-routing-smoke-'))
          : undefined,
      directory = requested ?? temporary;
    try {
      if (requested !== undefined) {
        assert.ok(
          typeof requested === 'string' && requested.length > 0 && resolve(requested) === requested,
        );
        const root = resolve(fileURLToPath(new URL('../../../', import.meta.url)));
        assert.ok(requested !== root && !requested.startsWith(root + sep));
        await mkdir(directory, { mode: 0o700 });
      }
      const output = join(directory, 'smoke');
      await promisify(execFile)(
        process.execPath,
        [fileURLToPath(new URL('../routing.mjs', import.meta.url)), '--smoke', output],
        { timeout: 140000, maxBuffer: 1048576 },
      );
      const encoded = await readFile(join(output, 'report.json'), 'utf8'),
        report = JSON.parse(encoded);
      assert.equal(report.classification, 'FUNCTIONAL_PROBE');
      assert.equal(report.measured, false);
      assert.equal(report.timed, true);
      assert.equal(report.releaseGate, false);
      assert.equal(report.records.length, 4);
      assert.equal(report.collector.privateInputOccurrences, 0);
      assert.ok(report.collector.receivedBodies >= 2);
      assert.doesNotMatch(
        encoded,
        /owned-routing-(?:north|south)-row|unapproved-client-selection|Bearer |private-north-implementation|private-south-implementation|127\.0\.0\.1|localhost/,
      );
      assert.deepEqual(
        JSON.parse(await readFile(join(output, 'protocol-observation.json'), 'utf8')),
        { actualJwksRequests: 4, releaseGate: false },
      );
      for (const row of report.records) {
        checkCoordinatorResource(row.coordinatorResource);
        assert.deepEqual(row.verification, {
          actualHttpsRequests: 19,
          deniedBeforeHandler: 7,
          handlerExecutions: 5,
          tenantImplementations: 2,
          foreignRowAbsent: true,
          emptyTenantHasNoFallback: true,
          capabilityLimit: 1,
          capabilityOverflowRejected: true,
          stableRevisionAndGeneration: true,
        });
        assert.deepEqual(
          row.records.map((value) => value.operation),
          ['local-dispatch', 'capability-discovery', 'authorized-status'],
        );
        for (const record of row.records) {
          assert.equal(record.sampleCount, 100);
          assert.equal(record.warmupIterations, 20);
          assertRawLatencySamples(record);
        }
        const actual = row.completion;
        assert.equal(actual.completedSampleCallbacks, 360);
        assert.equal(actual.expectedUsageChildren, 245);
        const instrumented = ['STANDARD', 'DETAILED'].includes(row.mode);
        assert.equal(actual.technicalUsageEnabled, instrumented);
        assert.equal(row.quality !== null, instrumented);
        if (instrumented) {
          assert.equal(actual.routingChildren, 245);
          assert.ok(actual.httpParents >= actual.routingChildren);
          assert.equal(actual.tenantCount, 2);
          assert.equal(actual.duplicateChildByteCounters, 0);
          assert.equal(actual.meterDroppedEvents, 0);
          assert.equal(actual.meterFailedExports, 0);
          for (const name of [
            'droppedSpans',
            'pendingSpans',
            'activeSpans',
            'droppedMetrics',
            'exportFailures',
          ])
            assert.equal(row.quality[name], 0);
          assert.equal(row.quality.spansStarted, row.quality.spansEnded);
        }
      }
    } finally {
      if (temporary) await rm(directory, { recursive: true, force: true });
    }
  },
);
