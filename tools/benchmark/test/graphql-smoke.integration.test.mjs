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
  'GraphQL smoke reconciles authenticated HTTPS, exact idempotent effects and separate coordinator resources',
  { timeout: 145000, skip: process.env.ARKENIVA_GRAPHQL_BENCHMARK_DISPOSABLE !== '1' },
  async () => {
    const requested = process.env.ARKENIVA_GRAPHQL_SMOKE_TEST_DIRECTORY,
      temporary =
        requested === undefined
          ? await mkdtemp(join(tmpdir(), 'arkenivajs-graphql-smoke-'))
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
        [fileURLToPath(new URL('../graphql.mjs', import.meta.url)), '--smoke', output],
        { timeout: 140000, maxBuffer: 1048576 },
      );
      const encoded = await readFile(join(output, 'report.json'), 'utf8'),
        report = JSON.parse(encoded);
      assert.equal(report.classification, 'FUNCTIONAL_PROBE');
      assert.equal(report.measured, false);
      assert.equal(report.timed, true);
      assert.equal(report.releaseGate, false);
      assert.equal(report.records.length, 4);
      assert.equal(report.collector.inputOccurrences, 0);
      assert.ok(report.collector.receivedBodies >= 2);
      assert.doesNotMatch(
        encoded,
        /owned-customer|owned-private-note|same-owned-action|Bearer |synthetic-tenant|other-tenant|127\.0\.0\.1|localhost/,
      );
      assert.deepEqual(
        JSON.parse(await readFile(join(output, 'protocol-observation.json'), 'utf8')),
        { actualJwksRequests: 4, releaseGate: false },
      );
      for (const row of report.records) {
        checkCoordinatorResource(row.coordinatorResource);
        assert.deepEqual(row.verification, {
          authenticatedRequests: 9,
          rejectedCredentials: 3,
          physicalMutations: 2,
          idempotencyReceipts: 2,
          deniedPrivateGetterReads: 0,
          isolatedTenants: 2,
        });
        assert.deepEqual(
          row.records.map((value) => value.operation),
          ['simple-query', 'own-row-query', 'idempotent-mutation-retry'],
        );
        for (const record of row.records) {
          assert.equal(record.sampleCount, 100);
          assert.equal(record.warmupIterations, 20);
          assertRawLatencySamples(record);
        }
        const actual = row.completion;
        assert.equal(actual.actualHttpRequests, 372);
        assert.equal(actual.authenticatedHttpRequests, 369);
        assert.equal(actual.expectedGraphqlChildren, 368);
        assert.deepEqual(actual.workloadCallbacks, {
          'simple-query': 120,
          'own-row-query': 120,
          'idempotent-mutation-retry': 120,
        });
        assert.equal(actual.physicalMutations, 2);
        assert.equal(actual.retainedReceipts, 2);
        const instrumented = ['STANDARD', 'DETAILED'].includes(row.mode);
        assert.equal(actual.technicalUsageEnabled, instrumented);
        assert.equal(row.quality !== null, instrumented);
        if (instrumented) {
          assert.equal(actual.graphqlChildren, 368);
          assert.equal(actual.httpParents, 369);
          assert.equal(actual.tenantCount, 2);
          assert.equal(actual.duplicateGraphqlByteCounters, 0);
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
