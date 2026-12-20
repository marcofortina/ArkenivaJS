// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdir, mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { startGraphqlFixture } from '../graphql-fixture.mjs';
import { createGraphqlLoaderFixture } from '../graphql-loader-fixture.mjs';
import { graphqlLoaderAdapter } from '../graphql-loader-worker.mjs';
import { verifyGraphqlLoader } from '../graphql-loader-window-workload.mjs';
import { qualifyPureBatchOffers } from '../pure-sustained-policy.mjs';
import { checkCoordinatorResource } from './fixtures/coordinator-resource-check.mjs';

const skip =
  process.env.ARKENIVA_POSTGRES_DISPOSABLE !== '1' ||
  process.env.ARKENIVA_GRAPHQL_BENCHMARK_DISPOSABLE !== '1';
test(
  'Actual PostgreSQL loader proves tenant filtering and two business statements for 100 parents',
  { skip, timeout: 20000 },
  async () => {
    const authority = await startGraphqlFixture();
    let database, service;
    try {
      database = await createGraphqlLoaderFixture(
        authority.fixture,
        process.env.ARKENIVA_POSTGRES_URL,
      );
      service = await graphqlLoaderAdapter.native(database.fixture);
      const observed = await verifyGraphqlLoader(service, database.fixture);
      assert.equal(observed.hundredParentQueryStatements, 2);
      assert.equal(observed.independentlyObservedBusinessStatements, 8);
      assert.equal(observed.foreignKnownRowDenied, true);
      assert.equal(observed.privateGetterReads, 0);
      assert.equal((await database.verifyUnchanged()).independentSeedReadbackUnchanged, true);
      assert.deepEqual(authority.observations(), { discovery: 0, jwks: 1, unknown: 0 });
    } finally {
      try {
        await service?.close();
      } finally {
        try {
          await database?.close();
        } finally {
          await authority.close();
        }
      }
    }
  },
);

test(
  'Actual four-profile PostgreSQL loader windows consume every result and retain exact dispatch counts',
  { skip, timeout: 150000 },
  async () => {
    const requested = process.env.ARKENIVA_GRAPHQL_LOADER_TEST_DIRECTORY,
      temporary =
        requested === undefined ? await mkdtemp(join(tmpdir(), 'arkenivajs-loader-')) : undefined,
      directory = requested ?? temporary;
    try {
      if (requested !== undefined) await mkdir(directory, { mode: 0o700 });
      const output = join(directory, 'windows');
      await promisify(execFile)(
        process.execPath,
        [
          fileURLToPath(new URL('../graphql-loader.mjs', import.meta.url)),
          '--sustained-smoke',
          '--operation',
          'nested-loader100',
          '--rate',
          '1',
          '--batch',
          '1',
          '--output',
          output,
        ],
        { timeout: 140000, maxBuffer: 1048576 },
      );
      const encoded = await readFile(join(output, 'report.json'), 'utf8'),
        report = JSON.parse(encoded);
      assert.equal(report.measured, false);
      assert.equal(report.releaseGate, false);
      assert.equal(report.classification, 'FUNCTIONAL_PROBE');
      assert.equal(report.resourceProfile, 'sustained');
      assert.equal(report.collector.inputOccurrences, 0);
      assert.ok(report.collector.receivedBodies >= 2);
      assert.doesNotMatch(
        encoded,
        /OwnedLoaderCampaignQuery|owned-customer|owned-private-note|Bearer |synthetic-tenant|other-tenant|gql_loader_|127\.0\.0\.1|localhost/,
      );
      assert.equal(report.records.length, 4);
      for (const row of report.records) {
        checkCoordinatorResource(row.coordinatorResource);
        assert.equal(row.processTreeResource.allChildrenWaited, true);
        assert.equal(row.processTreeResource.remainingOwnedProcesses, 0);
        assert.equal(row.processTreeResource.descendantDiscoveryQuality.inaccessibleReads, 0);
        assert.equal(
          row.processTreeResource.descendantDiscoveryQuality.traversalLimitExceeded,
          false,
        );
        assert.equal(row.verification.independentlyObservedBusinessStatements, 8);
        assert.equal(row.verification.pageRefusedBeforeSql, true);
        const complete = row.completion;
        assert.equal(complete.checkedHundredParentCallbacks, 3);
        assert.equal(complete.actualNativeBusinessStatements, 14);
        assert.equal(complete.measuredAndWarmupNativeBusinessStatements, 6);
        assert.equal(complete.actualLoaderBatches, 6);
        assert.equal(complete.actualLoaderParents, 501);
        assert.equal(complete.actualHttpRequests, 13);
        assert.equal(complete.authenticatedHttpRequests, 10);
        assert.equal(complete.privateGetterReads, 0);
        assert.equal(complete.activeCallbacks, 0);
        assert.equal(complete.retainedPrivateResponseChecks, 0);
        assert.equal(complete.actualPool.waiting, 0);
        assert.equal(complete.actualPool.idle, complete.actualPool.total);
        assert.equal(row.records.length, 1);
        const record = row.records[0];
        assert.equal(record.operation, 'nested-loader100');
        assert.equal(record.helperCalls, 2);
        assert.equal(record.warmupHelperCalls, 1);
        assert.equal(record.rawLatency.unit, 'batch-milliseconds');
        assert.equal(record.rawLatency.values.length, 2);
        assert.ok(record.rawLatency.values.every((value) => Number.isFinite(value) && value >= 0));
        qualifyPureBatchOffers(record.loadProfile, { rate: 1, batchSize: 1, seconds: 2 });
        for (const [phase, seconds] of [
          ['warmup', 1],
          ['steady', 2],
        ]) {
          const saved = JSON.parse(
            await readFile(
              join(output, row.mode.toLowerCase(), phase + '-observations.json'),
              'utf8',
            ),
          );
          assert.equal(saved.validation, 'UNVERIFIED');
          assert.equal(saved.releaseGate, false);
          qualifyPureBatchOffers(saved.load, { rate: 1, batchSize: 1, seconds });
        }
        if (['STANDARD', 'DETAILED'].includes(row.mode)) {
          assert.equal(complete.graphqlChildren, 9);
          assert.equal(complete.httpParents, 10);
          assert.equal(complete.tenantCount, 2);
          assert.equal(complete.duplicateGraphqlByteCounters, 0);
          for (const name of [
            'droppedSpans',
            'pendingSpans',
            'activeSpans',
            'droppedMetrics',
            'exportFailures',
          ])
            assert.equal(row.quality[name], 0);
        }
      }
      const protocol = JSON.parse(
        await readFile(join(output, 'protocol-observation.json'), 'utf8'),
      );
      assert.equal(protocol.actualJwksRequests, 4);
      assert.equal(protocol.actualCustomerRows, 201);
      assert.equal(protocol.actualOrderRows, 200);
      assert.equal(protocol.independentSeedReadbackUnchanged, true);
      assert.ok(Object.keys(protocol.scenarioSourceFilesSha256).length >= 13);
    } finally {
      if (temporary) await rm(temporary, { recursive: true, force: true });
    }
  },
);
