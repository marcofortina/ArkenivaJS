// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { promisify } from 'node:util';
import { execFile } from 'node:child_process';
import { mkdir, mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { assertRawLatencySamples } from './raw-latency.mjs';
import { checkCoordinatorResource } from './fixtures/coordinator-resource-check.mjs';
import { startGraphqlFixture } from '../graphql-fixture.mjs';
import { nativeGraphql } from '../graphql-workload.mjs';
import {
  depthLimit,
  graphqlDepthCorpus,
  verifyGraphqlDepth,
  graphqlDepthWorkload,
  graphqlDepthObservations,
} from '../graphql-depth-workload.mjs';

const cli = fileURLToPath(new URL('../graphql-depth.mjs', import.meta.url));
test(
  'Actual stock Mercurius qualifies a specific depth denial with unchanged resolver effects',
  { timeout: 15000 },
  async () => {
    const authority = await startGraphqlFixture();
    let service;
    try {
      service = await nativeGraphql(
        authority.fixture,
        graphqlDepthCorpus(authority.fixture, 'native'),
        depthLimit,
      );
      await verifyGraphqlDepth(service, authority.fixture);
      await graphqlDepthWorkload(service, authority.fixture)['complexity-depth-denial']();
      const observed = graphqlDepthObservations(service, { measure: false, records: [] });
      assert.equal(observed.actualHttpRequests, 8);
      assert.equal(observed.checkedDepthCallbacks, 1);
      assert.equal(observed.actualRelationshipReads, 2);
      assert.deepEqual(authority.observations(), { discovery: 0, jwks: 1, unknown: 0 });
    } finally {
      await service?.close();
      await authority.close();
    }
  },
);
for (const mode of ['verify', 'smoke'])
  test(
    `Actual HTTPS depth ${mode} rejects before resolvers and preserves signed controls in all profiles`,
    {
      timeout: 150000,
      skip: mode === 'smoke' && process.env.ARKENIVA_GRAPHQL_BENCHMARK_DISPOSABLE !== '1',
    },
    async () => {
      const requested = process.env.ARKENIVA_GRAPHQL_DEPTH_TEST_DIRECTORY,
        temporary =
          requested === undefined ? await mkdtemp(join(tmpdir(), 'arkenivajs-depth-')) : undefined,
        directory = requested ?? temporary;
      try {
        if (requested !== undefined && mode === 'verify') await mkdir(directory, { mode: 0o700 });
        const output = join(directory, mode);
        await promisify(execFile)(process.execPath, [cli, '--' + mode, output], {
          timeout: 140000,
          maxBuffer: 1048576,
        });
        const encoded = await readFile(join(output, 'report.json'), 'utf8'),
          report = JSON.parse(encoded),
          measured = mode === 'smoke';
        assert.equal(report.records.length, 4);
        assert.equal(report.measured, false);
        assert.equal(report.releaseGate, false);
        assert.equal(report.timed, measured);
        assert.equal(report.collector.inputOccurrences, 0);
        assert.ok(report.collector.receivedBodies >= 2);
        assert.doesNotMatch(
          encoded,
          /DepthBudget|Shallow|owned-customer|owned-private-note|Bearer |synthetic-tenant|other-tenant|127\.0\.0\.1|localhost/,
        );
        for (const row of report.records) {
          assert.deepEqual(row.verification, {
            rejectedCredentials: 3,
            shallowAuthorizedResponses: 2,
            actualRelationshipReads: 2,
            depthDeniedBeforeResolvers: true,
            parserNegativeControl: true,
            commonDepthLimit: 4,
          });
          assert.equal(row.completion.depthDeniedBeforeResolvers, true);
          assert.equal(row.completion.actualHttpRequests, measured ? 127 : 7);
          assert.equal(row.completion.checkedDepthCallbacks, measured ? 120 : 0);
          assert.equal(row.completion.actualRelationshipReads, 2);
          assert.deepEqual(row.completion.actualResolverCallbacks, {
            counter: 0,
            customer: 2,
            mutation: 0,
          });
          assert.equal(row.completion.physicalMutations + row.completion.retainedReceipts, 0);
          if (measured) {
            checkCoordinatorResource(row.coordinatorResource);
            assert.equal(row.processTreeResource.allChildrenWaited, true);
            assert.equal(row.processTreeResource.remainingOwnedProcesses, 0);
            assert.equal(row.records.length, 1);
            assert.equal(row.records[0].operation, 'complexity-depth-denial');
            assert.equal(row.records[0].sampleCount, 100);
            assert.equal(row.records[0].warmupIterations, 20);
            assertRawLatencySamples(row.records[0]);
          }
          if (['STANDARD', 'DETAILED'].includes(row.mode)) {
            assert.equal(row.completion.graphqlChildren, measured ? 123 : 3);
            assert.equal(row.completion.httpParents, measured ? 124 : 4);
            assert.equal(row.completion.duplicateGraphqlByteCounters, 0);
            assert.equal(row.completion.tenantCount, 2);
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
        const actual = JSON.parse(
          await readFile(join(output, 'protocol-observation.json'), 'utf8'),
        );
        assert.equal(actual.actualJwksRequests, 4);
        assert.ok(Object.keys(actual.scenarioSourceFilesSha256).length >= 10);
      } finally {
        if (temporary) await rm(directory, { recursive: true, force: true });
      }
    },
  );
