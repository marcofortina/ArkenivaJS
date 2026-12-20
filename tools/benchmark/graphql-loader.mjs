// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { lstat, realpath, writeFile } from 'node:fs/promises';
import { basename, dirname, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { captureFile } from '../../scripts/file-capture.mjs';
import { startGraphqlFixture } from './graphql-fixture.mjs';
import { createGraphqlLoaderFixture } from './graphql-loader-fixture.mjs';
import { loaderOperations, loaderQuery } from './graphql-loader-workload.mjs';
import { sqlQueryConnection } from './sql-query-workload.mjs';
import { pureSustainedPlan } from './pure-sustained-policy.mjs';
import { runPureComparison } from './pure-comparison.mjs';

const args = process.argv.slice(2),
  plan = pureSustainedPlan(args, loaderOperations);
assert.equal(plan.batchSize, 1, 'Offer exactly one complete 100-parent GraphQL query');
assert.equal(plan.rate, 1, 'The controlled loader corpus currently offers one request per second');
assert.equal(process.env.ARKENIVA_GRAPHQL_BENCHMARK_DISPOSABLE, '1');
assert.equal(process.env.ARKENIVA_POSTGRES_DISPOSABLE, '1');
const { url } = sqlQueryConnection({ url: process.env.ARKENIVA_POSTGRES_URL }),
  root = await realpath(fileURLToPath(new URL('../../', import.meta.url))),
  output = resolve(await realpath(dirname(plan.output)), basename(plan.output));
assert.ok(output !== root && !output.startsWith(root + sep));
await assert.rejects(lstat(output), { code: 'ENOENT' });
const names = [
  'graphql-loader.mjs',
  'graphql-loader-worker.mjs',
  'graphql-loader-workload.mjs',
  'graphql-loader-window-workload.mjs',
  'graphql-loader-fixture.mjs',
  'graphql-worker.mjs',
  'graphql-workload.mjs',
  'graphql-fixture.mjs',
  'sql-query-workload.mjs',
  'http-issuer.mjs',
  '../../packages/graphql/test/fixture.ts',
  '../../packages/graphql/dist-test/fixture.js',
  '../../scripts/file-capture.mjs',
];
const sources = async () => {
  const hashes = {};
  for (const name of names) {
    const source = await captureFile(
      new URL(name, import.meta.url),
      1048576,
      'Unsafe loader source',
    );
    try {
      hashes[name] = createHash('sha256').update(source.bytes).digest('hex');
    } finally {
      source.bytes.fill(0);
    }
  }
  return hashes;
};
const scenarioSourceFilesSha256 = await sources(),
  authority = await startGraphqlFixture();
let database;
try {
  database = await createGraphqlLoaderFixture(authority.fixture, url.href);
  await runPureComparison(
    {
      scenarioId: 'graphql-verified-https-postgres-loader-100',
      fixture: database.fixture,
      worker: new URL('./graphql-loader-worker.mjs', import.meta.url),
      sustainedOperations: loaderOperations,
      resourceProfile: 'sustained',
      profileTimeoutMs: plan.measured ? 300000 : 30000,
      observeCoordinatorResources: true,
      superviseProcessTree: true,
      privacyValues: [
        ...Object.values(database.fixture),
        decodeURIComponent(url.username),
        decodeURIComponent(url.password),
        url.searchParams.get('sslrootcert'),
        loaderQuery,
        'OwnedLoaderCampaignQuery',
        '127.0.0.1',
        'localhost',
      ],
      privacyField: 'inputOccurrences',
      async verifyCompletion(rows) {
        const calls = plan.rate * (plan.warmupSeconds + plan.steadySeconds);
        for (const row of rows) {
          assert.equal(row.completion.checkedHundredParentCallbacks, calls);
          assert.equal(row.completion.measuredAndWarmupNativeBusinessStatements, calls * 2);
          assert.equal(row.completion.retainedPrivateResponseChecks, 0);
          assert.equal(row.completion.privateGetterReads, 0);
        }
        assert.deepEqual(authority.observations(), { discovery: 0, jwks: 4, unknown: 0 });
        assert.deepEqual(await sources(), scenarioSourceFilesSha256);
        await writeFile(
          resolve(output, 'protocol-observation.json'),
          JSON.stringify(
            {
              ...(await database.verifyUnchanged()),
              actualJwksRequests: 4,
              scenarioSourceFilesSha256,
              releaseGate: false,
            },
            null,
            2,
          ) + '\n',
          { mode: 0o600, flag: 'wx' },
        );
      },
      inputs: {
        nativeBackend:
          'fastify@5.12.7 mercurius@16.12.1 graphql@16.14.2 pg@8.23.1 pg-cursor@2.22.1',
        actualPostgresMajor: database.serverMajor,
        customersPerRequest: 100,
        ordersPerCustomer: 1,
        immutableCustomerRows: 201,
        immutableOrderRows: 200,
        maximumPoolConnections: 2,
        actualBusinessDispatchesPerHundredParents: 2,
        privateFieldCanary: 'non-enumerable accessor',
        verificationHttpRequestsPerProfile: 10,
        fixedOffersPerSecond: plan.rate,
        concurrency: 1,
        batchSize: 1,
        measuredSamplesPerProfile: plan.steadySeconds,
        warmupCallbacksPerProfile: plan.warmupSeconds,
        traceSamplingRatio: { BASELINE: 0, FRAMEWORK: 0, STANDARD: 0.1, DETAILED: 1 },
      },
      observationCoverage:
        'Every fixed offer awaits verified HTTPS authentication, the complete 100-parent and100-order response, and exactly two independently observed public pg.Client business dispatches. Native reference and public SQL provider retain verified TLS, bounded cursors and session reset. Independently read the immutable two-tenant seed before and after all four profiles. Keep separate coordinator, child traffic and supervised lifecycle scopes; actual SDK/usage completeness and parentage remain mandatory.',
      limitations:
        'One bounded loader corpus at one offer/second, not capacity, production fairness or equivalent-policy overhead. The shared private-field canary is non-enumerable: stock Mercurius serializes enumerable parent properties even with cache disabled; hostile enumerable-parent equivalence is not claimed. Native policy/cancellation/lifecycle equivalence and isolated PostgreSQL server resources are not measured. pg.Client dispatch counts are not wire-protocol message counts. Child timings include HTTPS, authentication, full result checks and observation costs; startup/exporter preparation is separate from traffic. Shared imports are not a bare-native module footprint. No calibrated budget, repeated campaigns, hour soak or release acceptance claim.',
    },
    args,
  );
} finally {
  try {
    await database?.close();
  } finally {
    await authority.close();
  }
}
