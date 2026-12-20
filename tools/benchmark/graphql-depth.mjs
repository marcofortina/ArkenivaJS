// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { captureFile } from '../../scripts/file-capture.mjs';
import { startGraphqlFixture } from './graphql-fixture.mjs';
import { runPureComparison } from './pure-comparison.mjs';
import { deniedDepthQuery, depthLimit } from './graphql-depth-workload.mjs';

const args = process.argv.slice(2);
assert.ok(
  args.length === 2 && ['--verify', '--smoke'].includes(args[0]),
  'Use --verify or --smoke with a fresh absolute external directory; full campaigns remain separate',
);
const timed = args[0] === '--smoke';
if (timed)
  assert.equal(
    process.env.ARKENIVA_GRAPHQL_BENCHMARK_DISPOSABLE,
    '1',
    'Depth denial smoke requires an explicitly disposable runner',
  );
const sourceNames = [
  'graphql-depth.mjs',
  'graphql-depth-worker.mjs',
  'graphql-depth-workload.mjs',
  'graphql-worker.mjs',
  'graphql-workload.mjs',
  'graphql-fixture.mjs',
  'http-issuer.mjs',
  '../../packages/graphql/test/fixture.ts',
  '../../packages/graphql/dist-test/fixture.js',
  '../../scripts/file-capture.mjs',
];
const sources = async () => {
  const result = {};
  for (const name of sourceNames) {
    const source = await captureFile(
      new URL(name, import.meta.url),
      1048576,
      'Unsafe depth comparison source',
    );
    try {
      result[name] = createHash('sha256').update(source.bytes).digest('hex');
    } finally {
      source.bytes.fill(0);
    }
  }
  return result;
};
const sourceFilesSha256 = await sources(),
  authority = await startGraphqlFixture();
try {
  await runPureComparison(
    {
      observeCoordinatorResources: timed,
      superviseProcessTree: true,
      profileTimeoutMs: 60000,
      scenarioId: 'graphql-verified-https-depth-budget-denial',
      fixture: authority.fixture,
      privacyValues: [
        ...Object.values(authority.fixture),
        deniedDepthQuery,
        'DepthBudget',
        'Shallow',
        '127.0.0.1',
        'localhost',
      ],
      privacyField: 'inputOccurrences',
      worker: new URL('./graphql-depth-worker.mjs', import.meta.url),
      inputs: {
        nativeBackend: 'fastify@5.12.7 mercurius@16.12.1 graphql@16.14.2 jose@6.2.13',
        operationsPerProfile: timed ? null : 7,
        verificationRequestsPerProfile: 7,
        concurrency: 1,
        commonDepthLimit: depthLimit,
        measuredSamplesPerScenario: timed ? 100 : null,
        warmupCallbacksPerScenario: timed ? 20 : null,
        scenarios: ['complexity-depth-denial'],
        traceSamplingRatio: { BASELINE: 0, FRAMEWORK: 0, STANDARD: 0.1, DETAILED: 1 },
      },
      observationCoverage:
        'Actual signed HTTPS identity/tenant controls and two positive relationship executions qualify stock Mercurius queryDepth and public framework maxDepth at4. Every retained callback requires the specific depth refusal and zero resolver/business effects. Parent/worker/complete process-tree scopes are separate. SDK and actual HTTP/GraphQL usage checks stay enabled.',
      limitations:
        'One finite100sample/20warmup depth component of complexity-denial, not weighted alias/list complexity, isolated parser CPU, full native/framework policy equivalence, capacity, calibrated overhead, repeated campaigns, hour soak or release acceptance. Timings and child resources include HTTPS client/server, authentication, full response checking and observation overhead. Shared imports are not a bare-native module footprint. Legacy three-scenario smoke remains unchanged.',
    },
    args,
  );
  assert.deepEqual(authority.observations(), { discovery: 0, jwks: 4, unknown: 0 });
  assert.deepEqual(
    await sources(),
    sourceFilesSha256,
    'Depth comparison source changed during execution',
  );
  await writeFile(
    resolve(args[1], 'protocol-observation.json'),
    JSON.stringify(
      {
        actualJwksRequests: 4,
        scenarioSourceFilesSha256: sourceFilesSha256,
        releaseGate: false,
      },
      null,
      2,
    ) + '\n',
    { mode: 0o600, flag: 'wx' },
  );
} finally {
  await authority.close();
}
