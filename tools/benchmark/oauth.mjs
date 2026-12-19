// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { startOAuthFixture } from './oauth-fixture.mjs';
import { runPureComparison } from './pure-comparison.mjs';
import { oauthWindowOperations } from './oauth-window-workload.mjs';
import { pureSustainedPlan } from './pure-sustained-policy.mjs';
import { oauthIterations, oauthWarmupIterations } from './oauth-workload.mjs';

const args = process.argv.slice(2),
  checkedWindow = ['--sustained-smoke', '--sustained-measure'].includes(args[0]),
  plan = checkedWindow ? pureSustainedPlan(args, oauthWindowOperations) : undefined;
if (plan) {
  assert.equal(plan.batchSize, 1, 'OAuth offers require one completed machine grant');
  assert.equal(
    process.env.ARKENIVA_OAUTH_BENCHMARK_DISPOSABLE,
    '1',
    'Checked OAuth windows require an explicitly disposable runner',
  );
}
assert.ok(
  checkedWindow || (args.length === 2 && ['--verify', '--smoke'].includes(args[0])),
  'Use --verify or --smoke with a fresh absolute external report directory',
);
const authority = await startOAuthFixture({ checkedWindow });
const countGrants = (records) =>
  records.reduce((sum, row) => {
    assert.equal(
      row.completion.checkedGrants,
      row.completion.sampledGrants + row.completion.warmupGrants,
    );
    return sum + row.verification.authenticatedMachineGrants + row.completion.checkedGrants;
  }, 0);
try {
  let checkedObservation;
  const report = await runPureComparison(
    {
      scenarioId: 'oauth-native-durable-machine-grant-verification',
      observeCoordinatorResources: checkedWindow || args[0] === '--smoke',
      sustainedOperations: oauthWindowOperations,
      ...(checkedWindow
        ? {
            superviseProcessTree: true,
            resourceProfile: 'sustained',
            profileTimeoutMs: plan.measured ? 300000 : 30000,
            async verifyCompletion(records) {
              checkedObservation = await authority.verify(countGrants(records));
              await authority.close();
            },
          }
        : {}),
      fixture: authority.fixture,
      trustAnchorFile: authority.trustAnchorFile,
      privacyValues: [
        ...Object.values(authority.fixture).filter((value) => typeof value === 'string'),
        ...authority.privacyValues,
        'access.',
      ],
      privacyField: 'inputOccurrences',
      worker: new URL('./oauth-worker.mjs', import.meta.url),
      inputs: {
        nativeBackend: 'openid-client@6.8.8 with actual PostgreSQL technical budget',
        grantsPerProfile: 2,
        concurrency: 1,
        samplingSupported: true,
        measuredSamplesPerProfile: checkedWindow
          ? plan.rate * plan.steadySeconds
          : args[0] === '--smoke'
            ? oauthIterations
            : 0,
        warmupGrantsPerProfile: checkedWindow
          ? plan.rate * plan.warmupSeconds
          : args[0] === '--smoke'
            ? oauthWarmupIterations
            : 0,
      },
      observationCoverage: checkedWindow
        ? 'Every fixed offer awaits an actual verified-HTTPS authenticated machine grant and unchanged durable SQL technical-budget mutation. Token type, opaque-token format, audience, scope, expiry and absence of refresh references are checked before completion. Only bounded private SHA256 token digests are retained for uniqueness; grant bodies are not retained. The parent reconciles actual issuer/authorization counts and persisted budget rows before final report creation, including expired rows through read-only independent SQL audit without extending TTL or resetting quotas. STANDARD/DETAILED sampling is .1/1.'
        : 'Actual verified-HTTPS discovery and authenticated client-credentials grants in four isolated profiles; every measured callback awaits its actual token response and durable SQL budget mutation. Every returned grant is checked privately after timing. Parent independently checks issuer request counts and persisted SQL budget, without opaque-token introspection. Actual standard/detailed SDK exports exclude tokens and provider data.',
      limitations:
        'Synthetic test machine principal and ephemeral external test keys through an authenticated loopback bridge. Native baseline shares the technical-budget and authority work but omits full framework admission, hostile-input, discovery endpoint and lifecycle policy. PKCE, interactive state and nonce do not apply to client_credentials and are not measured. Child process CPU includes its crypto threadpool and excludes the parent HTTPS issuer/provider/SQL-client and PostgreSQL. Separate coordinator observations include the parent issuer/provider/SQL-client and collector only as an aggregate; standalone issuer/provider costs and PostgreSQL resources remain unknown. No interactive OIDC, refresh, revocation, end-to-end equivalence, dedicated-runner budget, five repetitions or one-hour soak acceptance.',
    },
    args,
  );
  const observation = checkedWindow
      ? checkedObservation
      : await authority.verify(countGrants(report.records)),
    encoded = JSON.stringify(observation, null, 2) + '\n';
  for (const value of [
    ...Object.values(authority.fixture).filter((value) => typeof value === 'string'),
    ...authority.privacyValues,
    'access.',
  ])
    assert.equal(encoded.includes(value), false);
  await writeFile(resolve(plan?.output ?? args[1], 'durable-observation.json'), encoded, {
    mode: 0o600,
    flag: 'wx',
  });
} finally {
  await authority.close();
}
