// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import { writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import assert from 'node:assert/strict';
import { createIssuer } from './http-issuer.mjs';
import { runPureComparison } from './pure-comparison.mjs';
import { authWindowOperations } from './auth-window-workload.mjs';
import { pureSustainedPlan } from './pure-sustained-policy.mjs';
const args = process.argv.slice(2);
const checkedWindow = ['--sustained-smoke', '--sustained-measure'].includes(args[0]);
const plan = checkedWindow ? pureSustainedPlan(args, authWindowOperations) : undefined;
if (plan) assert.equal(plan.batchSize, 1, 'Bearer offers require one checked identity');
assert.ok(
  checkedWindow || (args.length === 2 && ['--verify', '--smoke'].includes(args[0])),
  'Use a declared bearer comparison mode with a fresh absolute external report directory',
);
if (checkedWindow)
  assert.equal(
    process.env.ARKENIVA_AUTH_BENCHMARK_DISPOSABLE,
    '1',
    'Bearer windows require an explicitly disposable runner',
  );

const issuer = await createIssuer();
try {
  const claims = { tenant_id: 'owned-auth-private-tenant', scope: 'owned:comparison' };
  const token = await issuer.token({ claims });
  const parts = token.split('.');
  parts[2] = (parts[2][0] === 'A' ? 'B' : 'A') + parts[2].slice(1);
  const fixture = {
    issuer: issuer.origin,
    audience: issuer.audience,
    token,
    tenant: claims.tenant_id,
    scope: claims.scope,
    ...(checkedWindow ? { checkedWindow: true } : {}),
    invalidTokens: [
      parts.join('.'),
      await issuer.token({ issuer: 'https://foreign.invalid', claims }),
      await issuer.token({ audience: 'api://foreign', claims }),
      await issuer.token({ expiration: '-1h', claims }),
    ],
  };
  await runPureComparison({
    observeCoordinatorResources: checkedWindow || args[0] === '--smoke',
    sustainedOperations: authWindowOperations,
    ...(checkedWindow
      ? {
          superviseProcessTree: true,
          resourceProfile: 'sustained',
          profileTimeoutMs: plan.measured ? 300000 : 30000,
          verifyCompletion() {
            const observed = issuer.observations();
            assert.equal(observed.jwks, 4);
            assert.equal(observed.discovery, 0);
            assert.equal(observed.unknown, 0);
          },
        }
      : {}),
    scenarioId: 'auth-native-jose-verification-comparison',
    fixture,
    privacyValues: [
      fixture.issuer,
      fixture.audience,
      fixture.token,
      fixture.tenant,
      fixture.scope,
      ...fixture.invalidTokens,
      'synthetic-user',
      '127.0.0.1',
    ],
    privacyField: 'inputOccurrences',
    worker: new URL('./auth-worker.mjs', import.meta.url),
    inputs: {
      nativeBackend: 'jose@6.2.13',
      algorithm: 'RS256',
      samplesPerOperation: checkedWindow ? null : 1000,
      warmupIterations: checkedWindow ? null : 100,
      concurrency: 1,
    },
    observationCoverage: checkedWindow
      ? 'Actual signed RS256 verification and exact issuer, audience, subject, scope and tenant checks for every offer. Actual verifier statistics include the independent signature/issuer/audience/expiry preflight denials. One JWKS request per profile must reconcile before the final report. Public tenant provenance is checked at runtime; identity results are not accumulated. STANDARD/DETAILED sampling is .1/1 without synthetic instruments.'
      : 'Actual native JOSE and public security-plugin verification through an owned JWKS issuer in four isolated profiles. Verifies signed identity, scope/tenant resolution and invalid signature/issuer/audience/expiry rejection. Successful/rejected verification counters match actual completed calls; reports exclude tokens and claims.',
    limitations: checkedWindow
      ? 'Owned test-only HTTP loopback issuer and warmed JWKS cache. Native JOSE fixed projection omits complete claim normalization, public provenance/authority, bounded transport and lifecycle policy. Inner samples cover actual bearer verification; offered-call timings also include scope/tenant result checking. Issuer and collector resources are excluded from supervised lifecycle resources. No production insecure transport, session/MFA, key-rotation, provider CPU, calibrated policy/capacity/overhead, repeated campaign, soak or release claim.'
      : 'Synthetic test-only HTTP loopback issuer and valid fixed claim projection. Native baseline omits full hostile-claim normalization, provenance brands, tenant authority, bounded transport, cancellation and lifecycle policy. Actual installed SDK emits no synthetic per-verification instruments; exporter delivery is separate. No production insecure transport, session/MFA assurance, key rotation, provider CPU, dedicated-runner budget, five repetitions or one-hour soak acceptance.',
  });
  const observation = issuer.observations();
  assert.equal(observation.jwks, 4);
  assert.equal(observation.unknown, 0);
  await writeFile(
    resolve(plan?.output ?? args[1], 'protocol-observation.json'),
    JSON.stringify({ actualJwksRequests: observation.jwks, releaseGate: false }, null, 2) + '\n',
    { mode: 0o600, flag: 'wx' },
  );
} finally {
  await issuer.close();
}
