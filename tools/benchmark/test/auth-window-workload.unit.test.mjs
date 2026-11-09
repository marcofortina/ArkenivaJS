// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { COMPONENTS, createApplication } from '@arkenivajs/core';
import { securityPlugin } from '@arkenivajs/security';
import { loggingPlugin } from '@arkenivajs/logging';
import { createIssuer } from '../http-issuer.mjs';
import { nativeAuth, verifyAuth } from '../auth-workload.mjs';
import { authWindowWorkload } from '../auth-window-workload.mjs';

test('Checked actual JOSE and public bearer results reconcile crypto, scope and tenant checks', async () => {
  const issuer = await createIssuer();
  let app;
  try {
    const claims = { tenant_id: 'owned-auth-window-tenant', scope: 'owned:comparison' },
      token = await issuer.token({ claims }),
      parts = token.split('.');
    parts[2] = (parts[2][0] === 'A' ? 'B' : 'A') + parts[2].slice(1);
    const fixture = {
      issuer: issuer.origin,
      audience: issuer.audience,
      token,
      tenant: claims.tenant_id,
      scope: claims.scope,
      invalidTokens: [
        parts.join('.'),
        await issuer.token({ issuer: 'https://foreign.invalid', claims }),
        await issuer.token({ audience: 'api://foreign', claims }),
        await issuer.token({ expiration: '-1h', claims }),
      ],
    };
    app = await createApplication({
      service: { name: 'auth-window-test', version: '1.0.0', environment: 'test' },
      logging: { level: 'silent' },
      security: { issuer: fixture.issuer, audience: fixture.audience, algorithms: ['RS256'] },
      plugins: [
        loggingPlugin(),
        securityPlugin({
          jwksUrl: fixture.issuer + '/keys',
          allowInsecureLoopback: true,
          clockToleranceSeconds: 0,
          authorizeTenant: (_identity, tenant) => tenant === fixture.tenant,
        }),
      ],
    });
    await app.start();
    const actual = app.resolve(COMPONENTS.auth);
    for (const service of [nativeAuth(fixture), actual]) {
      await verifyAuth(service, fixture);
      const active = authWindowWorkload(service, fixture, {
          maxCalls: 3,
          requirePublicProvenance: service === actual,
        }),
        check = active.validate('verifyBearer');
      assert.throws(() => active.validate('unknown'));
      const first = await active.workload.verifyBearer();
      for (const changed of [
        { issuer: 'wrong' },
        { subject: 'wrong' },
        { audience: ['wrong'] },
        { scopes: ['wrong'] },
      ])
        assert.throws(() => check({ ...first, ...changed }));
      const publicProvenance = service === actual;
      if (publicProvenance) assert.throws(() => check({ ...first }));
      check(first);
      check(await active.workload.verifyBearer());
      check(await active.workload.verifyBearer());
      await assert.rejects(active.workload.verifyBearer());
      const result = active.complete([
        { operation: 'verifyBearer', helperCalls: 2, warmupHelperCalls: 1 },
      ]);
      assert.equal(result.actualSuccessfulVerifications, 4);
      assert.equal(result.actualRejectedVerifications, 4);
      assert.equal(result.actualCheckedVerifications, 3);
      assert.equal(result.actualScopeChecks, 3);
      assert.equal(result.actualTenantResolutions, 3);
      assert.equal(result.publicTenantProvenanceChecks, publicProvenance ? 3 : 0);
      assert.equal(result.retainedIdentityResultsAfterCompletion, 0);
      await assert.rejects(active.workload.verifyBearer());
      assert.throws(() => active.complete([]));
    }
    assert.equal(issuer.observations().jwks, 2);
  } finally {
    try {
      await app?.stop();
    } finally {
      await issuer.close();
    }
  }
});

test('Bearer windows refuse unchecked identities even when verifier statistics otherwise reconcile', async () => {
  const service = {
      verifyBearer: () => ({}),
      stats: () => ({ verified: 3, rejected: 4, observerFailures: 0 }),
    },
    fixture = { token: 'owned-test-token', invalidTokens: Array(4).fill('owned-invalid-token') };
  for (const maxCalls of [0, 4801, 1.5])
    assert.throws(() =>
      authWindowWorkload(service, fixture, { maxCalls, requirePublicProvenance: false }),
    );
  assert.throws(() => authWindowWorkload(service, fixture));
  assert.throws(() => authWindowWorkload(service, fixture, { requirePublicProvenance: 'false' }));
  const active = authWindowWorkload(service, fixture, { requirePublicProvenance: false });
  active.validate('verifyBearer');
  await active.workload.verifyBearer();
  await active.workload.verifyBearer();
  assert.throws(() =>
    active.complete([{ operation: 'verifyBearer', helperCalls: 1, warmupHelperCalls: 1 }]),
  );
});
