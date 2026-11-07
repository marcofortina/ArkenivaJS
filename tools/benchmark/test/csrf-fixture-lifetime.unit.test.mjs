// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createRemoteJWKSet, jwtVerify } from 'jose';
import { startMfaIssuer } from '../../../examples/postgres/dist-test/integration/mfa-issuer.js';

test('Actual signed fixture bearers preserve default expiry and support bounded sustained-profile expiry', async () => {
  const issuer = await startMfaIssuer();
  try {
    const key = createRemoteJWKSet(new URL(issuer.authority + '/keys'));
    for (const lifetime of [undefined, 600]) {
      const before = Math.floor(Date.now() / 1000),
        token = await issuer.bearer({}, lifetime),
        verified = await jwtVerify(token.slice('Bearer '.length), key, {
          issuer: issuer.authority,
          audience: 'api://mfa-fixture',
          algorithms: ['RS256'],
        }),
        after = Math.floor(Date.now() / 1000);
      assert.ok(verified.payload.exp >= before + (lifetime ?? 120));
      assert.ok(verified.payload.exp <= after + (lifetime ?? 120));
    }
    for (const invalid of [0, -1, 601, 1.5, Number.NaN, Number.POSITIVE_INFINITY])
      await assert.rejects(issuer.bearer({}, invalid));
  } finally {
    await issuer.close();
  }
});
