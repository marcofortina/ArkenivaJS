// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import { readFile } from 'node:fs/promises';
import { createIssuer } from './http-issuer.mjs';
import { createHttpTlsFixture } from './http-tls.mjs';

/** One real issuer and explicitly trusted local certificate; no GraphQL/SQL fixture imports. */
export async function startRoutingSustainedFixture() {
  const tls = await createHttpTlsFixture();
  let issuer;
  try {
    issuer = await createIssuer();
    const tenant = 'synthetic-tenant',
      otherTenant = 'routing-other-tenant',
      emptyTenant = 'routing-empty-tenant',
      scope = 'orders:write orders:denied',
      token = await issuer.token({ claims: { scope } }),
      parts = token.split('.');
    parts[2] = (parts[2][0] === 'A' ? 'B' : 'A') + parts[2].slice(1);
    const fixture = {
      issuer: issuer.origin,
      audience: issuer.audience,
      tenant,
      otherTenant,
      emptyTenant,
      token,
      invalidToken: parts.join('.'),
      otherToken: await issuer.token({ claims: { tenant_id: otherTenant, scope } }),
      emptyToken: await issuer.token({ claims: { tenant_id: emptyTenant, scope } }),
      foreignToken: await issuer.token({
        claims: { tenant_id: 'unapproved-routing-tenant', scope },
      }),
      unscopedToken: await issuer.token({ claims: { scope: 'orders:observe' } }),
      expandedToken: await issuer.token({ claims: { scope: scope + ' orders:read' } }),
      otherExpandedToken: await issuer.token({
        claims: { tenant_id: otherTenant, scope: scope + ' orders:read' },
      }),
      row: 'owned-routing-north-row',
      otherRow: 'owned-routing-south-row',
      implementationHint: 'unapproved-client-selection',
      privateKeyFile: tls.privateKeyFile,
      certificateFile: tls.certificateFile,
      ca: (await readFile(tls.certificateFile)).toString('base64'),
    };
    return {
      fixture,
      observations: issuer.observations,
      async close() {
        try {
          await issuer.close();
        } finally {
          await tls.close();
        }
      },
    };
  } catch (error) {
    try {
      await issuer?.close();
    } finally {
      await tls.close();
    }
    throw error;
  }
}

export function routingSustainedPrivateValues(fixture) {
  return [
    fixture.issuer,
    fixture.audience,
    fixture.token,
    fixture.invalidToken,
    fixture.otherToken,
    fixture.emptyToken,
    fixture.foreignToken,
    fixture.unscopedToken,
    fixture.expandedToken,
    fixture.otherExpandedToken,
    fixture.row,
    fixture.otherRow,
    fixture.implementationHint,
    fixture.privateKeyFile,
    fixture.certificateFile,
    fixture.ca,
    'unapproved-routing-tenant',
    '127.0.0.1',
    'localhost',
  ];
}

export function assertRoutingPrivacy(value, privateValues) {
  const encoded = typeof value === 'string' ? value : JSON.stringify(value);
  for (const item of privateValues)
    if (encoded.includes(item)) throw new Error('Private routing input reached an observation');
}
