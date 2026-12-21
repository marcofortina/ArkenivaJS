// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import type { Application, Identity, VerifiedTenantContext } from '@arkenivajs/core';
import { KitError } from '@arkenivajs/core';
import { CSV_CAPABILITY, type CsvService } from '@arkenivajs/data-csv';
import type { ManagedAuthService } from '@arkenivajs/security';

/** The report version identifies an immutable snapshot, including its access policy. */
export interface Report {
  readonly tenant: string;
  readonly id: string;
  readonly revision: string;
  readonly description: string;
}

/** All destinations are server-owned. A client can request only a report identifier. */
export interface ReportBackend {
  read(tenant: VerifiedTenantContext, id: string, signal: AbortSignal): Promise<Report | null>;
  authorize(tenant: VerifiedTenantContext, report: Report, signal: AbortSignal): Promise<boolean>;
  dispatch(
    tenant: VerifiedTenantContext,
    attachment: { name: string; bytes: Buffer },
    signal: AbortSignal,
  ): Promise<void>;
}

/** Interpret the disposable issuer's documented MFA claims only after signature verification. */
export function recentMfa(issuer: string, identity: Identity): boolean {
  const { acr, amr, auth_time: timestamp } = identity.claims;
  const now = Math.floor(Date.now() / 1000);
  return (
    identity.issuer === issuer &&
    acr === 'urn:reports:mfa' &&
    Array.isArray(amr) &&
    amr.includes('pwd') &&
    amr.includes('otp') &&
    typeof timestamp === 'number' &&
    Number.isSafeInteger(timestamp) &&
    timestamp <= now &&
    now - timestamp <= 60
  );
}

const denied = () =>
  new KitError({ code: 'EK_AUTH_FORBIDDEN', message: 'Report export is not authorized' });
const scope = 'reports:export';

/** Revalidate the provider-owned context at the side-effect boundary, including MFA freshness. */
function verify(
  app: Application,
  tenant: VerifiedTenantContext | undefined,
  signal: AbortSignal,
): asserts tenant is VerifiedTenantContext {
  signal.throwIfAborted();
  const auth = app.auth as ManagedAuthService;
  if (!auth.isVerifiedTenant(tenant) || auth.tenantFrom(tenant.identity) !== tenant) throw denied();
  auth.requireScope(tenant.identity, scope);
  auth.requireAssurance(tenant.identity, 'mfa');
}

/** Bound both record and export size. The tenant namespace is derived from verified identity. */
export function registerReports(app: Application, backend: ReportBackend) {
  app.api.post<Record<string, never>, Record<string, never>, { id: string }, { accepted: boolean }>(
    '/reports',
    {
      auth: { required: true, scopes: [scope], assurance: 'mfa' },
      schema: {
        query: { type: 'object', properties: {}, additionalProperties: false },
        body: {
          type: 'object',
          properties: { id: { type: 'string', pattern: '^[a-z0-9][a-z0-9-]{0,47}$' } },
          required: ['id'],
          additionalProperties: false,
        },
        response: {
          type: 'object',
          properties: { accepted: { type: 'boolean' } },
          required: ['accepted'],
          additionalProperties: false,
        },
      },
      async handler({ auth, body: { id }, signal }) {
        verify(app, auth, signal);
        const found = await backend.read(auth, id, signal);
        if (!found || found.tenant !== auth.tenantId || found.id !== id)
          throw new KitError({ code: 'EK_HTTP_NOT_FOUND', message: 'Report unavailable' });
        const report = Object.freeze({ ...found });
        const chunks: Uint8Array[] = [];
        const csv = app.resolve<CsvService>(CSV_CAPABILITY);
        for await (const chunk of csv.stringify(
          [
            {
              rowIndex: 1,
              fields: [report.id, report.description],
              columns: { id: report.id, description: report.description },
            },
          ],
          { signal },
        ))
          chunks.push(chunk);
        const bytes = Buffer.concat(chunks);
        const name = Buffer.from(auth.tenantId).toString('hex') + '-' + id + '.csv';
        if ((await backend.authorize(auth, report, signal)) !== true) throw denied();
        verify(app, auth, signal);
        await backend.dispatch(auth, { name, bytes }, signal);
        const meter = app.meter.current();
        meter?.recordOperation('reports.accepted');
        meter?.recordUsage('reports.csv.bytes', {
          unit: 'bytes',
          source: 'observed',
          value: bytes.byteLength,
        });
        return { accepted: true };
      },
    },
  );
}
