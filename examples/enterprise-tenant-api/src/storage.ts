// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import { createApplication, KitError } from '@arkenivajs/core';
import type { Application, VerifiedTenantContext } from '@arkenivajs/core';
import { postgresPlugin } from '@arkenivajs/database-postgres';
import { redisPlugin } from '@arkenivajs/database-redis';
import type { ReportBackend, Report } from './reports.js';

/** The two workers own independent, authenticated clients of the same disposable services. */
export async function startStorage() {
  if (
    process.env.ARKENIVA_POSTGRES_DISPOSABLE !== '1' ||
    process.env.ARKENIVA_REDIS_DISPOSABLE !== '1' ||
    !process.env.ARKENIVA_POSTGRES_URL?.startsWith('postgres://') ||
    new URL(process.env.ARKENIVA_POSTGRES_URL).searchParams.get('sslmode') !== 'verify-full' ||
    !process.env.ARKENIVA_REDIS_URL?.startsWith('rediss://')
  )
    throw new Error('Both disposable TLS fixtures must be configured');
  const app = await createApplication({
    service: { name: 'report-store', version: '0.1.0', environment: 'test' },
    databases: {
      reports: { driver: 'postgresql', connectionStringEnv: 'ARKENIVA_POSTGRES_URL', poolMax: 2 },
      grants: { driver: 'redis', connectionStringEnv: 'ARKENIVA_REDIS_URL' },
    },
    plugins: [postgresPlugin(), redisPlugin()],
  });
  try {
    await app.start();
    return app;
  } catch (error) {
    await app.stop();
    throw error;
  }
}

/** Bind an authenticated token ID to its exact authority, subject and tenant in shared state. */
export function grantKey(schema: string, id: string) {
  if (!/^reports_[a-f0-9]{24}$/.test(schema) || !/^[a-f0-9]{32}$/.test(id))
    throw new Error('Invalid report grant identifier');
  return schema + ':grant:' + id;
}
export function grantValue(issuer: string, subject: string, tenant: string) {
  return JSON.stringify([issuer, subject, tenant]);
}

/** Fail closed on missing grants. Never hold a pooled SQL connection across file delivery. */
export function sharedBackend(
  app: Application,
  schema: string,
  dispatch: ReportBackend['dispatch'],
): ReportBackend {
  if (!/^reports_[a-f0-9]{24}$/.test(schema)) throw new Error('Invalid report schema');
  async function allowed({ identity, tenantId }: VerifiedTenantContext, signal: AbortSignal) {
    const id = identity.claims.jti;
    if (typeof id !== 'string' || !/^[a-f0-9]{32}$/.test(id)) return false;
    const grant = await app.redis!.get(grantKey(schema, id), { signal });
    return grant === grantValue(identity.issuer, identity.subject, tenantId);
  }
  async function lookup(
    { identity, tenantId }: VerifiedTenantContext,
    id: string,
    signal: AbortSignal,
  ) {
    return app.sql.transaction(
      'reports',
      async (tx) => {
        // Transaction-local settings cannot leak into a later request on the same connection.
        await tx.query(
          {
            text: "SELECT set_config('reports.tenant', :tenant, true), set_config('reports.owner', :owner, true)",
            bindings: { tenant: tenantId, owner: identity.subject },
          },
          { signal },
        );
        const result = await tx.query<Report>(
          {
            text: `SELECT tenant, id, revision, description FROM ${schema}.documents
              WHERE tenant=:tenant AND owner_id=:owner AND id=:id AND enabled`,
            bindings: { tenant: tenantId, owner: identity.subject, id },
          },
          { signal, maxRows: 1 },
        );
        return result.rows[0] ?? null;
      },
      { signal },
    );
  }
  return {
    async read(tenant, id, signal) {
      if (!(await allowed(tenant, signal)))
        throw new KitError({
          code: 'EK_AUTH_FORBIDDEN',
          message: 'An active report grant is required',
        });
      return lookup(tenant, id, signal);
    },
    async authorize(tenant, report, signal) {
      const current = await lookup(tenant, report.id, signal);
      return (
        current !== null &&
        current.tenant === tenant.tenantId &&
        current.id === report.id &&
        current.revision === report.revision &&
        current.description === report.description &&
        (await allowed(tenant, signal))
      );
    },
    dispatch,
  };
}
