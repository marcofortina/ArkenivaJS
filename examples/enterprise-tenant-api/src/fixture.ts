// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import { createServer } from 'node:http';
import { Writable } from 'node:stream';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { exportJWK, generateKeyPair, SignJWT } from 'jose';
import type { Application } from '@arkenivajs/core';
import type { ManagedApiServer } from '@arkenivajs/api';
import { parseMeteringEvent } from '@arkenivajs/metering';
import { audience, createReportApplication } from './application.js';
import type { ReportBackend } from './reports.js';

/** Test authority with a fresh signing key. Only the public key is served over loopback. */
export async function startIssuer() {
  const pair = await generateKeyPair('ES256');
  const key = { ...(await exportJWK(pair.publicKey)), kid: 'reports', alg: 'ES256', use: 'sig' };
  const server = createServer((request, response) => {
    response.setHeader('content-type', 'application/json');
    response.end(
      JSON.stringify(
        request.url === '/keys' ? { keys: [key] } : { issuer, jwks_uri: issuer + '/keys' },
      ),
    );
  });
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  const address = server.address();
  if (!address || typeof address === 'string') throw new Error('Issuer address unavailable');
  const issuer = 'http://127.0.0.1:' + address.port;
  return {
    issuer,
    async token(tenant: string, claims: Record<string, unknown> = {}, target = audience) {
      return (
        'Bearer ' +
        (await new SignJWT({
          sub: 'analyst',
          tenant_id: tenant,
          scope: 'reports:export',
          acr: 'urn:reports:mfa',
          amr: ['pwd', 'otp'],
          auth_time: Math.floor(Date.now() / 1000),
          ...claims,
        })
          .setProtectedHeader({ alg: 'ES256', kid: key.kid, typ: 'JWT' })
          .setIssuer(typeof claims.iss === 'string' ? claims.iss : issuer)
          .setAudience(target)
          .setExpirationTime('2m')
          .sign(pair.privateKey))
      );
    },
    async close() {
      server.closeAllConnections();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}

/** Keep test trust, logs and usage records private to one run. Drain before reading the exporter. */
export async function exercise<T>(
  backend: ReportBackend,
  run: (client: {
    origin: string;
    token: Awaited<ReturnType<typeof startIssuer>>['token'];
  }) => Promise<T>,
  sharedIssuer?: Awaited<ReturnType<typeof startIssuer>>,
) {
  const workspace = await mkdtemp(join(tmpdir(), 'enterprise-reports-'));
  const logs: string[] = [];
  const sink = new Writable({
    write(chunk: Buffer, _encoding, done) {
      logs.push(chunk.toString());
      done();
    },
  });
  try {
    const issuer = sharedIssuer ?? (await startIssuer());
    try {
      let app: Application | undefined;
      let result: T;
      try {
        app = await createReportApplication(issuer.issuer, workspace, sink, backend);
        await app.start();
        const origin = (app.api as ManagedApiServer).address();
        if (!origin) throw new Error('Report listener unavailable');
        result = await run({ origin, token: issuer.token });
      } finally {
        await app?.stop();
      }
      const data = await readFile(join(workspace, 'events.jsonl'), 'utf8');
      return {
        result,
        events: data
          .split('\n')
          .filter(Boolean)
          .map((line) => parseMeteringEvent(JSON.parse(line))),
        logs: logs.join(''),
      };
    } finally {
      if (!sharedIssuer) await issuer.close();
    }
  } finally {
    sink.destroy();
    await rm(workspace, { recursive: true, force: true });
  }
}

/** Exercise the real HTTP transport, including typed error responses. */
export async function post(
  origin: string,
  authorization?: string,
  body: unknown = { id: 'monthly' },
  headers: Record<string, string> = {},
) {
  const response = await fetch(origin + '/reports', {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      ...headers,
      ...(authorization ? { authorization } : {}),
    },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(8000),
  });
  return {
    status: response.status,
    headers: response.headers,
    body: (await response.json()) as unknown,
  };
}
