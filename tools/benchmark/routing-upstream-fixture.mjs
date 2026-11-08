// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { createServer } from 'node:https';
import { createRemoteJWKSet, jwtVerify } from 'jose';
import { createIssuer } from './http-issuer.mjs';
import { createHttpTlsFixture } from './http-tls.mjs';

/** Runtime-generated identities and TLS material belong only to this disposable local fixture. */
export async function startRoutingUpstreamAuthority() {
  const tls = await createHttpTlsFixture();
  let issuer;
  try {
    issuer = await createIssuer();
    const tenant = 'synthetic-tenant',
      otherTenant = 'routing-upstream-south',
      audience = issuer.audience,
      serviceAudience = 'api://owned-routing-partner',
      token = await issuer.token({ claims: { scope: 'orders:read' } }),
      invalid = token.split('.');
    invalid[2] = (invalid[2][0] === 'A' ? 'B' : 'A') + invalid[2].slice(1);
    const fixture = {
      issuer: issuer.origin,
      audience,
      tenant,
      otherTenant,
      token,
      invalidToken: invalid.join('.'),
      otherToken: await issuer.token({ claims: { tenant_id: otherTenant, scope: 'orders:read' } }),
      unscopedToken: await issuer.token({ claims: { scope: 'unrelated:read' } }),
      foreignToken: await issuer.token({ claims: { tenant_id: 'unapproved-upstream-tenant' } }),
      serviceAudience,
      serviceToken: await issuer.token({
        audience: serviceAudience,
        claims: { scope: 'partner:read', tenant_id: 'owned-service' },
      }),
      serviceExpiresAt: new Date(Date.now() + 3600000).toISOString(),
      row: 'owned-upstream-north-row',
      otherRow: 'owned-upstream-south-row',
      privateKeyFile: tls.privateKeyFile,
      certificateFile: tls.certificateFile,
      ca: (await readFile(tls.certificateFile)).toString('base64'),
    };
    return {
      fixture,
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

export function upstreamPrivateValues(fixture) {
  return [
    ...Object.entries(fixture)
      .filter(
        ([key, value]) => !['tenant', 'otherTenant'].includes(key) && typeof value === 'string',
      )
      .map(([, value]) => value),
    '127.0.0.1',
    'localhost',
  ];
}
export function assertUpstreamPrivacy(value, fixture) {
  const encoded = typeof value === 'string' ? value : JSON.stringify(value);
  for (const secret of upstreamPrivateValues(fixture))
    assert.equal(
      encoded.includes(secret),
      false,
      'Private upstream fixture material reached an artifact',
    );
}

/** The actual HTTPS target independently verifies the service JWT, stripped headers and fixed path. */
export async function startRoutingUpstreamTarget(fixture) {
  const keys = createRemoteJWKSet(new URL('/keys', fixture.issuer)),
    sockets = new Set(),
    pending = new Set();
  let behavior = 'normal',
    entered,
    calls = 0,
    completed = 0,
    aborted = 0,
    active = 0,
    maxActive = 0,
    requestBytes = 0,
    responseBytes = 0,
    failures = 0;
  const rows = [0, 0];
  const server = createServer(
    {
      key: await readFile(fixture.privateKeyFile),
      cert: await readFile(fixture.certificateFile),
    },
    (request, response) => {
      const task = (async () => {
        calls++;
        active++;
        maxActive = Math.max(active, maxActive);
        let finished = false;
        const retired = new Promise((done) =>
          response.once('close', () => {
            if (!finished) aborted++;
            active--;
            done();
          }),
        );
        try {
          assert.ok(calls <= 20000 && active <= 8);
          assert.equal(request.method, 'GET');
          const url = new URL(request.url, 'https://owned.invalid');
          assert.equal(url.pathname, '/partner');
          assert.ok(request.url.length <= 2048);
          for (const name of [
            'cookie',
            'proxy-authorization',
            'x-tenant-id',
            'x-implementation-key',
          ])
            assert.equal(request.headers[name], undefined);
          assert.equal(request.headers.authorization, 'Bearer ' + fixture.serviceToken);
          const { payload } = await jwtVerify(fixture.serviceToken, keys, {
            issuer: fixture.issuer,
            audience: fixture.serviceAudience,
            algorithms: ['RS256'],
            requiredClaims: ['sub', 'exp'],
          });
          assert.equal(payload.scope, 'partner:read');
          assert.equal(payload.tenant_id, 'owned-service');
          for await (const chunk of request) {
            requestBytes += chunk.length;
            assert.equal(requestBytes, 0);
          }
          assert.deepEqual([...url.searchParams.keys()].sort(), ['amount', 'id']);
          const index = [fixture.row, fixture.otherRow].indexOf(url.searchParams.get('id'));
          assert.ok(index >= 0);
          assert.equal(url.searchParams.get('amount'), '7');
          rows[index]++;
          entered?.();
          entered = undefined;
          if (behavior === 'hold') {
            await retired;
            return;
          }
          if (behavior === 'redirect') {
            response
              .writeHead(302, {
                location: '/forbidden-redirect',
                'content-type': 'application/json',
              })
              .end('{}');
            finished = true;
            completed++;
            responseBytes += 2;
            await retired;
            return;
          }
          const body =
            behavior === 'oversize'
              ? JSON.stringify({ padding: 'x'.repeat(8192) })
              : JSON.stringify({ found: true, total: index ? 21 : 14 });
          response.writeHead(200, {
            'content-type': 'application/json',
            'content-length': Buffer.byteLength(body),
          });
          response.end(body);
          responseBytes += Buffer.byteLength(body);
          completed++;
          finished = true;
          await retired;
        } catch {
          failures++;
          response.destroy();
        }
      })();
      pending.add(task);
      void task.finally(() => pending.delete(task));
    },
  );
  server.on('connection', (socket) => {
    sockets.add(socket);
    socket.once('close', () => sockets.delete(socket));
  });
  server.on('clientError', (_error, socket) => socket.destroy());
  await new Promise((done, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', done);
  });
  let closing;
  return {
    origin: 'https://127.0.0.1:' + server.address().port,
    setBehavior(value) {
      assert.ok(['normal', 'hold', 'redirect', 'oversize'].includes(value));
      behavior = value;
    },
    nextEntry() {
      assert.equal(entered, undefined);
      return new Promise((done, reject) => {
        const timer = setTimeout(() => {
          entered = undefined;
          reject(new Error('Owned upstream admission deadline exceeded'));
        }, 3000);
        entered = () => {
          clearTimeout(timer);
          done();
        };
      });
    },
    stats: () => ({
      calls,
      completed,
      aborted,
      active,
      maxActive,
      requestBytes,
      responseBytes,
      failures,
      rows: [...rows],
      activeSockets: sockets.size,
      poolPressure: null,
    }),
    async drain() {
      await Promise.all([...pending]);
      assert.equal(active, 0);
    },
    close() {
      return (closing ??= (async () => {
        const closes = [...sockets].map(
          (socket) =>
            new Promise((done) => {
              socket.once('close', done);
              socket.destroy();
            }),
        );
        await new Promise((done) => server.close(done));
        await Promise.all(closes);
        await Promise.all([...pending]);
        assert.equal(sockets.size, 0);
        assert.equal(active, 0);
      })());
    },
  };
}
