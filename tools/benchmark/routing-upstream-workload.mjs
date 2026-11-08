// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Marco Fortina <marco_fortina@hotmail.it>

import assert from 'node:assert/strict';
import { request } from 'node:https';
import { Writable } from 'node:stream';
import { createHash } from 'node:crypto';
import canonicalize from 'canonicalize';
import nativeProxy from '@fastify/http-proxy';
import { createApplication, COMPONENTS } from '@arkenivajs/core';
import { apiPlugin } from '@arkenivajs/api';
import { securityPlugin } from '@arkenivajs/security';
import { loggingPlugin } from '@arkenivajs/logging';
import { proxyPlugin, PROXY_CAPABILITY } from '@arkenivajs/proxy';
import { tenantRoutingPlugin, TENANT_ROUTING_CAPABILITY } from '@arkenivajs/tenant-routing';
import {
  assertUpstreamPrivacy,
  upstreamPrivateValues,
  startRoutingUpstreamTarget,
} from './routing-upstream-fixture.mjs';

export const upstreamModes = Object.freeze([
  'BASELINE',
  'PROXY',
  'FRAMEWORK',
  'STANDARD',
  'DETAILED',
]);
export const upstreamPath = '/api/calculate';
const probe = Symbol('routing.upstream.fixture');

/** One fixed GET contract keeps native/public proxy and tenant routing wire input identical. */
export function upstreamRegistry(fixture) {
  const content = {
    schemaVersion: '1.1.0',
    operations: [
      {
        id: 'orders.partner',
        method: 'GET',
        path: upstreamPath,
        label: 'Calculate an owned order',
        schemas: {
          query: {
            type: 'object',
            additionalProperties: false,
            required: ['id', 'amount'],
            properties: {
              id: { type: 'string', minLength: 1, maxLength: 128 },
              amount: { type: 'string', enum: ['7'] },
            },
          },
          response: {
            type: 'object',
            required: ['found', 'total'],
            additionalProperties: false,
            properties: { found: { type: 'boolean' }, total: { type: 'integer' } },
          },
        },
        policy: { requiredScopes: ['orders:read'] },
        maxConcurrency: 4,
        maxBodyBytes: 4096,
        maxResponseBytes: 4096,
        timeoutMs: 1000,
      },
    ],
    implementations: [
      {
        id: 'fixed-partner',
        kind: 'http',
        upstreamKey: 'partner',
        upstreamPath: '/partner',
        method: 'GET',
      },
    ],
    bindings: [fixture.tenant, fixture.otherTenant].map((tenantId) => ({
      tenantId,
      operationId: 'orders.partner',
      implementationId: 'fixed-partner',
      enabled: true,
    })),
  };
  return {
    ...content,
    revision: 'routing-approved-upstream-v1',
    activationGeneration: 1,
    activatedAt: '2026-01-01T00:00:00.000Z',
    contentChecksum: 'sha256:' + createHash('sha256').update(canonicalize(content)).digest('hex'),
  };
}

/** Application ownership admission is common scaffolding, not a copied dispatcher validator. */
export async function createRoutingUpstreamServer(fixture, mode, output) {
  assert.ok(upstreamModes.includes(mode));
  const target = await startRoutingUpstreamTarget(fixture),
    registry = upstreamRegistry(fixture),
    metered = ['STANDARD', 'DETAILED'].includes(mode),
    sockets = new Map();
  let app,
    logFailures = 0,
    logTail = '',
    admissions = 0;
  const sink = new Writable({
    write(chunk, _encoding, done) {
      try {
        assert.ok(chunk.length <= 65536);
        const encoded = logTail + chunk.toString('utf8');
        assertUpstreamPrivacy(encoded, fixture);
        logTail = encoded.slice(
          -Math.max(...upstreamPrivateValues(fixture).map((value) => value.length)),
        );
      } catch {
        logFailures++;
      }
      done();
    },
  });
  try {
    const plugins = [
      loggingPlugin({ destination: sink }),
      securityPlugin({
        allowInsecureLoopback: true,
        jwksUrl: fixture.issuer + '/keys',
        authorizeTenant: (_identity, tenant) =>
          [fixture.tenant, fixture.otherTenant].includes(tenant),
      }),
      apiPlugin({ dependencies: ['security', ...(metered ? ['telemetry', 'metering'] : [])] }),
      {
        id: 'upstream-admission',
        version: '0.1.0',
        capabilities: new Set(),
        dependencies: ['api', 'security', ...(metered ? ['metering'] : [])],
        init(context) {
          const auth = context.require(COMPONENTS.auth),
            api = context.require(COMPONENTS.api),
            server = api.native();
          server.server.on('connection', (socket) => {
            sockets.set(
              socket,
              new Promise((done) =>
                socket.once('close', () => {
                  sockets.delete(socket);
                  done();
                }),
              ),
            );
          });
          server.addHook('onRequest', async (incoming, reply) => {
            const fail = (status) => reply.code(status).send({ error: 'denied' });
            let identity, tenant;
            try {
              identity = await auth.verifyBearer(incoming.headers.authorization);
            } catch {
              return fail(401);
            }
            try {
              auth.requireScope(identity, 'orders:read');
            } catch {
              return fail(403);
            }
            try {
              tenant = auth.tenantFrom(identity);
            } catch {
              return fail(401);
            }
            const url = new URL(incoming.raw.url, 'https://owned.invalid'),
              own = tenant.tenantId === fixture.tenant ? fixture.row : fixture.otherRow;
            if (
              incoming.method !== 'GET' ||
              url.pathname !== upstreamPath ||
              incoming.raw.url.length > 2048 ||
              ![fixture.tenant, fixture.otherTenant].includes(tenant.tenantId)
            )
              return fail(404);
            if (
              [...url.searchParams.keys()].sort().join(',') !== 'amount,id' ||
              url.searchParams.get('amount') !== '7' ||
              (incoming.headers['content-length'] && incoming.headers['content-length'] !== '0') ||
              incoming.headers['transfer-encoding']
            )
              return fail(400);
            if (url.searchParams.get('id') !== own) return fail(404);
            admissions++;
          });
          context.provide(probe, {
            api,
            auth,
            ...(metered ? { meter: context.require(COMPONENTS.meter) } : {}),
          });
        },
        close() {},
      },
    ];
    if (metered) {
      const [{ telemetryPlugin }, { meteringPlugin }] = await Promise.all([
        import('@arkenivajs/telemetry'),
        import('@arkenivajs/metering'),
      ]);
      plugins.push(
        telemetryPlugin({
          endpoint: fixture.collectorEndpoint,
          allowInsecureLoopback: true,
          exportIntervalMs: 60000,
          exportTimeoutMs: 3000,
          labelValues: { route: [upstreamPath, 'unmatched'], 'peer.service': ['partner'] },
        }),
        meteringPlugin({ workspace: output, dependencies: ['telemetry'] }),
      );
    }
    if (mode === 'BASELINE') {
      plugins.push({
        id: 'upstream-native',
        version: '0.1.0',
        capabilities: new Set(),
        dependencies: ['upstream-admission', 'api'],
        init(context) {
          context
            .require(COMPONENTS.api)
            .native()
            .register(nativeProxy, {
              upstream: target.origin,
              prefix: upstreamPath,
              rewritePrefix: '/partner',
              httpMethods: ['GET'],
              websocket: false,
              retryMethods: [],
              disableRequestLogging: true,
              undici: {
                connections: 16,
                pipelining: 1,
                headersTimeout: 1000,
                bodyTimeout: 1000,
                connect: { ca: Buffer.from(fixture.ca, 'base64'), rejectUnauthorized: true },
              },
              replyOptions: {
                rewriteRequestHeaders: () => ({
                  accept: 'application/json',
                  authorization: 'Bearer ' + fixture.serviceToken,
                }),
              },
            });
        },
        close() {},
      });
    } else if (mode === 'PROXY') {
      plugins.push(
        proxyPlugin({
          routes: [
            {
              routeId: 'partner',
              prefix: upstreamPath,
              upstreamOrigin: target.origin,
              rewritePrefix: '/partner',
              methods: ['GET'],
              auth: { required: true, scopes: ['orders:read'] },
              maxRequestBytes: 4096,
              maxResponseBytes: 4096,
              timeoutMs: 1000,
              destinationPolicy: {
                kind: 'private-allowlisted',
                allowedHosts: ['127.0.0.1'],
                allowedCidrs: ['127.0.0.1/32'],
              },
              upstreamCaFile: fixture.certificateFile,
              identityDelegation: 'validated-service-credential',
              serviceCredentialSecretRef: 'owned-partner',
            },
          ],
          resolveSecret: async (key) => {
            assert.equal(key, 'owned-partner');
            return 'Bearer ' + fixture.serviceToken;
          },
        }),
      );
    } else {
      plugins.push(
        tenantRoutingPlugin({
          registry: { loadSnapshot: async () => registry },
          handlers: {},
          activation: 'startup',
          authorize: ({ tenant, operationId }) =>
            [fixture.tenant, fixture.otherTenant].includes(tenant.tenantId) &&
            operationId === 'orders.partner',
          approvedUpstreams: [
            {
              key: 'partner',
              origin: target.origin,
              allowedHostnames: ['127.0.0.1'],
              allowedCidrs: ['127.0.0.1/32'],
              tlsCaFile: fixture.certificateFile,
              connectionTimeoutMs: 1000,
              allowRedirects: false,
              forwardClientAuthorization: false,
              serviceAuth: { audience: fixture.serviceAudience, scopes: ['partner:read'] },
            },
          ],
          credentialProvider: {
            async get(input, options) {
              options.signal.throwIfAborted();
              assert.equal(input.upstreamKey, 'partner');
              assert.equal(input.audience, fixture.serviceAudience);
              assert.deepEqual(input.scopes, ['partner:read']);
              assert.ok([fixture.tenant, fixture.otherTenant].includes(input.tenant.tenantId));
              return {
                authorizationHeader: 'Bearer ' + fixture.serviceToken,
                expiresAt: fixture.serviceExpiresAt,
                audience: input.audience,
                scopes: input.scopes,
              };
            },
          },
        }),
      );
    }
    app = await createApplication({
      service: { name: 'routing-approved-upstream', version: '1.0.0', environment: 'test' },
      http: {
        host: '127.0.0.1',
        port: 0,
        protocol: 'https',
        tls: { privateKeyFile: fixture.privateKeyFile, certificateFile: fixture.certificateFile },
      },
      security: { issuer: fixture.issuer, audience: fixture.audience, algorithms: ['RS256'] },
      ...(metered
        ? {
            metering: { enabled: true, exporter: 'jsonl', path: 'usage.jsonl' },
            telemetry: { mode: mode.toLowerCase(), samplingRatio: mode === 'STANDARD' ? 0.1 : 1 },
          }
        : {}),
      plugins,
    });
    await app.start();
    const service = app.resolve(probe);
    let closed = false;
    return {
      ...service,
      target,
      registry,
      metered,
      stats: () => ({
        admissions,
        upstream: target.stats(),
        proxy: mode === 'PROXY' ? app.resolve(PROXY_CAPABILITY).stats() : null,
        routing: !['BASELINE', 'PROXY'].includes(mode)
          ? app.resolve(TENANT_ROUTING_CAPABILITY).stats()
          : null,
      }),
      async flush() {
        await service.meter?.flush();
        if (metered) await app.telemetry.flush();
        assert.equal(logFailures, 0);
        return metered
          ? {
              sdk: app.telemetry.stats(),
              meter: service.meter.stats(),
              activeMeterSessions: service.meter.snapshot().activeSessions,
            }
          : null;
      },
      async close() {
        if (closed) return;
        closed = true;
        try {
          await app.stop();
        } finally {
          try {
            await target.close();
          } finally {
            sink.destroy();
          }
        }
        let timer;
        try {
          await Promise.race([
            Promise.all([...sockets.values()]),
            new Promise((_done, reject) => {
              timer = setTimeout(
                () => reject(new Error('Gateway socket retirement deadline exceeded')),
                3000,
              );
            }),
          ]);
        } finally {
          clearTimeout(timer);
        }
        assert.equal(sockets.size, 0, 'Gateway sockets must physically retire');
      },
    };
  } catch (error) {
    try {
      await app?.stop();
    } finally {
      try {
        await target.close();
      } finally {
        sink.destroy();
      }
    }
    throw error;
  }
}

/** Resolve only after the owned client socket closes; CA and destination remain explicit. */
export function upstreamRequest(
  service,
  fixture,
  { index = 0, token, id, extra = '', signal, untrusted = false, wrongName = false } = {},
) {
  return new Promise((resolve, reject) => {
    let socket, result, failure;
    const outgoing = request(
      new URL(
        upstreamPath +
          '?id=' +
          encodeURIComponent(id ?? (index ? fixture.otherRow : fixture.row)) +
          '&amount=7' +
          extra,
        service.api.address(),
      ),
      {
        agent: false,
        ca: untrusted ? [] : Buffer.from(fixture.ca, 'base64'),
        ...(wrongName ? { servername: 'wrong.invalid' } : {}),
        signal: signal ?? AbortSignal.timeout(4000),
        headers: {
          authorization: 'Bearer ' + (token ?? (index ? fixture.otherToken : fixture.token)),
          'x-tenant-id': fixture.otherTenant,
          'x-implementation-key': 'unapproved-implementation',
          cookie: 'private=not-forwarded',
        },
      },
    );
    outgoing.once('socket', (value) => {
      socket = value;
      socket.once('close', () =>
        failure
          ? reject(failure)
          : result
            ? resolve(result)
            : reject(new Error('Owned HTTPS client closed without a result')),
      );
    });
    outgoing.once('error', (error) => {
      failure ??= Object.assign(new Error('Owned HTTPS request failed'), { code: error.code });
      if (!socket) reject(failure);
      else socket.destroy();
    });
    outgoing.once('response', (incoming) => {
      const chunks = [];
      let bytes = 0;
      incoming.on('data', (chunk) => {
        bytes += chunk.length;
        if (bytes > 4096)
          outgoing.destroy(
            Object.assign(new Error('Response capacity exceeded'), { code: 'ERR_RESPONSE_LIMIT' }),
          );
        else chunks.push(chunk);
      });
      incoming.once('error', () => {
        failure ??= new Error('Owned HTTPS response failed');
        socket?.destroy();
      });
      incoming.once('end', () => {
        try {
          result = {
            status: incoming.statusCode,
            body: JSON.parse(Buffer.concat(chunks).toString('utf8')),
            bytes,
            physicalClientClosed: true,
          };
        } catch {
          failure ??= new Error('Owned HTTPS response was not bounded JSON');
        }
      });
    });
    outgoing.end();
  });
}

export async function upstreamCycle(service, fixture, index) {
  const response = await upstreamRequest(service, fixture, { index });
  assert.equal(response.status, 200);
  assert.deepEqual(response.body, { found: true, total: index ? 21 : 14 });
  return { bytes: response.bytes, physicalClientClosed: response.physicalClientClosed };
}

export async function verifyRoutingUpstream(service, fixture, mode) {
  const before = service.target.stats();
  for (const index of [0, 1]) await upstreamCycle(service, fixture, index);
  const afterValid = service.target.stats();
  assert.equal(afterValid.calls - before.calls, 2);
  assert.deepEqual(
    afterValid.rows.map((count, index) => count - before.rows[index]),
    [1, 1],
  );
  const denials = [
    { token: fixture.invalidToken, status: 401 },
    { token: fixture.unscopedToken, status: 403 },
    { token: fixture.foreignToken, status: 401 },
    { id: fixture.otherRow, status: 404 },
    { id: 'x'.repeat(2050), status: 404 },
    { extra: '&origin=https%3A%2F%2Funapproved.invalid', status: 400 },
  ];
  for (const { status, ...input } of denials)
    assert.equal((await upstreamRequest(service, fixture, input)).status, status);
  await assert.rejects(upstreamRequest(service, fixture, { untrusted: true }));
  await assert.rejects(upstreamRequest(service, fixture, { wrongName: true }));
  assert.equal(
    service.target.stats().calls,
    afterValid.calls,
    'Denied clients must not enter the upstream',
  );
  service.target.setBehavior('redirect');
  const redirect = await upstreamRequest(service, fixture);
  assert.equal(redirect.status, ['BASELINE', 'PROXY'].includes(mode) ? 302 : 503);
  assert.equal(
    service.target.stats().calls,
    afterValid.calls + 1,
    'Redirects must not be followed',
  );
  service.target.setBehavior('oversize');
  if (mode === 'BASELINE') await assert.rejects(upstreamRequest(service, fixture));
  else assert.equal((await upstreamRequest(service, fixture)).status, mode === 'PROXY' ? 413 : 502);
  service.target.setBehavior('hold');
  const timedOut = await upstreamRequest(service, fixture);
  assert.equal(timedOut.status, mode === 'BASELINE' ? 500 : 504);
  await service.target.drain();
  const entered = service.target.nextEntry(),
    controller = new AbortController(),
    cancelled = upstreamRequest(service, fixture, { signal: controller.signal });
  void cancelled.catch(() => {});
  await entered;
  controller.abort();
  await assert.rejects(cancelled);
  await service.target.drain();
  service.target.setBehavior('normal');
  await upstreamCycle(service, fixture, 0);
  assert.equal(service.target.stats().failures, 0);
  return {
    validOwnerCalls: 2,
    deniedBeforeUpstream: denials.length + 2,
    redirectAttempts: 1,
    followedRedirects: 0,
    oversizedResponseRejected: 1,
    deadlineExpired: 1,
    cancelledClients: 1,
    healthyRecovery: 1,
    minimumTrustedIngressTls: true,
    targetRequestPayloadBytes: 0,
    targetPoolPressure: null,
  };
}
